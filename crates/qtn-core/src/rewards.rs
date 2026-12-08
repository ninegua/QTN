//! Staking reward ledger for the E-RoT emission split.
//!
//! The 35% validator pool is credited to [`AccountId::VALIDATOR_POOL`] and the 40% L2 signer pool
//! to [`AccountId::SIGNER_POOL`]. Every block both amounts are distributed pro rata into per-account
//! PENDING balances:
//! - validator pool weight = `locked_bond_uqtn + delegated_uqtn` (own bond + stake delegated out),
//! - signer pool weight = `locked_bond_uqtn` of accounts with `is_l2_signer = true`.
//!
//! Integer rounding remainders (and whole amounts while nobody stakes) are carried into the next
//! block, so `pool balance == sum(pending) + carry` holds exactly. Stakers withdraw with the
//! `ClaimStakingRewards` transaction. Distribution is eager (`O(accounts)` per block), which is
//! fine for the single-host devnet; a large network would use lazy reward-index accumulators.

use crate::account_id::AccountId;
use crate::chain_kernel::AccountState;
use cbor2::Cbor;
use std::collections::BTreeMap;

/// Claimable rewards of one account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakingRewardBalance {
    #[cbor(key = 1)]
    #[serde(default)]
    pub validator_uqtn: u64,
    #[cbor(key = 2)]
    #[serde(default)]
    pub signer_uqtn: u64,
}

impl StakingRewardBalance {
    pub fn total(&self) -> Option<u64> {
        self.validator_uqtn.checked_add(self.signer_uqtn)
    }
}

/// Pending rewards plus undistributed carries (committed in the `V7` auxiliary state root).
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct StakingRewardLedger {
    #[cbor(key = 1)]
    #[serde(default)]
    pub pending: BTreeMap<AccountId, StakingRewardBalance>,
    #[cbor(key = 2)]
    #[serde(default)]
    pub validator_carry_uqtn: u64,
    #[cbor(key = 3)]
    #[serde(default)]
    pub signer_carry_uqtn: u64,
}

/// Validator-pool weight of an account (system accounts never earn).
pub fn validator_weight(a: &AccountState) -> u64 {
    if a.account_id.is_system_reserved() {
        return 0;
    }
    a.locked_bond_uqtn.saturating_add(a.delegated_uqtn)
}

/// Signer-pool weight of an account.
pub fn signer_weight(a: &AccountState) -> u64 {
    if a.account_id.is_system_reserved() || !a.is_l2_signer {
        return 0;
    }
    a.locked_bond_uqtn
}

/// Splits `amount` pro rata over `weights`; returns `(shares, remainder)`.
fn split_pro_rata(weights: &[(AccountId, u64)], amount: u64) -> (Vec<(AccountId, u64)>, u64) {
    let total: u128 = weights.iter().map(|(_, w)| *w as u128).sum();
    if total == 0 || amount == 0 {
        return (Vec::new(), amount);
    }
    let mut paid = 0u64;
    let mut shares = Vec::with_capacity(weights.len());
    for (id, w) in weights {
        // amount * w / total <= amount, so the cast back to u64 is lossless.
        let share = ((amount as u128 * *w as u128) / total) as u64;
        if share > 0 {
            shares.push((*id, share));
            paid += share;
        }
    }
    (shares, amount - paid)
}

impl StakingRewardLedger {
    /// Distributes this block's pool amounts (plus carries) over the CURRENT stake weights.
    pub fn distribute_block(
        &mut self,
        accounts: &BTreeMap<AccountId, AccountState>,
        validator_amount: u64,
        signer_amount: u64,
    ) -> Result<(), String> {
        let v_amount = validator_amount
            .checked_add(self.validator_carry_uqtn)
            .ok_or("validator reward carry overflow")?;
        let s_amount = signer_amount
            .checked_add(self.signer_carry_uqtn)
            .ok_or("signer reward carry overflow")?;
        let v_weights: Vec<(AccountId, u64)> = accounts
            .values()
            .map(|a| (a.account_id, validator_weight(a)))
            .filter(|(_, w)| *w > 0)
            .collect();
        let s_weights: Vec<(AccountId, u64)> = accounts
            .values()
            .map(|a| (a.account_id, signer_weight(a)))
            .filter(|(_, w)| *w > 0)
            .collect();
        let (v_shares, v_rem) = split_pro_rata(&v_weights, v_amount);
        let (s_shares, s_rem) = split_pro_rata(&s_weights, s_amount);
        for (id, share) in v_shares {
            let e = self.pending.entry(id).or_default();
            e.validator_uqtn = e
                .validator_uqtn
                .checked_add(share)
                .ok_or("validator reward overflow")?;
        }
        for (id, share) in s_shares {
            let e = self.pending.entry(id).or_default();
            e.signer_uqtn = e
                .signer_uqtn
                .checked_add(share)
                .ok_or("signer reward overflow")?;
        }
        self.validator_carry_uqtn = v_rem;
        self.signer_carry_uqtn = s_rem;
        Ok(())
    }

    /// `(sum of pending validator rewards, sum of pending signer rewards)`.
    pub fn pending_totals(&self) -> (u64, u64) {
        self.pending.values().fold((0u64, 0u64), |(v, s), b| {
            (v.saturating_add(b.validator_uqtn), s.saturating_add(b.signer_uqtn))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pro_rata_split_conserves_every_micro_qtn() {
        let a = AccountId::from_bytes([0xAA; 16]);
        let b = AccountId::from_bytes([0xBB; 16]);
        let c = AccountId::from_bytes([0xCC; 16]);
        let (shares, rem) = split_pro_rata(&[(a, 1), (b, 1), (c, 1)], 100);
        assert_eq!(shares.iter().map(|(_, s)| s).sum::<u64>() + rem, 100);
        assert_eq!(rem, 1);
        let (shares, rem) = split_pro_rata(&[(a, 3), (b, 1)], 1_000);
        assert_eq!(shares, vec![(a, 750), (b, 250)]);
        assert_eq!(rem, 0);
        let (shares, rem) = split_pro_rata(&[], 42);
        assert!(shares.is_empty() && rem == 42);
    }
}
