//! Light-client verification of the account proofs served by `GET /chain/account/{id}/proof`.
//!
//! A bundle is accepted only if all four links of the chain of custody hold:
//! 1. the account CBOR hashes (`AccountState::canonical_hash`) to the committed leaf,
//! 2. the Merkle path leads from that leaf to the block's `accounts_root`,
//! 3. the block header fields recompute the `V7` `block_state_root`, and
//! 4. the 43-of-64 fast-plane `BlockFinality` signature over `(height, block_state_root)` verifies
//!    under the consensus public key.
//!
//! Trust anchor: without a pinned consensus-key digest the public key comes from the SAME server
//! that produced the proof (trust on first use). Pin the digest obtained from genesis or an
//! independent operator channel (`qtn-cli verify account-proof --consensus-pk-digest <hex>`).
//! A proof shows the account state AT the proven height; it says nothing about later blocks.

use crate::chain_kernel::{AccountId, AccountState, FinalizedPublicBlock, StateRootInputs};
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose};
use crate::merkle::{account_leaf_hash, verify_merkle_proof, MerkleProof};
use crate::ring::ct_eq_bytes;
use crate::smt_ct::Hash256;
use serde_json::Value;

/// A successfully verified account proof.
#[derive(Clone, Debug)]
pub struct VerifiedAccountProof {
    pub account: AccountState,
    pub chain_id: String,
    pub height: u64,
    pub timestamp_unix_ms: u64,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    /// `false` = the consensus key was taken from the bundle itself (trust on first use).
    pub consensus_pk_pinned: bool,
}

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value, String> {
    v.get(name)
        .ok_or_else(|| format!("ACCOUNT_PROOF_MALFORMED: missing field '{}'", name))
}

fn str_field<'a>(v: &'a Value, name: &str) -> Result<&'a str, String> {
    field(v, name)?
        .as_str()
        .ok_or_else(|| format!("ACCOUNT_PROOF_MALFORMED: '{}' must be a string", name))
}

fn u64_field(v: &Value, name: &str) -> Result<u64, String> {
    field(v, name)?
        .as_u64()
        .ok_or_else(|| format!("ACCOUNT_PROOF_MALFORMED: '{}' must be an unsigned integer", name))
}

fn hex_field(v: &Value, name: &str) -> Result<Vec<u8>, String> {
    hex::decode(str_field(v, name)?)
        .map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: '{}' is not hex: {}", name, e))
}

fn hash_field(v: &Value, name: &str) -> Result<Hash256, String> {
    hex_field(v, name)?
        .try_into()
        .map_err(|_| format!("ACCOUNT_PROOF_MALFORMED: '{}' must be 32 bytes", name))
}

fn cbor_field<T: serde::de::DeserializeOwned>(v: &Value, name: &str) -> Result<T, String> {
    cbor2::from_slice(&hex_field(v, name)?)
        .map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: '{}' CBOR decode failed: {}", name, e))
}

/// Verifies an account-proof bundle (the JSON body of `GET /chain/account/{id}/proof`).
///
/// `expected_account` (if given) must match the proven account; `pinned_consensus_pk_digest`
/// (if given) must match the SHA3 digest of the bundled consensus public key.
pub fn verify_account_proof_json(
    bundle: &Value,
    expected_account: Option<&AccountId>,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<VerifiedAccountProof, String> {
    // 1. Account leaf.
    let account: AccountState = cbor_field(bundle, "accountCborHex")?;
    let claimed: AccountId = str_field(bundle, "accountId")?
        .parse()
        .map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: accountId: {}", e))?;
    if account.account_id != claimed {
        return Err("ACCOUNT_PROOF_INVALID: account CBOR belongs to a different AccountId".into());
    }
    if let Some(expected) = expected_account {
        if *expected != claimed {
            return Err(format!(
                "ACCOUNT_PROOF_INVALID: proof is for {}, expected {}",
                claimed, expected
            ));
        }
    }
    if account.credentials.iter().any(|(cid, cred)| cid != &cred.cred_id) {
        return Err("ACCOUNT_PROOF_INVALID: credential map key does not match cred_id".into());
    }
    let state_hash = account.canonical_hash();
    if !ct_eq_bytes(&state_hash, &hash_field(bundle, "accountStateHashHex")?) {
        return Err("ACCOUNT_PROOF_INVALID: account CBOR does not hash to accountStateHashHex".into());
    }

    // 2. Merkle path to accounts_root.
    let blk = field(bundle, "block")?;
    let accounts_root = hash_field(blk, "accountsRootHex")?;
    let proof: MerkleProof = cbor_field(bundle, "merkleProofCborHex")?;
    if !verify_merkle_proof(&account_leaf_hash(&claimed, &state_hash), &proof, &accounts_root) {
        return Err("ACCOUNT_PROOF_INVALID: Merkle path does not reach accounts_root".into());
    }

    // 3. Header fields -> V7 state root.
    let chain_id = str_field(blk, "chainId")?.to_string();
    let height = u64_field(blk, "height")?;
    let timestamp_unix_ms = u64_field(blk, "timestampUnixMs")?;
    let (prev, smt, aux, txs, pending, receipts) = (
        hash_field(blk, "prevBlockHashHex")?,
        hash_field(blk, "smtCtRootHex")?,
        hash_field(blk, "auxRootHex")?,
        hash_field(blk, "txMerkleRootHex")?,
        hash_field(blk, "pendingSyscallsRootHex")?,
        hash_field(blk, "receiptsRootHex")?,
    );
    let (system_ops_root, block_entropy, accounting_root) = (
        hash_field(blk, "systemOpsRootHex")?,
        hash_field(blk, "blockEntropyHex")?,
        hash_field(blk, "accountingRootHex")?,
    );
    let state_root = FinalizedPublicBlock::compute_state_root(&StateRootInputs {
        chain_id: &chain_id,
        height,
        timestamp_unix_ms,
        prev_block_hash: &prev,
        smt_ct_root: &smt,
        accounts_root: &accounts_root,
        aux_root: &aux,
        tx_merkle_root: &txs,
        pending_syscalls_root: &pending,
        receipts_root: &receipts,
        total_supply_uqtn: u64_field(blk, "totalSupplyUqtn")?,
        cumulative_burned_uqtn: u64_field(blk, "cumulativeBurnedUqtn")?,
        total_gas_supply: u64_field(blk, "totalGasSupply")?,
        gas_mint_rate_uqtn: u64_field(blk, "gasMintRateUqtn")?,
        reserve_rate_uqtn: u64_field(blk, "reserveRateUqtn")?,
        gas_refunded: u64_field(blk, "gasRefunded")?,
        emission_slots: u64_field(blk, "emissionSlots")?,
        system_ops_root: &system_ops_root,
        block_entropy: &block_entropy,
        accounting_root: &accounting_root,
    });
    if !ct_eq_bytes(&state_root, &hash_field(blk, "blockStateRootHex")?) {
        return Err("ACCOUNT_PROOF_INVALID: block fields do not recompute blockStateRootHex".into());
    }

    // 4. Fast-plane finality signature.
    let pk: ConsensusPublicKey = cbor_field(bundle, "consensusPublicKeyCborHex")?;
    let digest = pk.digest();
    if let Some(pin) = pinned_consensus_pk_digest {
        if !ct_eq_bytes(pin, &digest) {
            return Err(format!(
                "ACCOUNT_PROOF_UNTRUSTED_KEY: consensus key digest {} does not match the pinned {}",
                hex::encode(digest),
                hex::encode(pin)
            ));
        }
    }
    let sig: ConsensusBlockSignature = cbor_field(bundle, "finalitySignatureCborHex")?;
    if sig.block_height != height || !ct_eq_bytes(&*sig.state_root, &state_root) {
        return Err("ACCOUNT_PROOF_INVALID: finality signature covers a different block".into());
    }
    if !sig.verify_for(&pk, ConsensusPurpose::BlockFinality) {
        return Err("ACCOUNT_PROOF_INVALID: 43-of-64 BlockFinality signature does not verify".into());
    }
    Ok(VerifiedAccountProof {
        account,
        chain_id,
        height,
        timestamp_unix_ms,
        block_state_root: state_root,
        consensus_pk_digest: digest,
        consensus_pk_pinned: pinned_consensus_pk_digest.is_some(),
    })
}
