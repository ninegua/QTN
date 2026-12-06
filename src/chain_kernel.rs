//! QuantumTrust Network Sovereign Public Blockchain Kernel (`v2.0.0`):
//! Implements On-Chain System Primitives (`sys::pq_vetkd_derive`, `sys::threshold_mldsa65_sign`,
//! `sys::pq_iccsa_certify`), Crypto-Agile Passkey Account Abstraction (`COSE -7` + `COSE -49` + `pq_lock`),
//! Dual-Token `Quota` (1/block non-accumulating) + `QTN` (50% burn + 40/45/15 split) Economics,
//! `Module-SIS` Lattice-PoW Mining, `43-of-64` Single-Slot BFT Finality, and `h -> h+1` Post-Finality
//! Asynchronous Threshold Execution over the 13-Node P2P TCP Cluster!

use crate::dkg::PqKeyTranscript;
use crate::fast_plane::{ConsensusBlockSignature, FastConsensusPlane};
use crate::p2p_node::NetworkedP2pCluster;
use crate::pq_vetkd::{
    AggregatedEncryptedVetKdShare, PqTransportPublicKey, PqVetKdMasterPublicKey, WirePoly32,
};
use crate::ring::{expand_a, mat_vec_mul, Poly, K, L, PK_BYTES, SIG_BYTES};
use crate::shamir::NodeId;
use crate::signer::aggregate_bundle_and_finalize;
use crate::smt_ct::{
    cert_smt_key, CertLifecycleStatus, CtCertRecord, Hash256, SparseMerklePkiTree,
};
use crate::stash::PreSignatureBundlePublic;
use crate::x509::{
    assemble_x509_certificate_der, build_tbs_certificate_der, encode_spki_ml_dsa_65, CertProfile,
    DistinguishedName, TbsCertParams,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::Sha3_256;
use std::collections::{BTreeMap, VecDeque};

/// Fixed-point token precision: `1 QTN = 1_000_000 micro-QTN (uQTN)`.
pub const MICRO_QTN: u64 = 1_000_000;
/// Refundable stake deposit required to unlock `1 Free Quota / block`: `10.0 QTN`.
pub const ACCOUNT_STAKE_BOND_UQTN: u64 = 10 * MICRO_QTN;
/// Genesis block base emission: `8.0 QTN`.
pub const BASE_BLOCK_REWARD_UQTN: u64 = 8 * MICRO_QTN;

// Burst Fee Schedule (charged ONLY on 2nd+ op in the same block; 1st op/block costs 1 Free Quota = 0 QTN!)
pub const FEE_LIGHT_STATE_UQTN: u64 = 50_000; // 0.05 QTN
pub const FEE_PQ_VETKD_UQTN: u64 = 500_000; // 0.50 QTN
pub const FEE_THRESHOLD_X509_UQTN: u64 = 1_000_000; // 1.00 QTN

pub type AccountId = [u8; 32];

/// COSE Algorithm Identifiers supporting smooth WebAuthn transition to Post-Quantum (`RFC 9864`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CosePasskeyAlg {
    /// Classical WebAuthn `ES256` (ECDSA P-256, COSE alg `-7`) for legacy phone/browser onboarding.
    Es256Classical = -7,
    /// Post-Quantum WebAuthn / Hardware Passkey `ML-DSA-65` (COSE alg `-49`, IETF RFC 9864).
    MlDsa65PostQuantum = -49,
}

#[derive(Clone, Debug)]
pub struct PasskeyCredential {
    pub cred_id: String,
    pub alg: CosePasskeyAlg,
    /// For `MlDsa65PostQuantum`, stores exact 1,952B FIPS 204 PK; for `Es256Classical`, stores simulated 32B tag.
    pub public_key_bytes: Vec<u8>,
}

/// Passkey Account Abstraction State with One-Way Quantum Ratchet (`pq_lock`) & Dual-Token Balances.
#[derive(Clone, Debug)]
pub struct PasskeyAccountState {
    pub account_id: AccountId,
    pub credentials: BTreeMap<String, PasskeyCredential>,
    /// Once `true`, classical `COSE -7 (ES256)` Passkeys are permanently barred from key-management ops!
    pub pq_lock: bool,
    pub key_epoch: u64,
    pub tx_nonce: u64,
    /// Refundable locked deposit (`>= 10 QTN` activates `1 Free Quota` every single block).
    pub locked_bond_uqtn: u64,
    /// Transferable, accumulable `QTN` balance (earned by Miners/Signers or purchased for burst ops).
    pub liquid_uqtn: u64,
    /// Block height at which this account's single non-accumulating `1 Quota` slot was last consumed.
    pub last_quota_spent_height: u64,
}

impl PasskeyAccountState {
    /// Exact implementation of User Intuition #4:
    /// Every bonded account has `1 Quota` per block, non-transferable and non-accumulating!
    pub fn available_quota_at(&self, current_height: u64) -> u8 {
        if self.locked_bond_uqtn >= ACCOUNT_STAKE_BOND_UQTN
            && self.last_quota_spent_height < current_height
        {
            1
        } else {
            0
        }
    }
}

/// Cryptographic System Syscalls (`sys::qtn`) exposed as first-class On-Chain Primitives!
/// Notice `caller_module_id` is NOT supplied by the user — the Kernel injects the executing smart
/// contract's `module_id` automatically to guarantee unforgeable cross-contract namespace isolation!
#[derive(Clone, Debug)]
pub enum SystemPrimitivePayload {
    /// Updates account Passkey ring or activates the irreversible `pq_lock` quantum ratchet.
    RotateOrAddPasskey {
        new_cred: PasskeyCredential,
        enable_pq_lock: bool,
    },
    /// Transfers liquid `QTN` tokens (e.g., from Miner/Signer account to Enterprise CA user).
    TransferQtn {
        to: AccountId,
        amount_uqtn: u64,
    },
    /// Calls `dmsg-vault` on-chain module -> invokes `sys::pq_vetkd_derive` scoped to `"app:dmsg-vault"`.
    CallAppVaultDerive {
        identity_suffix: String,
        u_vec: Vec<WirePoly32>,
        tpk: PqTransportPublicKey,
    },
    /// Calls `timelock-seal` on-chain module -> enforces `current_height >= unlock_height` in contract
    /// BEFORE invoking `sys::pq_vetkd_derive` scoped to `"app:timelock-seal"`!
    CallTimelockDerive {
        unlock_height: u64,
        u_vec: Vec<WirePoly32>,
        tpk: PqTransportPublicKey,
    },
    /// Calls `x509-ca` on-chain module -> queues `sys::threshold_mldsa65_sign` for post-finality execution!
    RequestThresholdX509Cert {
        common_name: String,
        dns_san: String,
        subject_pk: [u8; PK_BYTES],
    },
}

#[derive(Clone, Debug)]
pub struct SignedPasskeyTx {
    pub sender: AccountId,
    pub cred_id: String,
    pub nonce: u64,
    pub payload: SystemPrimitivePayload,
    pub signature: Vec<u8>,
}

impl SignedPasskeyTx {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-PASSKEY-TX-V2|");
        sha3::Digest::update(&mut h, self.sender);
        sha3::Digest::update(&mut h, self.cred_id.as_bytes());
        sha3::Digest::update(&mut h, self.nonce.to_be_bytes());
        let tag = match &self.payload {
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred,
                enable_pq_lock,
            } => format!("ROTATE|{}|{}", new_cred.cred_id, enable_pq_lock),
            SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
                format!("XFER|{}|{}", hex::encode(to), amount_uqtn)
            }
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix, ..
            } => format!("VAULT_VETKD|{}", identity_suffix),
            SystemPrimitivePayload::CallTimelockDerive { unlock_height, .. } => {
                format!("TIMELOCK_VETKD|{}", unlock_height)
            }
            SystemPrimitivePayload::RequestThresholdX509Cert {
                common_name,
                dns_san,
                ..
            } => format!("X509_SIGN|{}|{}", common_name, dns_san),
        };
        sha3::Digest::update(&mut h, tag.as_bytes());
        sha3::Digest::finalize(h).into()
    }
}

/// Helper to sign a transaction with a Post-Quantum `COSE -49 (ML-DSA-65)` Passkey or simulated `COSE -7`.
pub fn sign_passkey_tx(
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    classical_secret: Option<&[u8; 32]>,
) -> SignedPasskeyTx {
    let mut tx = SignedPasskeyTx {
        sender,
        cred_id: cred_id.to_string(),
        nonce,
        payload,
        signature: Vec::new(),
    };
    let digest = tx.signing_digest();
    if let Some(sk) = mldsa_sk {
        let sig = sk
            .try_sign(&digest, b"webauthn-cose-49-mldsa65")
            .expect("sign COSE -49");
        tx.signature = sig.to_vec();
    } else if let Some(sec) = classical_secret {
        let mut h = <Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut h, b"CLASSICAL-ES256-SIM|");
        sha2::Digest::update(&mut h, sec);
        sha2::Digest::update(&mut h, digest);
        tx.signature = sha2::Digest::finalize(h).to_vec();
    }
    tx
}

/// Canonical Kernel Scoped Namespace Function (`sys::vetkd_full_scope`):
/// Prevents Contract A from ever deriving keys belonging to Contract B!
pub fn compute_kernel_vetkd_scope(caller_module_id: &str) -> String {
    format!("sys:vetkd::{}", caller_module_id)
}

/// Pending asynchronous threshold cryptography request queued inside Replicated State at finalized
/// Block `h` (exact counterpart to `dfinity/ic`'s `SignWithThresholdContext`), executed in Block `h + 1`!
#[derive(Clone, Debug)]
pub enum QueuedThresholdSyscall {
    VetKdDerive {
        call_id: u64,
        enqueued_height: u64,
        caller_account: AccountId,
        /// Kernel-enforced calling smart contract module ID!
        enforced_scope: String,
        identity: String,
        u_vec: Vec<WirePoly32>,
        tpk: PqTransportPublicKey,
    },
    ThresholdX509Sign {
        call_id: u64,
        enqueued_height: u64,
        caller_account: AccountId,
        serial_be: Vec<u8>,
        tbs_der: Vec<u8>,
    },
}

/// Asynchronous callback receipt delivered in Block `h + 1` once the 9-of-13 P2P cluster completes!
#[derive(Clone, Debug)]
pub enum ThresholdSyscallReceipt {
    VetKdDerived {
        call_id: u64,
        completed_height: u64,
        enforced_scope: String,
        identity: String,
        aggregated_share: AggregatedEncryptedVetKdShare,
    },
    X509CertificateIssued {
        call_id: u64,
        completed_height: u64,
        serial_hex: String,
        cert_der: Vec<u8>,
        winning_slot: usize,
    },
}

/// Anti-ASIC / Anti-Grover `Module-SIS` Lattice Proof-of-Work Solution (`A_h * v mod q` + Leading Zero Bits).
#[derive(Clone, Debug)]
pub struct LatticePowSeal {
    pub miner_account: AccountId,
    pub difficulty_bits: u32,
    /// Short ternary nonce vector `v in [-1, 1]^L` bound to block's random matrix `A_h`.
    pub short_vector_nonce: [Poly; L],
    pub pow_hash: Hash256,
    pub hash_attempts: u64,
}

#[derive(Clone, Debug)]
pub struct FinalizedPublicBlock {
    pub height: u64,
    pub prev_finalized_sig_hash: Hash256,
    pub tx_count: usize,
    pub quota_free_txs: usize,
    pub paid_burst_txs: usize,
    pub burned_uqtn: u64,
    pub miner_reward_uqtn: u64,
    pub signer_pool_uqtn: u64,
    pub archive_pool_uqtn: u64,
    pub pow_seal: LatticePowSeal,
    pub fast_plane_finality_sig: ConsensusBlockSignature,
    pub delivered_receipts: Vec<ThresholdSyscallReceipt>,
}

pub struct QuantumTrustChain {
    pub height: u64,
    pub pow_difficulty_bits: u32,
    pub total_liquid_and_locked_supply_uqtn: u64,
    pub cumulative_burned_uqtn: u64,
    pub accounts: BTreeMap<AccountId, PasskeyAccountState>,
    pub signer_pool_account: AccountId,
    pub archive_pool_account: AccountId,
    pub smt_ct: SparseMerklePkiTree,
    pub fast_consensus: FastConsensusPlane,
    pub p2p_cluster: NetworkedP2pCluster,
    pub ica_transcript: PqKeyTranscript,
    pub ica_dn: DistinguishedName,
    pub ica_ski: [u8; 20],
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
    pub vetkd_mpk: PqVetKdMasterPublicKey,
    pub public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    /// Requests committed in finalized Block `h`, awaiting post-finality P2P MPC execution for Block `h + 1`!
    pub pending_syscalls: Vec<QueuedThresholdSyscall>,
    pub completed_receipts: BTreeMap<u64, ThresholdSyscallReceipt>,
    pub finalized_chain: Vec<FinalizedPublicBlock>,
    next_call_id: u64,
    next_serial: u32,
    rng: ChaCha20Rng,
}

fn leading_zero_bits(hash: &Hash256) -> u32 {
    let mut zeros = 0u32;
    for &b in hash {
        if b == 0 {
            zeros += 8;
        } else {
            zeros += b.leading_zeros();
            break;
        }
    }
    zeros
}

impl QuantumTrustChain {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pow_difficulty_bits: u32,
        smt_ct: SparseMerklePkiTree,
        fast_consensus: FastConsensusPlane,
        p2p_cluster: NetworkedP2pCluster,
        ica_transcript: PqKeyTranscript,
        ica_dn: DistinguishedName,
        ica_ski: [u8; 20],
        root_cert_der: Vec<u8>,
        ica_cert_der: Vec<u8>,
        vetkd_mpk: PqVetKdMasterPublicKey,
        public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    ) -> Self {
        let signer_pool_account = [0xEE; 32];
        let archive_pool_account = [0xAA; 32];
        let mut accounts = BTreeMap::new();
        for sys_acct in [signer_pool_account, archive_pool_account] {
            accounts.insert(
                sys_acct,
                PasskeyAccountState {
                    account_id: sys_acct,
                    credentials: BTreeMap::new(),
                    pq_lock: true,
                    key_epoch: 1,
                    tx_nonce: 0,
                    locked_bond_uqtn: 0,
                    liquid_uqtn: 0,
                    last_quota_spent_height: 0,
                },
            );
        }

        let start_height = smt_ct.block_height;
        Self {
            height: start_height,
            pow_difficulty_bits,
            total_liquid_and_locked_supply_uqtn: 0,
            cumulative_burned_uqtn: 0,
            accounts,
            signer_pool_account,
            archive_pool_account,
            smt_ct,
            fast_consensus,
            p2p_cluster,
            ica_transcript,
            ica_dn,
            ica_ski,
            root_cert_der,
            ica_cert_der,
            vetkd_mpk,
            public_bundle_queue,
            pending_syscalls: Vec::new(),
            completed_receipts: BTreeMap::new(),
            finalized_chain: Vec::new(),
            next_call_id: 1,
            next_serial: 0x5000_0001,
            rng: ChaCha20Rng::seed_from_u64(2026_12_06_2030),
        }
    }

    /// Registers a genesis/faucet-funded Passkey Account (locking `10 QTN` bond to enable `1 Quota / block`).
    pub fn register_passkey_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        pq_lock: bool,
        locked_bond_uqtn: u64,
        initial_liquid_uqtn: u64,
    ) {
        let mut credentials = BTreeMap::new();
        credentials.insert(initial_cred.cred_id.clone(), initial_cred);
        self.total_liquid_and_locked_supply_uqtn += locked_bond_uqtn + initial_liquid_uqtn;
        self.accounts.insert(
            account_id,
            PasskeyAccountState {
                account_id,
                credentials,
                pq_lock,
                key_epoch: 1,
                tx_nonce: 0,
                locked_bond_uqtn,
                liquid_uqtn: initial_liquid_uqtn,
                last_quota_spent_height: 0,
            },
        );
    }

    fn verify_passkey_auth(&self, tx: &SignedPasskeyTx) -> Result<CosePasskeyAlg, String> {
        let acct = self
            .accounts
            .get(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        if tx.nonce != acct.tx_nonce + 1 {
            return Err(format!(
                "invalid tx nonce: expected {}, got {}",
                acct.tx_nonce + 1,
                tx.nonce
            ));
        }
        let cred = acct
            .credentials
            .get(&tx.cred_id)
            .ok_or_else(|| format!("credential '{}' not bound to account", tx.cred_id))?;

        // Enforce One-Way Quantum Ratchet (`pq_lock`): classical ES256 CANNOT mutate Passkey keyring!
        if acct.pq_lock
            && cred.alg == CosePasskeyAlg::Es256Classical
            && matches!(tx.payload, SystemPrimitivePayload::RotateOrAddPasskey { .. })
        {
            return Err(
                "QUANTUM_RATCHET_REJECTED: pq_lock is active; classical COSE -7 key cannot mutate Passkeys"
                    .into(),
            );
        }

        let digest = tx.signing_digest();
        match cred.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => {
                let pk_arr: [u8; PK_BYTES] = cred
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "bad ML-DSA-65 Passkey PK length")?;
                let sig_arr: [u8; SIG_BYTES] = tx
                    .signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| "bad ML-DSA-65 Passkey sig length")?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| "bad PK")?;
                if !pk.verify(&digest, &sig_arr, b"webauthn-cose-49-mldsa65") {
                    return Err("COSE -49 ML-DSA-65 Passkey signature invalid".into());
                }
            }
            CosePasskeyAlg::Es256Classical => {
                // Verify simulated ES256 tag `SHA256("CLASSICAL-ES256-SIM|" || secret_tag || digest)`
                // where `public_key_bytes` stores `secret_tag` in prototype test mode
                let mut h = <Sha256 as sha2::Digest>::new();
                sha2::Digest::update(&mut h, b"CLASSICAL-ES256-SIM|");
                sha2::Digest::update(&mut h, &cred.public_key_bytes);
                sha2::Digest::update(&mut h, digest);
                let expected = sha2::Digest::finalize(h);
                if tx.signature.as_slice() != expected.as_slice() {
                    return Err("COSE -7 ES256 Passkey signature invalid".into());
                }
            }
        }
        Ok(cred.alg)
    }

    /// Mines a real `Module-SIS` Lattice-PoW Seal: searches for a short ternary vector `v in [-1, 1]^5`
    /// such that `SHA3-256(prev_sig_hash || height || state_root || (A_h * v mod q))` has `>= difficulty_bits` leading zeros!
    fn solve_lattice_pow(
        &mut self,
        miner_account: AccountId,
        height: u64,
        prev_sig_hash: &Hash256,
        state_root: &Hash256,
    ) -> LatticePowSeal {
        let mut rho_h = [0u8; 32];
        let mut h_seed = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h_seed, b"QTN-LATTICE-POW-MATRIX|");
        sha3::Digest::update(&mut h_seed, prev_sig_hash);
        sha3::Digest::update(&mut h_seed, height.to_be_bytes());
        rho_h.copy_from_slice(&sha3::Digest::finalize(h_seed));
        let a_hat = expand_a(&rho_h);

        let mut attempts = 0u64;
        loop {
            attempts += 1;
            let v: [Poly; L] = core::array::from_fn(|_| {
                Poly(core::array::from_fn(|_| self.rng.random_range(-1i32..=1)))
            });
            let av: [Poly; K] = mat_vec_mul(&a_hat, &v);

            let mut hasher = <Sha3_256 as sha3::Digest>::new();
            sha3::Digest::update(&mut hasher, b"QTN-POW-HEADER-V2|");
            sha3::Digest::update(&mut hasher, miner_account);
            sha3::Digest::update(&mut hasher, prev_sig_hash);
            sha3::Digest::update(&mut hasher, state_root);
            for poly in &av {
                for &coeff in &poly.0[..32] {
                    sha3::Digest::update(&mut hasher, coeff.to_le_bytes());
                }
            }
            let pow_hash: Hash256 = sha3::Digest::finalize(hasher).into();
            if leading_zero_bits(&pow_hash) >= self.pow_difficulty_bits {
                return LatticePowSeal {
                    miner_account,
                    difficulty_bits: self.pow_difficulty_bits,
                    short_vector_nonce: v,
                    pow_hash,
                    hash_attempts: attempts,
                };
            }
        }
    }

    /// Produces, mines (`Lattice-PoW`), executes post-finality callbacks from `h - 1`, processes new
    /// Passkey transactions with `Quota / QTN` economics, and locks `43-of-64` BFT Finality for Block `h`!
    pub fn mine_and_finalize_block(
        &mut self,
        miner_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<FinalizedPublicBlock, String> {
        let new_height = self.height + 1;
        let prev_sig_hash: Hash256 = if let Some(last_blk) = self.finalized_chain.last() {
            let mut h = <Sha3_256 as sha3::Digest>::new();
            sha3::Digest::update(&mut h, last_blk.fast_plane_finality_sig.c_tilde);
            sha3::Digest::finalize(h).into()
        } else {
            [0u8; 32]
        };

        // =========================================================================
        // PHASE 1: Execute Post-Finality Threshold Syscalls queued in Block `h - 1`
        // (Guaranteed ZERO PoW reorg risk because Block `h - 1` already has 43-of-64 finality!)
        // =========================================================================
        let ready_syscalls = std::mem::take(&mut self.pending_syscalls);
        let mut delivered_receipts = Vec::with_capacity(ready_syscalls.len());
        let signer_quorum: Vec<NodeId> = (1..=9).collect();

        for call in ready_syscalls {
            match call {
                QueuedThresholdSyscall::VetKdDerive {
                    call_id,
                    enforced_scope,
                    identity,
                    u_vec,
                    tpk,
                    ..
                } => {
                    let agg = self.p2p_cluster.request_vetkd_aggregated_share(
                        call_id,
                        &enforced_scope,
                        &identity,
                        &signer_quorum,
                        &u_vec,
                        &tpk,
                    )?;
                    let rec = ThresholdSyscallReceipt::VetKdDerived {
                        call_id,
                        completed_height: new_height,
                        enforced_scope,
                        identity,
                        aggregated_share: agg,
                    };
                    self.completed_receipts.insert(call_id, rec.clone());
                    delivered_receipts.push(rec);
                }
                QueuedThresholdSyscall::ThresholdX509Sign {
                    call_id,
                    serial_be,
                    tbs_der,
                    ..
                } => {
                    let mut signed_opt = None;
                    while let Some(pub_b) = self.public_bundle_queue.pop_front() {
                        let shares = self.p2p_cluster.request_threshold_shares(
                            &pub_b,
                            &signer_quorum,
                            &tbs_der,
                        )?;
                        if let Ok(done) = aggregate_bundle_and_finalize(
                            &self.ica_transcript,
                            &pub_b,
                            &signer_quorum,
                            &shares,
                            None,
                            None,
                            &tbs_der,
                            b"",
                        ) {
                            signed_opt = Some((done.signature, done.winning_slot));
                            break;
                        }
                    }
                    let (sig, win_slot) =
                        signed_opt.ok_or("exhausted PreSignatureBundles in block execution")?;
                    let cert_der = assemble_x509_certificate_der(&tbs_der, &sig);
                    let rec = ThresholdSyscallReceipt::X509CertificateIssued {
                        call_id,
                        completed_height: new_height,
                        serial_hex: hex::encode(&serial_be),
                        cert_der,
                        winning_slot: win_slot,
                    };
                    self.completed_receipts.insert(call_id, rec.clone());
                    delivered_receipts.push(rec);
                }
            }
        }

        // =========================================================================
        // PHASE 2: Validate & Execute Block `h` Transactions + Dual-Token `Quota / QTN` Settlement
        // =========================================================================
        let mut quota_free_txs = 0usize;
        let mut paid_burst_txs = 0usize;
        let mut total_paid_fees_uqtn = 0u64;
        let mut accepted_txs = 0usize;

        for tx in candidate_txs {
            // 1. Verify Passkey signature & quantum ratchet (`pq_lock`)
            self.verify_passkey_auth(&tx)?;

            // 2. Determine burst fee price if account's 1-per-block Quota is already used
            let burst_price = match &tx.payload {
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::TransferQtn { .. } => FEE_LIGHT_STATE_UQTN,
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. } => FEE_PQ_VETKD_UQTN,
                SystemPrimitivePayload::RequestThresholdX509Cert { .. } => FEE_THRESHOLD_X509_UQTN,
            };

            // 3. Pre-validate smart contract business conditions BEFORE charging Quota/QTN!
            if let SystemPrimitivePayload::CallTimelockDerive { unlock_height, .. } = &tx.payload {
                if new_height < *unlock_height {
                    return Err(format!(
                        "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                        new_height, unlock_height
                    ));
                }
            }
            if let SystemPrimitivePayload::TransferQtn { amount_uqtn, .. } = &tx.payload {
                let avail_quota = self.accounts[&tx.sender].available_quota_at(new_height);
                let needed = amount_uqtn + if avail_quota == 0 { burst_price } else { 0 };
                if self.accounts[&tx.sender].liquid_uqtn < needed {
                    return Err("insufficient liquid QTN for transfer".into());
                }
            }

            // 4. Charge `1 Free Quota` (if unused in Block `new_height`) OR charge `burst_price` in `QTN`!
            {
                let acct = self.accounts.get_mut(&tx.sender).unwrap();
                if acct.available_quota_at(new_height) == 1 {
                    acct.last_quota_spent_height = new_height;
                    quota_free_txs += 1;
                } else {
                    if acct.liquid_uqtn < burst_price {
                        return Err(format!(
                            "QUOTA_EXHAUSTED_IN_BLOCK: 2nd+ op requires {} uQTN, account has {}",
                            burst_price, acct.liquid_uqtn
                        ));
                    }
                    acct.liquid_uqtn -= burst_price;
                    total_paid_fees_uqtn += burst_price;
                    paid_burst_txs += 1;
                }
                acct.tx_nonce += 1;
            }

            // 5. Execute State Transition & Enqueue Threshold Syscalls with Enforced Module Scope!
            match tx.payload {
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    let acct = self.accounts.get_mut(&tx.sender).unwrap();
                    acct.credentials.insert(new_cred.cred_id.clone(), new_cred);
                    if enable_pq_lock {
                        acct.pq_lock = true; // Irreversible one-way quantum ratchet!
                    }
                    acct.key_epoch += 1;
                }
                SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
                    self.accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= amount_uqtn;
                    self.accounts
                        .entry(to)
                        .or_insert(PasskeyAccountState {
                            account_id: to,
                            credentials: BTreeMap::new(),
                            pq_lock: false,
                            key_epoch: 1,
                            tx_nonce: 0,
                            locked_bond_uqtn: 0,
                            liquid_uqtn: 0,
                            last_quota_spent_height: 0,
                        })
                        .liquid_uqtn += amount_uqtn;
                }
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    u_vec,
                    tpk,
                } => {
                    let call_id = self.next_call_id;
                    self.next_call_id += 1;
                    // Kernel forcibly scopes this call to `"sys:vetkd::dmsg-vault"`!
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", hex::encode(&tx.sender[..8]), identity_suffix);
                    self.pending_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        u_vec,
                        tpk,
                    });
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    u_vec,
                    tpk,
                } => {
                    let call_id = self.next_call_id;
                    self.next_call_id += 1;
                    // Kernel forcibly scopes this call to `"sys:vetkd::timelock-seal"`!
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    self.pending_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        u_vec,
                        tpk,
                    });
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    common_name,
                    dns_san,
                    subject_pk,
                } => {
                    let call_id = self.next_call_id;
                    self.next_call_id += 1;
                    let serial_be = self.next_serial.to_be_bytes().to_vec();
                    self.next_serial += 1;

                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(&subject_pk)).into();
                    let smt_key = cert_smt_key(&self.ica_ski, &serial_be);
                    let subj_dn = DistinguishedName {
                        country: "SG".into(),
                        organization: "QuantumTrust Passkey Subscriber".into(),
                        common_name,
                    };
                    self.smt_ct.upsert_record(
                        smt_key,
                        CtCertRecord {
                            serial_bytes: serial_be.clone(),
                            subject_dn: subj_dn.display_dn(),
                            spki_sha256,
                            logged_at_height: new_height,
                            updated_at_height: new_height,
                            status: CertLifecycleStatus::Active,
                        },
                        new_height,
                    );
                    let smt_proof = self.smt_ct.generate_proof(&smt_key);
                    let tbs_der = build_tbs_certificate_der(&TbsCertParams {
                        serial_be: serial_be.clone(),
                        issuer: self.ica_dn.clone(),
                        subject: subj_dn,
                        not_before_utc: "261206000000Z".into(),
                        not_after_utc: "271206000000Z".into(),
                        subject_pk,
                        issuer_ski: self.ica_ski,
                        profile: CertProfile::EndEntityTlsAndEmail,
                        dns_sans: vec![dns_san],
                        email_sans: vec![],
                        smt_ct_proof_bytes: Some(smt_proof.to_bytes()),
                    });
                    self.pending_syscalls
                        .push(QueuedThresholdSyscall::ThresholdX509Sign {
                            call_id,
                            enqueued_height: new_height,
                            caller_account: tx.sender,
                            serial_be,
                            tbs_der,
                        });
                }
            }
            accepted_txs += 1;
        }

        // =========================================================================
        // PHASE 3: EIP-1559 50% Fee Burn + 40% Miner / 45% Signer / 15% Archive Split
        // =========================================================================
        let burned_uqtn = total_paid_fees_uqtn / 2;
        let fee_to_pool = total_paid_fees_uqtn - burned_uqtn;
        let distributable_pool = BASE_BLOCK_REWARD_UQTN + fee_to_pool;

        let miner_reward_uqtn = distributable_pool * 40 / 100;
        let signer_pool_uqtn = distributable_pool * 45 / 100;
        let archive_pool_uqtn = distributable_pool - miner_reward_uqtn - signer_pool_uqtn;

        self.accounts
            .entry(miner_account)
            .or_insert(PasskeyAccountState {
                account_id: miner_account,
                credentials: BTreeMap::new(),
                pq_lock: true,
                key_epoch: 1,
                tx_nonce: 0,
                locked_bond_uqtn: 0,
                liquid_uqtn: 0,
                last_quota_spent_height: 0,
            })
            .liquid_uqtn += miner_reward_uqtn;
        self.accounts
            .get_mut(&self.signer_pool_account)
            .unwrap()
            .liquid_uqtn += signer_pool_uqtn;
        self.accounts
            .get_mut(&self.archive_pool_account)
            .unwrap()
            .liquid_uqtn += archive_pool_uqtn;

        self.total_liquid_and_locked_supply_uqtn = self
            .total_liquid_and_locked_supply_uqtn
            + BASE_BLOCK_REWARD_UQTN
            - burned_uqtn;
        self.cumulative_burned_uqtn += burned_uqtn;

        // =========================================================================
        // PHASE 4: `Module-SIS` Lattice-PoW Mining + `43-of-64` Single-Slot BFT Finality!
        // =========================================================================
        let state_root = self.smt_ct.root();
        let pow_seal = self.solve_lattice_pow(miner_account, new_height, &prev_sig_hash, &state_root);

        let consensus_quorum: Vec<u32> = (1..=self.fast_consensus.pk.threshold as u32).collect();
        let r1 = self
            .fast_consensus
            .preprocess_round1(&consensus_quorum, &mut self.rng);
        let fast_plane_finality_sig =
            self.fast_consensus
                .certify_block_root(r1, new_height, state_root);

        self.height = new_height;
        let blk = FinalizedPublicBlock {
            height: new_height,
            prev_finalized_sig_hash: prev_sig_hash,
            tx_count: accepted_txs,
            quota_free_txs,
            paid_burst_txs,
            burned_uqtn,
            miner_reward_uqtn,
            signer_pool_uqtn,
            archive_pool_uqtn,
            pow_seal,
            fast_plane_finality_sig,
            delivered_receipts,
        };
        self.finalized_chain.push(blk.clone());
        Ok(blk)
    }
}
