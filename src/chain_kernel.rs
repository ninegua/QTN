//! QuantumTrust Network Sovereign Self-Sustaining PoS-BFT PKI Chain Kernel (`v0.3.0`).
//!
//! ## Architecture & Economic Upgrades over v0.2.1
//! 1. **Service-Staked PoS-BFT (Removed PoW 40% Energy Bleed)**: Block production and finality are
//!    secured by `QTN`-staked L1 validators performing *useful* PKI work (multi-vantage dACME
//!    verification, MTC mirroring, BFT finality). Distributable revenue splits **40% L1 Validators
//!    & dACME Attestors / 45% L2 Threshold-HSM Signers / 15% MTC-CT Archive & Cosigners**, plus
//!    on-chain validator **slashing** funding a PKI Misissuance Insurance Pool.
//! 2. **Sybil-Invariant Proportional Weighted `Quota` Energy Pool**: Replaces the exploitable
//!    fixed `1 Quota / block` per `10 QTN` account. Each epoch (`43,200` 2s blocks = 24h), bonded
//!    accounts earn **`ENERGY_UNITS_PER_QTN_PER_EPOCH = 2` points per whole bonded `QTN`** —
//!    splitting `100 QTN` across `10` accounts yields the **exact same `200` energy points**!
//!    Operations consume resource-weighted energy (`1 / 5 / 10 / 50 / 100 pt`), unbonding enforces
//!    a **14-day cooldown**, and heavy MPC syscalls carry a **mandatory floor burn** so `QTN`
//!    value capture cannot be zeroed out by Sybil staking.
//! 3. **Emission Halving + Tail Floor + Web2 Sponsor Buyback-and-Burn**: Supports genesis `8.0 QTN`
//!    emission halving down to `1.0 QTN` tail emission, plus `record_fiat_sponsor_burn()`.
//!
//! ## Security Fixes over v0.2.1
//! - **Real NIST P-256 ECDSA (`p256`)** for `COSE -7 (ES256)` Passkeys (no more SHA-256 secret tag).
//! - **Corrected `RFC 9964`** citation for `COSE -49 (ML-DSA-65)` (was mis-cited as `RFC 9864`).
//! - **Complete length-prefixed `signing_digest(chain_id)`** covering every byte of every payload
//!   variant (including `new_cred.alg`, `new_cred.public_key_bytes`, `subject_pk`, full `ciphertext`,
//!   and `tpk`).
//! - **Complete `pq_lock` quantum ratchet**: Once enabled, `COSE -7 (ES256)` is permanently barred
//!   from **ALL** state-mutating operations (transfers, unbonding, `vetKD`, X.509 issuance, rotation).
//! - **On-chain `dACME` quorum enforcement** inside `RequestThresholdX509Cert` for EVERY DNS SAN.
//! - **Atomic transactional block execution** (rollback on any failed transaction, zero partial
//!   mutation, checked `u64` arithmetic everywhere).
//! - **Comprehensive `block_state_root`** (SMT-CT + accounts + txs + pending syscalls + receipts +
//!   supply/burn) + standalone **`verify_finalized_block()`**.
//! - **90-day leaf validity** (`<= 100-day` Chrome 2027 cap), **126-bit random serials**, pure
//!   `serverAuth` EKU, and **OS CSPRNG** (`os_seeded_rng()`).

pub use crate::account_id::{
    canonicalize_public_key_bytes, derive_account_id, serde_u128_nonce, try_derive_user_account_id,
    validate_canonical_public_key_bytes, verify_user_account_derivation, AccountId,
    AccountIdDeriver, AccountIdError,
};
use crate::dkg::PqKeyTranscript;
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, FastConsensusPlane};
use crate::mtc_cqrp::DEFAULT_LEAF_VALIDITY_BLOCKS;
use crate::p2p_node::{is_safe_dns_name, NetworkedP2pCluster};
use crate::pki_chain::{
    DAcmeReplicaAttestation, RootTrack, DEFAULT_PUBLIC_CRL_URL, DEFAULT_PUBLIC_ICA_URL,
};
use crate::pq_vetkd::{
    verify_ciphertext_zk_proof, AggregatedEncryptedVetKdShare, PqTransportPublicKey,
    PqVetKdCiphertext, PqVetKdMasterPublicKey,
};
use crate::ring::{os_seeded_rng, PK_BYTES, SIG_BYTES};
use crate::shamir::NodeId;
use crate::signer::aggregate_bundle_and_finalize;
use crate::smt_ct::{
    cert_smt_key, CertLifecycleStatus, CtCertRecord, Hash256, SmtTreeSnapshot, SparseMerklePkiTree,
};
use crate::stash::{NonceSamplingMode, PqPreSignatureStash, PreSignatureBundlePublic};
use crate::time_util::{leaf_validity_window, DEFAULT_LEAF_VALIDITY_DAYS};
use crate::x509::{
    assemble_x509_certificate_der, build_tbs_certificate_der, encode_spki_ml_dsa_65,
    generate_random_serial_16, CertProfile, DistinguishedName, TbsCertParams,
};
use cbor2::Cbor;
use cose2::{iana as cose_iana, Error as CoseError, Key as CoseKey, Label as CoseLabel, Sign1Message};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use p256::ecdsa::signature::{Signer as P256Signer, Verifier as P256Verifier};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::EncodedPoint;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha2::Sha256;
use sha3::Sha3_256;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const DEFAULT_CHAIN_ID: &str = "qtn-sovereign-devnet-5";

/// Fixed-point token precision: `1 QTN = 1_000_000 micro-QTN (uQTN)`.
pub const MICRO_QTN: u64 = 1_000_000;
/// Recommended minimum refundable stake bond: `10.0 QTN` (= `20` energy points per 24h epoch).
pub const ACCOUNT_STAKE_BOND_UQTN: u64 = 10 * MICRO_QTN;
/// Genesis block base emission: `8.0 QTN`.
pub const BASE_BLOCK_REWARD_UQTN: u64 = 8 * MICRO_QTN;
/// Tail perpetual block emission floor: `1.0 QTN`.
pub const TAIL_BLOCK_REWARD_UQTN: u64 = 1 * MICRO_QTN;
/// Halving interval (~2 years at 2s/block).
pub const HALVING_INTERVAL_BLOCKS: u64 = 31_536_000;

/// Proportional `Quota` energy reset window (`24 hours` = `43,200` 2s blocks).
pub const QUOTA_EPOCH_BLOCKS: u64 = 43_200;
/// Unbonding cooldown period (`14 days` = `604,800` 2s blocks) preventing stake-and-drain attacks.
pub const UNBOND_COOLDOWN_BLOCKS: u64 = 14 * QUOTA_EPOCH_BLOCKS;
/// Linearly proportional energy accrual: `2` points per whole bonded `QTN` per 24h epoch.
/// (Splitting `100 QTN` across 10 accounts gives `10 * 20 = 200` pts == `1 * 200` pts — 1x Sybil invariant!)
pub const ENERGY_UNITS_PER_QTN_PER_EPOCH: u64 = 2;

// Resource-weighted energy costs (no more 20x cost inversion!)
pub const ENERGY_COST_LIGHT_STATE: u64 = 1;
pub const ENERGY_COST_MTC_ENTRY: u64 = 5;
pub const ENERGY_COST_REVOCATION: u64 = 10;
pub const ENERGY_COST_PQ_VETKD: u64 = 50;
pub const ENERGY_COST_THRESHOLD_X509: u64 = 100;

// Burst QTN prices (paid when epoch energy quota is insufficient; 50% burned, 50% to pools)
pub const FEE_LIGHT_STATE_UQTN: u64 = 50_000; // 0.05 QTN
pub const FEE_MTC_ENTRY_UQTN: u64 = 100_000; // 0.10 QTN
pub const FEE_REVOCATION_UQTN: u64 = 200_000; // 0.20 QTN
pub const FEE_PQ_VETKD_UQTN: u64 = 500_000; // 0.50 QTN
pub const FEE_THRESHOLD_X509_UQTN: u64 = 1_000_000; // 1.00 QTN

// Mandatory floor burn (100% permanently burned even when using staked energy on heavy MPC syscalls)
pub const FLOOR_BURN_VETKD_UQTN: u64 = 50_000; // 0.05 QTN
pub const FLOOR_BURN_X509_UQTN: u64 = 100_000; // 0.10 QTN

// `AccountId` is re-exported from `crate::account_id` (16-byte strongly-typed newtype).

/// Computes deterministic epoch-halving base block emission down to `TAIL_BLOCK_REWARD_UQTN`.
pub fn block_base_emission_uqtn(height: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL_BLOCKS;
    if halvings >= 64 {
        return TAIL_BLOCK_REWARD_UQTN;
    }
    (BASE_BLOCK_REWARD_UQTN >> halvings).max(TAIL_BLOCK_REWARD_UQTN)
}

/// COSE Algorithm Identifiers supporting WebAuthn transition to Post-Quantum (`RFC 9964`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CosePasskeyAlg {
    /// Classical WebAuthn `ES256` (NIST P-256 ECDSA, COSE alg `-7`) for legacy device onboarding.
    Es256Classical = -7,
    /// Post-Quantum WebAuthn / Hardware Passkey `ML-DSA-65` (COSE alg `-49`, IETF **RFC 9964**).
    MlDsa65PostQuantum = -49,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PasskeyCredential {
    #[cbor(key = 1)]
    pub cred_id: String,
    #[cbor(key = 2)]
    pub alg: CosePasskeyAlg,
    /// `MlDsa65PostQuantum`: exact 1,952 B FIPS 204 PK.
    /// `Es256Classical`: canonical 33 B compressed SEC1 encoded NIST P-256 verifying key (`0x02`/`0x03`).
    #[cbor(key = 3)]
    pub public_key_bytes: ByteBuf,
}

impl PasskeyCredential {
    /// Encodes this Passkey credential as a canonical RFC 9052 / RFC 9964 `COSE_Key` CBOR map:
    /// - `COSE -49 (ML-DSA-65)`: `kty = AKP (7)`, `alg = -49`, `pub (-1) = 1952 B` (RFC 9964)
    /// - `COSE -7 (ES256)`: `kty = EC2 (2)`, `alg = -7`, `crv (-1) = P-256 (1)`, `x (-2)`, `y (-3)`
    pub fn to_cose_key_cbor(&self) -> Result<Vec<u8>, String> {
        let mut key = CoseKey::new();
        key.set_kid(self.cred_id.as_bytes().to_vec());
        match self.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => {
                if self.public_key_bytes.len() != PK_BYTES {
                    return Err("invalid ML-DSA-65 public key length for COSE_Key AKP".into());
                }
                key.set_kty(cose_iana::KeyTypeAKP);
                key.set_alg(cose_iana::AlgorithmML_DSA_65);
                key.0
                    .insert(cose_iana::AKPKeyParameterPub, self.public_key_bytes.to_vec());
            }
            CosePasskeyAlg::Es256Classical => {
                let vk = P256VerifyingKey::from_sec1_bytes(&self.public_key_bytes)
                    .map_err(|_| "invalid NIST P-256 SEC1 public key for COSE_Key EC2")?;
                let pt = vk.to_encoded_point(false);
                let x = pt.x().ok_or("missing P-256 x coordinate")?;
                let y = pt.y().ok_or("missing P-256 y coordinate")?;
                key.set_kty(cose_iana::KeyTypeEC2);
                key.set_alg(cose_iana::AlgorithmES256);
                key.0
                    .insert(cose_iana::EC2KeyParameterCrv, cose_iana::EllipticCurveP_256);
                key.0.insert(cose_iana::EC2KeyParameterX, x.to_vec());
                key.0.insert(cose_iana::EC2KeyParameterY, y.to_vec());
            }
        }
        key.to_vec().map_err(|e| format!("COSE_Key encode error: {}", e))
    }

    /// Decodes a canonical RFC 9052 / RFC 9964 `COSE_Key` CBOR byte slice back into `PasskeyCredential`.
    pub fn from_cose_key_cbor(cbor_bytes: &[u8]) -> Result<Self, String> {
        let key = CoseKey::from_slice(cbor_bytes)
            .map_err(|e| format!("COSE_Key decode error: {}", e))?;
        let kid_bytes = key
            .kid()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing kid")?;
        let cred_id = String::from_utf8(kid_bytes.to_vec())
            .map_err(|_| "COSE_Key kid is not valid UTF-8")?;
        let kty = key
            .kty()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing kty")?;
        let alg = key
            .alg()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing alg")?;

        if kty == CoseLabel::Int(cose_iana::KeyTypeAKP)
            && alg == CoseLabel::Int(cose_iana::AlgorithmML_DSA_65)
        {
            let pub_bytes = key
                .0
                .get_bytes(cose_iana::AKPKeyParameterPub)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key AKP missing pub (-1)")?;
            let pk_arr: [u8; PK_BYTES] = pub_bytes
                .try_into()
                .map_err(|_| "COSE_Key AKP pub must be 1952 bytes")?;
            ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| "malformed ML-DSA-65 public key in COSE_Key")?;
            Ok(Self {
                cred_id,
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(pk_arr.to_vec()),
            })
        } else if kty == CoseLabel::Int(cose_iana::KeyTypeEC2)
            && alg == CoseLabel::Int(cose_iana::AlgorithmES256)
        {
            let crv = key
                .0
                .get_label(cose_iana::EC2KeyParameterCrv)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing crv (-1)")?;
            if crv != CoseLabel::Int(cose_iana::EllipticCurveP_256) {
                return Err("COSE_Key EC2 must use P-256 (crv = 1)".into());
            }
            let x = key
                .0
                .get_bytes(cose_iana::EC2KeyParameterX)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing x (-2)")?;
            let y = key
                .0
                .get_bytes(cose_iana::EC2KeyParameterY)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing y (-3)")?;
            let x_arr: [u8; 32] = x.try_into().map_err(|_| "P-256 x must be 32 bytes")?;
            let y_arr: [u8; 32] = y.try_into().map_err(|_| "P-256 y must be 32 bytes")?;
            let pt = EncodedPoint::from_affine_coordinates(&x_arr.into(), &y_arr.into(), false);
            let vk = P256VerifyingKey::from_encoded_point(&pt)
                .map_err(|_| "invalid P-256 point in COSE_Key")?;
            Ok(Self {
                cred_id,
                alg: CosePasskeyAlg::Es256Classical,
                public_key_bytes: ByteBuf::from(vk.to_encoded_point(true).as_bytes().to_vec()),
            })
        } else {
            Err("unsupported COSE_Key (kty, alg) combination".into())
        }
    }
}

/// Unified On-Chain Account Abstraction State with Irreversible Quantum Ratchet (`pq_lock`),
/// Proportional Weighted `Quota` Energy, and 14-Day Unbonding Queue.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AccountState {
    #[cbor(key = 1)]
    pub account_id: AccountId,
    #[cbor(key = 2)]
    pub credentials: BTreeMap<String, PasskeyCredential>,
    /// Once `true`, classical `COSE -7 (ES256)` Passkeys are permanently barred from **ALL** txs
    /// and ACME v2 requests!
    #[cbor(key = 3)]
    pub pq_lock: bool,
    #[cbor(key = 4)]
    pub key_epoch: u64,
    #[cbor(key = 5)]
    pub tx_nonce: u64,
    /// Active self-bonded stake earning proportional energy points each 24h epoch.
    #[cbor(key = 6)]
    pub locked_bond_uqtn: u64,
    /// Active stake delegated to L1 PoS-BFT validators (earns staking yield, 14-day unbond cooldown).
    #[cbor(key = 7)]
    #[serde(default)]
    pub delegated_uqtn: u64,
    /// Stake currently cooling down for 14 days (earns ZERO energy).
    #[cbor(key = 8)]
    pub unbonding_uqtn: u64,
    #[cbor(key = 9)]
    pub unbond_unlock_height: u64,
    /// Transferable, accumulable `QTN` balance.
    #[cbor(key = 10)]
    pub liquid_uqtn: u64,
    /// Epoch index (`height / QUOTA_EPOCH_BLOCKS`) of `energy_spent_in_epoch`.
    #[cbor(key = 11)]
    pub last_energy_epoch: u64,
    /// Weighted energy points already consumed in `last_energy_epoch`.
    #[cbor(key = 12)]
    pub energy_spent_in_epoch: u64,
    /// Optional recovery guardian account (protects `pq_lock` users against sole-device loss).
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_account: Option<AccountId>,
}

/// Compatibility alias for [`AccountState`].
pub type PasskeyAccountState = AccountState;

impl AccountState {
    /// Maximum energy points this account receives per 24h epoch — strictly linear in `locked_bond_uqtn`!
    pub fn max_epoch_energy(&self) -> u64 {
        (self.locked_bond_uqtn / MICRO_QTN).saturating_mul(ENERGY_UNITS_PER_QTN_PER_EPOCH)
    }

    /// Remaining weighted energy quota available at `current_height` (resets each `QUOTA_EPOCH_BLOCKS`).
    pub fn available_energy_at(&self, current_height: u64) -> u64 {
        let epoch = current_height / QUOTA_EPOCH_BLOCKS;
        let max_e = self.max_epoch_energy();
        if self.last_energy_epoch < epoch {
            max_e
        } else {
            max_e.saturating_sub(self.energy_spent_in_epoch)
        }
    }

    fn consume_energy(&mut self, current_height: u64, cost: u64) -> bool {
        let epoch = current_height / QUOTA_EPOCH_BLOCKS;
        if self.last_energy_epoch < epoch {
            self.last_energy_epoch = epoch;
            self.energy_spent_in_epoch = 0;
        }
        let avail = self.max_epoch_energy().saturating_sub(self.energy_spent_in_epoch);
        if avail >= cost {
            self.energy_spent_in_epoch += cost;
            true
        } else {
            false
        }
    }

    fn canonical_hash(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-ACCT-V5|");
        sha3::Digest::update(&mut h, self.account_id.as_bytes());
        sha3::Digest::update(&mut h, [u8::from(self.pq_lock)]);
        sha3::Digest::update(&mut h, self.key_epoch.to_be_bytes());
        sha3::Digest::update(&mut h, self.tx_nonce.to_be_bytes());
        sha3::Digest::update(&mut h, self.locked_bond_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.delegated_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.unbonding_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.unbond_unlock_height.to_be_bytes());
        sha3::Digest::update(&mut h, self.liquid_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.last_energy_epoch.to_be_bytes());
        sha3::Digest::update(&mut h, self.energy_spent_in_epoch.to_be_bytes());
        match self.guardian_account {
            Some(g) => {
                sha3::Digest::update(&mut h, [1u8]);
                sha3::Digest::update(&mut h, g);
            }
            None => sha3::Digest::update(&mut h, [0u8]),
        }
        sha3::Digest::update(&mut h, (self.credentials.len() as u32).to_be_bytes());
        for (cid, cred) in &self.credentials {
            sha3::Digest::update(&mut h, (cid.len() as u32).to_be_bytes());
            sha3::Digest::update(&mut h, cid.as_bytes());
            sha3::Digest::update(&mut h, (cred.alg as i32).to_be_bytes());
            sha3::Digest::update(&mut h, (cred.public_key_bytes.len() as u32).to_be_bytes());
            sha3::Digest::update(&mut h, &cred.public_key_bytes);
        }
        sha3::Digest::finalize(h).into()
    }
}

/// First-class On-Chain System Primitives (`sys::qtn`).
/// Calling module scope (`caller_module_id`) is kernel-injected — never user-spoofable.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SystemPrimitivePayload {
    /// Adds/rotates a Passkey credential or irreversibly enables `pq_lock`.
    RotateOrAddPasskey {
        #[cbor(key = 1)]
        new_cred: PasskeyCredential,
        #[cbor(key = 2)]
        enable_pq_lock: bool,
    },
    /// Revokes a lost/compromised Passkey credential (refuses to remove the last credential, or the
    /// last `COSE -49 ML-DSA-65` credential when `pq_lock == true`).
    RevokePasskey {
        #[cbor(key = 3)]
        cred_id: String,
    },
    /// Configures or clears an optional recovery guardian account.
    SetGuardianRecovery {
        #[cbor(key = 4)]
        guardian_account: Option<AccountId>,
    },
    /// Opens and funds a brand-new unified account directly from `sender`'s liquid balance
    /// (zero unbacked inflation; strict supply conservation).
    ///
    /// Enforces:
    /// 1. `initial_cred` uses canonical public key encoding (33 B compressed SEC1 for `ES256`).
    /// 2. `new_account_id == derive_account_id(initial_cred.alg, &initial_cred.public_key_bytes, derivation_nonce)`.
    /// 3. `!new_account_id.is_system_reserved()` (`> u32::MAX`) and not already occupied.
    /// 4. Mandatory RFC 9052 `COSE_Sign1` Proof-of-Possession (`initial_pop`) signed by `initial_cred`.
    RegisterAccount {
        #[cbor(key = 5)]
        new_account_id: AccountId,
        #[cbor(key = 6)]
        initial_cred: PasskeyCredential,
        #[cbor(key = 7)]
        #[serde(with = "serde_u128_nonce")]
        derivation_nonce: u128,
        #[cbor(key = 8)]
        initial_pop: ByteBuf,
        #[cbor(key = 9)]
        pq_lock: bool,
        #[cbor(key = 10)]
        initial_bond_uqtn: u64,
        #[cbor(key = 11)]
        initial_liquid_uqtn: u64,
    },
    /// Transfers liquid `QTN` tokens.
    TransferQtn {
        #[cbor(key = 12)]
        to: AccountId,
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Moves liquid `QTN` into bonded stake (`locked_bond_uqtn`), immediately increasing
    /// proportional `Quota` energy (`2 pt / QTN / 24h epoch`).
    BondStake {
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Delegates liquid `QTN` to an L1 PoS-BFT validator account.
    DelegateStake {
        #[cbor(key = 14)]
        validator_account: AccountId,
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Undelegates stake from a validator into the 14-day unbonding cooldown queue.
    UndelegateStake {
        #[cbor(key = 14)]
        validator_account: AccountId,
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Initiates refundable bond withdrawal (enters 14-day cooldown; stops earning energy immediately).
    InitiateUnbond {
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Claims cooled-down unbonded `QTN` once `height >= unbond_unlock_height`.
    ClaimUnbonded,
    /// Web2 fiat/USDC sponsor buyback-and-burn transaction permanently burning `amount_uqtn`.
    SponsorEabFeeBurn {
        #[cbor(key = 15)]
        sponsor_ref: String,
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Invokes `sys::pq_vetkd_derive` scoped to `"sys:vetkd::dmsg-vault"` (requires valid ZK proof).
    CallAppVaultDerive {
        #[cbor(key = 16)]
        identity_suffix: String,
        #[cbor(key = 17)]
        ciphertext: PqVetKdCiphertext,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
    },
    /// Invokes `sys::pq_vetkd_derive` scoped to `"sys:vetkd::timelock-seal"` if `height >= unlock_height`.
    CallTimelockDerive {
        #[cbor(key = 19)]
        unlock_height: u64,
        #[cbor(key = 17)]
        ciphertext: PqVetKdCiphertext,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
    },
    /// Registers a native or CQRP MTC leaf entry in the Sparse Merkle CT tree (`<= 100-day` expiry).
    RegisterMtcCert {
        #[cbor(key = 20)]
        root_track: RootTrack,
        #[cbor(key = 21)]
        identity_uri: String,
        #[cbor(key = 22)]
        spki_sha256: ByteArray<32>,
    },
    /// High-priority emergency certificate revocation (caller must own the certificate).
    RevokeCert {
        #[cbor(key = 23)]
        serial_be: ByteBuf,
        #[cbor(key = 24)]
        reason_code: u8,
        #[cbor(key = 25)]
        revocation_utc: String,
    },
    /// Queues post-finality `9-of-13` `ML-DSA-65` X.509 signing (REQUIRES `>= threshold` verified
    /// `dACME` validator signatures for EVERY DNS SAN!).
    RequestThresholdX509Cert {
        #[cbor(key = 26)]
        common_name: String,
        #[cbor(key = 27)]
        dns_sans: Vec<String>,
        #[cbor(key = 28)]
        subject_pk: ByteArray<PK_BYTES>,
        #[cbor(key = 29)]
        dacme_attestations: Vec<DAcmeReplicaAttestation>,
    },
}

fn hash_str(h: &mut Sha3_256, s: &str) {
    sha3::Digest::update(h, (s.len() as u32).to_be_bytes());
    sha3::Digest::update(h, s.as_bytes());
}

fn hash_bytes(h: &mut Sha3_256, b: &[u8]) {
    sha3::Digest::update(h, (b.len() as u64).to_be_bytes());
    sha3::Digest::update(h, b);
}

fn hash_vetkd_ct_and_tpk(h: &mut Sha3_256, ct: &PqVetKdCiphertext, tpk: &PqTransportPublicKey) {
    hash_str(h, &ct.canister_scope);
    hash_str(h, &ct.identity);
    sha3::Digest::update(h, (ct.u_vec.len() as u32).to_be_bytes());
    for p in &ct.u_vec {
        sha3::Digest::update(h, (p.0.len() as u32).to_be_bytes());
        for &c in &p.0 {
            sha3::Digest::update(h, c.to_le_bytes());
        }
    }
    for &c in &ct.v_poly.0 {
        sha3::Digest::update(h, c.to_le_bytes());
    }
    hash_bytes(h, &ct.encrypted_payload);
    sha3::Digest::update(h, *ct.bchk_cca_tag);
    sha3::Digest::update(h, *ct.zk_proof.c_hash);
    for vec_group in [&ct.zk_proof.t_zk, &ct.zk_proof.z_r, &ct.zk_proof.z_e] {
        sha3::Digest::update(h, (vec_group.len() as u32).to_be_bytes());
        for p in vec_group {
            for &c in &p.0 {
                sha3::Digest::update(h, c.to_le_bytes());
            }
        }
    }
    sha3::Digest::update(h, *tpk.rho_tpk);
    sha3::Digest::update(h, (tpk.b_tpk.len() as u32).to_be_bytes());
    for p in &tpk.b_tpk {
        for &c in &p.0 {
            sha3::Digest::update(h, c.to_le_bytes());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedPasskeyTx {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub sender: AccountId,
    #[cbor(key = 3)]
    pub cred_id: String,
    #[cbor(key = 4)]
    pub nonce: u64,
    #[cbor(key = 5)]
    pub payload: SystemPrimitivePayload,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
}

impl SignedPasskeyTx {
    /// Complete, length-prefixed canonical transaction digest covering EVERY payload field!
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-PASSKEY-TX-V5|");
        hash_str(&mut h, &self.chain_id);
        sha3::Digest::update(&mut h, self.sender.as_bytes());
        hash_str(&mut h, &self.cred_id);
        sha3::Digest::update(&mut h, self.nonce.to_be_bytes());

        match &self.payload {
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred,
                enable_pq_lock,
            } => {
                sha3::Digest::update(&mut h, [0x01]);
                hash_str(&mut h, &new_cred.cred_id);
                sha3::Digest::update(&mut h, (new_cred.alg as i32).to_be_bytes());
                hash_bytes(&mut h, &new_cred.public_key_bytes);
                sha3::Digest::update(&mut h, [u8::from(*enable_pq_lock)]);
            }
            SystemPrimitivePayload::RevokePasskey { cred_id } => {
                sha3::Digest::update(&mut h, [0x0A]);
                hash_str(&mut h, cred_id);
            }
            SystemPrimitivePayload::SetGuardianRecovery { guardian_account } => {
                sha3::Digest::update(&mut h, [0x0B]);
                match guardian_account {
                    Some(g) => {
                        sha3::Digest::update(&mut h, [1u8]);
                        sha3::Digest::update(&mut h, g);
                    }
                    None => sha3::Digest::update(&mut h, [0u8]),
                }
            }
            SystemPrimitivePayload::RegisterAccount {
                new_account_id,
                initial_cred,
                derivation_nonce,
                initial_pop,
                pq_lock,
                initial_bond_uqtn,
                initial_liquid_uqtn,
            } => {
                sha3::Digest::update(&mut h, [0x0C]);
                sha3::Digest::update(&mut h, new_account_id.as_bytes());
                hash_str(&mut h, &initial_cred.cred_id);
                sha3::Digest::update(&mut h, (initial_cred.alg as i32).to_be_bytes());
                hash_bytes(&mut h, &initial_cred.public_key_bytes);
                sha3::Digest::update(&mut h, derivation_nonce.to_be_bytes());
                hash_bytes(&mut h, initial_pop);
                sha3::Digest::update(&mut h, [u8::from(*pq_lock)]);
                sha3::Digest::update(&mut h, initial_bond_uqtn.to_be_bytes());
                sha3::Digest::update(&mut h, initial_liquid_uqtn.to_be_bytes());
            }
            SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
                sha3::Digest::update(&mut h, [0x02]);
                sha3::Digest::update(&mut h, to);
                sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
            }
            SystemPrimitivePayload::BondStake { amount_uqtn } => {
                sha3::Digest::update(&mut h, [0x0D]);
                sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
            }
            SystemPrimitivePayload::DelegateStake {
                validator_account,
                amount_uqtn,
            } => {
                sha3::Digest::update(&mut h, [0x0E]);
                sha3::Digest::update(&mut h, validator_account);
                sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
            }
            SystemPrimitivePayload::UndelegateStake {
                validator_account,
                amount_uqtn,
            } => {
                sha3::Digest::update(&mut h, [0x0F]);
                sha3::Digest::update(&mut h, validator_account);
                sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
            }
            SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                sha3::Digest::update(&mut h, [0x03]);
                sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
            }
            SystemPrimitivePayload::ClaimUnbonded => {
                sha3::Digest::update(&mut h, [0x04]);
            }
            SystemPrimitivePayload::SponsorEabFeeBurn {
                sponsor_ref,
                amount_uqtn,
            } => {
                sha3::Digest::update(&mut h, [0x10]);
                hash_str(&mut h, sponsor_ref);
                sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
            }
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix,
                ciphertext,
                tpk,
            } => {
                sha3::Digest::update(&mut h, [0x05]);
                hash_str(&mut h, identity_suffix);
                hash_vetkd_ct_and_tpk(&mut h, ciphertext, tpk);
            }
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height,
                ciphertext,
                tpk,
            } => {
                sha3::Digest::update(&mut h, [0x06]);
                sha3::Digest::update(&mut h, unlock_height.to_be_bytes());
                hash_vetkd_ct_and_tpk(&mut h, ciphertext, tpk);
            }
            SystemPrimitivePayload::RegisterMtcCert {
                root_track,
                identity_uri,
                spki_sha256,
            } => {
                sha3::Digest::update(&mut h, [0x07]);
                sha3::Digest::update(&mut h, [*root_track as u8]);
                hash_str(&mut h, identity_uri);
                sha3::Digest::update(&mut h, &**spki_sha256);
            }
            SystemPrimitivePayload::RevokeCert {
                serial_be,
                reason_code,
                revocation_utc,
            } => {
                sha3::Digest::update(&mut h, [0x08]);
                hash_bytes(&mut h, serial_be);
                sha3::Digest::update(&mut h, [*reason_code]);
                hash_str(&mut h, revocation_utc);
            }
            SystemPrimitivePayload::RequestThresholdX509Cert {
                common_name,
                dns_sans,
                subject_pk,
                dacme_attestations,
            } => {
                sha3::Digest::update(&mut h, [0x09]);
                hash_str(&mut h, common_name);
                sha3::Digest::update(&mut h, (dns_sans.len() as u32).to_be_bytes());
                for d in dns_sans {
                    hash_str(&mut h, d);
                }
                sha3::Digest::update(&mut h, &**subject_pk);
                sha3::Digest::update(&mut h, (dacme_attestations.len() as u32).to_be_bytes());
                for att in dacme_attestations {
                    hash_bytes(&mut h, &att.canonical_message());
                    hash_bytes(&mut h, &att.signature);
                }
            }
        }
        sha3::Digest::finalize(h).into()
    }
}

const PASSKEY_COSE49_CTX: &[u8] = b"webauthn-cose-49-mldsa65-rfc9964";

struct PasskeyMlDsaSigner<'a> {
    kid: &'a [u8],
    sk: &'a ml_dsa_65::PrivateKey,
}

impl cose2::Signer for PasskeyMlDsaSigner<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        self.sk
            .try_sign(data, PASSKEY_COSE49_CTX)
            .map(|s| s.to_vec())
            .map_err(|_| CoseError::custom("COSE -49 ML-DSA-65 sign failed"))
    }
}

struct PasskeyMlDsaVerifier<'a> {
    pk: &'a ml_dsa_65::PublicKey,
}

impl cose2::Verifier for PasskeyMlDsaVerifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig_arr: [u8; SIG_BYTES] = signature
            .try_into()
            .map_err(|_| CoseError::verify("bad ML-DSA-65 COSE sig length"))?;
        if self.pk.verify(data, &sig_arr, PASSKEY_COSE49_CTX) {
            Ok(())
        } else {
            Err(CoseError::verify("COSE -49 ML-DSA-65 Passkey signature invalid"))
        }
    }
}

struct PasskeyEs256Signer<'a> {
    kid: &'a [u8],
    sk: &'a P256SigningKey,
}

impl cose2::Signer for PasskeyEs256Signer<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmES256.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        let sig: P256Signature = self.sk.sign(data);
        // RFC 9053 §2.1: ES256 COSE signatures are 64-byte raw `(r || s)` fixed width
        Ok(sig.to_bytes().to_vec())
    }
}

struct PasskeyEs256Verifier<'a> {
    vk: &'a P256VerifyingKey,
}

impl cose2::Verifier for PasskeyEs256Verifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmES256.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig = P256Signature::from_slice(signature)
            .map_err(|_| CoseError::verify("bad 64-byte RFC 9053 ES256 signature"))?;
        self.vk
            .verify(data, &sig)
            .map_err(|_| CoseError::verify("COSE -7 ES256 (NIST P-256) Passkey signature invalid"))
    }
}

fn tx_cose_aad(chain_id: &str, sender: &AccountId, nonce: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48 + chain_id.len());
    aad.extend_from_slice(b"QTN-COSE-TX-V5|");
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(sender.as_bytes());
    aad.extend_from_slice(&nonce.to_be_bytes());
    aad
}

/// Canonical digest signed by the newly registered account's initial private key as its
/// mandatory RFC 9052 `COSE_Sign1` Proof-of-Possession (`RegisterAccount::initial_pop`).
pub fn account_registration_pop_digest(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred_id: &str,
    pq_lock: bool,
) -> [u8; 32] {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-ACCOUNT-POP-V5|");
    hash_str(&mut h, chain_id);
    sha3::Digest::update(&mut h, new_account_id.as_bytes());
    sha3::Digest::update(&mut h, derivation_nonce.to_be_bytes());
    hash_str(&mut h, cred_id);
    sha3::Digest::update(&mut h, [u8::from(pq_lock)]);
    sha3::Digest::finalize(h).into()
}

fn account_pop_cose_aad(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + chain_id.len());
    aad.extend_from_slice(b"QTN-COSE-POP-V5|");
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(new_account_id.as_bytes());
    aad.extend_from_slice(&derivation_nonce.to_be_bytes());
    aad
}

/// Signs the mandatory `COSE_Sign1` Proof-of-Possession envelope required by `RegisterAccount`.
#[inline(never)]
pub fn sign_account_registration_pop(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred_id: &str,
    pq_lock: bool,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> Vec<u8> {
    let digest = account_registration_pop_digest(
        chain_id,
        new_account_id,
        derivation_nonce,
        cred_id,
        pq_lock,
    );
    let aad = account_pop_cose_aad(chain_id, new_account_id, derivation_nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    if let Some(sk) = mldsa_sk {
        let signer = PasskeyMlDsaSigner {
            kid: cred_id.as_bytes(),
            sk,
        };
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("encode COSE_Sign1 PoP (-49)")
    } else if let Some(sk) = p256_sk {
        let signer = PasskeyEs256Signer {
            kid: cred_id.as_bytes(),
            sk,
        };
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("encode COSE_Sign1 PoP (-7)")
    } else {
        panic!("sign_account_registration_pop requires mldsa_sk or p256_sk");
    }
}

/// Verifies the mandatory `COSE_Sign1` Proof-of-Possession envelope for `RegisterAccount`.
#[inline(never)]
pub fn verify_account_registration_pop(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred: &PasskeyCredential,
    pq_lock: bool,
    pop_sig: &[u8],
) -> Result<(), String> {
    if pop_sig.is_empty() {
        return Err("INVALID_ACCOUNT_POP: missing mandatory COSE_Sign1 Proof-of-Possession".into());
    }
    let digest = account_registration_pop_digest(
        chain_id,
        new_account_id,
        derivation_nonce,
        &cred.cred_id,
        pq_lock,
    );
    let aad = account_pop_cose_aad(chain_id, new_account_id, derivation_nonce);
    let verified_msg = match cred.alg {
        CosePasskeyAlg::MlDsa65PostQuantum => {
            let pk_arr: [u8; PK_BYTES] = cred
                .public_key_bytes
                .as_ref()
                .try_into()
                .map_err(|_| "bad ML-DSA-65 Passkey PK length (expected 1952 B)")?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| "bad PK")?;
            let verifier = PasskeyMlDsaVerifier { pk: &pk };
            Sign1Message::verify_and_decode(&verifier, pop_sig, Some(&aad))
                .map_err(|e| format!("INVALID_ACCOUNT_POP: COSE_Sign1 (-49 ML-DSA-65) failed: {}", e))?
        }
        CosePasskeyAlg::Es256Classical => {
            let vk = P256VerifyingKey::from_sec1_bytes(&cred.public_key_bytes)
                .map_err(|_| "bad NIST P-256 SEC1 Passkey public key")?;
            let verifier = PasskeyEs256Verifier { vk: &vk };
            Sign1Message::verify_and_decode(&verifier, pop_sig, Some(&aad))
                .map_err(|e| format!("INVALID_ACCOUNT_POP: COSE_Sign1 (-7 ES256) failed: {}", e))?
        }
    };
    if verified_msg.payload.as_deref() != Some(digest.as_slice()) {
        return Err("INVALID_ACCOUNT_POP: COSE_Sign1 payload digest mismatch".into());
    }
    Ok(())
}

/// Signs a transaction into a standards-compliant **RFC 9052 `COSE_Sign1`** byte envelope
/// (`cose2::Sign1Message`) using either real **`COSE -49 (ML-DSA-65, RFC 9964)`** or real
/// **`COSE -7 (ES256 / NIST P-256 ECDSA, RFC 9053)`** bound to `DEFAULT_CHAIN_ID`.
pub fn sign_passkey_tx(
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> SignedPasskeyTx {
    sign_passkey_tx_for_chain(
        DEFAULT_CHAIN_ID,
        sender,
        cred_id,
        nonce,
        payload,
        mldsa_sk,
        p256_sk,
    )
}

/// Signs a `COSE_Sign1` Passkey transaction explicitly bound to `chain_id`.
pub fn sign_passkey_tx_for_chain(
    chain_id: &str,
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> SignedPasskeyTx {
    let mut tx = SignedPasskeyTx {
        chain_id: chain_id.to_string(),
        sender,
        cred_id: cred_id.to_string(),
        nonce,
        payload,
        signature: ByteBuf::new(),
    };
    let digest = tx.signing_digest();
    let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    if let Some(sk) = mldsa_sk {
        let signer = PasskeyMlDsaSigner {
            kid: cred_id.as_bytes(),
            sk,
        };
        tx.signature = ByteBuf::from(
            msg.sign_and_encode(&signer, Some(&aad))
                .expect("encode COSE_Sign1 (-49)"),
        );
    } else if let Some(sk) = p256_sk {
        let signer = PasskeyEs256Signer {
            kid: cred_id.as_bytes(),
            sk,
        };
        tx.signature = ByteBuf::from(
            msg.sign_and_encode(&signer, Some(&aad))
                .expect("encode COSE_Sign1 (-7)"),
        );
    }
    tx
}

/// Canonical Kernel Scoped Namespace Function (`sys::vetkd_full_scope`).
pub fn compute_kernel_vetkd_scope(caller_module_id: &str) -> String {
    format!("sys:vetkd::{}", caller_module_id)
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum QueuedThresholdSyscall {
    VetKdDerive {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        enqueued_height: u64,
        #[cbor(key = 3)]
        caller_account: AccountId,
        #[cbor(key = 4)]
        enforced_scope: String,
        #[cbor(key = 5)]
        identity: String,
        #[cbor(key = 6)]
        ciphertext: PqVetKdCiphertext,
        #[cbor(key = 7)]
        tpk: PqTransportPublicKey,
    },
    ThresholdX509Sign {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        enqueued_height: u64,
        #[cbor(key = 3)]
        caller_account: AccountId,
        #[cbor(key = 8)]
        signer_quorum: Vec<NodeId>,
        #[cbor(key = 9)]
        serial_be: ByteBuf,
        #[cbor(key = 10)]
        tbs_der: ByteBuf,
    },
}

impl QueuedThresholdSyscall {
    fn digest(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        match self {
            Self::VetKdDerive {
                call_id,
                enqueued_height,
                caller_account,
                enforced_scope,
                identity,
                ciphertext,
                tpk,
            } => {
                sha3::Digest::update(&mut h, [0xA1]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, enqueued_height.to_be_bytes());
                sha3::Digest::update(&mut h, caller_account);
                hash_str(&mut h, enforced_scope);
                hash_str(&mut h, identity);
                hash_vetkd_ct_and_tpk(&mut h, ciphertext, tpk);
            }
            Self::ThresholdX509Sign {
                call_id,
                enqueued_height,
                caller_account,
                signer_quorum,
                serial_be,
                tbs_der,
            } => {
                sha3::Digest::update(&mut h, [0xA2]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, enqueued_height.to_be_bytes());
                sha3::Digest::update(&mut h, caller_account);
                for &id in signer_quorum {
                    sha3::Digest::update(&mut h, id.to_be_bytes());
                }
                hash_bytes(&mut h, serial_be);
                hash_bytes(&mut h, tbs_der);
            }
        }
        sha3::Digest::finalize(h).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum ThresholdSyscallReceipt {
    VetKdDerived {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 3)]
        enforced_scope: String,
        #[cbor(key = 4)]
        identity: String,
        #[cbor(key = 5)]
        aggregated_share: AggregatedEncryptedVetKdShare,
    },
    X509CertificateIssued {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 6)]
        serial_hex: String,
        #[cbor(key = 7)]
        cert_der: ByteBuf,
        #[cbor(key = 8)]
        winning_slot: usize,
    },
}

impl ThresholdSyscallReceipt {
    fn digest(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        match self {
            Self::VetKdDerived {
                call_id,
                completed_height,
                enforced_scope,
                identity,
                aggregated_share,
            } => {
                sha3::Digest::update(&mut h, [0xB1]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, completed_height.to_be_bytes());
                hash_str(&mut h, enforced_scope);
                hash_str(&mut h, identity);
                for p in &aggregated_share.c1_sum {
                    for &c in &p.0 {
                        sha3::Digest::update(&mut h, c.to_le_bytes());
                    }
                }
                for &c in &aggregated_share.c2_sum.0 {
                    sha3::Digest::update(&mut h, c.to_le_bytes());
                }
            }
            Self::X509CertificateIssued {
                call_id,
                completed_height,
                serial_hex,
                cert_der,
                winning_slot,
            } => {
                sha3::Digest::update(&mut h, [0xB2]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, completed_height.to_be_bytes());
                hash_str(&mut h, serial_hex);
                hash_bytes(&mut h, cert_der);
                sha3::Digest::update(&mut h, (*winning_slot as u64).to_be_bytes());
            }
        }
        sha3::Digest::finalize(h).into()
    }
}

/// Service-Staked PoS-BFT Block Proposal Seal (replaces v0.2.1 PoW energy bleed!).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ServiceStakedPosSeal {
    #[cbor(key = 1)]
    pub proposer_account: AccountId,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub view_round: u64,
    #[cbor(key = 4)]
    pub total_active_stake_uqtn: u64,
    #[cbor(key = 5)]
    pub base_emission_uqtn: u64,
}

/// Compact serializable block header summary returned by `GET /chain/blocks` and stored in snapshots.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FinalizedBlockSummary {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub header_hash_hex: String,
    #[cbor(key = 4)]
    pub prev_block_hash_hex: String,
    #[cbor(key = 5)]
    pub smt_ct_root_hex: String,
    #[cbor(key = 6)]
    pub accounts_root_hex: String,
    #[cbor(key = 7)]
    pub block_state_root_hex: String,
    #[cbor(key = 8)]
    pub tx_count: usize,
    #[cbor(key = 9)]
    pub energy_covered_txs: usize,
    #[cbor(key = 10)]
    pub paid_burst_txs: usize,
    #[cbor(key = 11)]
    pub total_energy_consumed: u64,
    #[cbor(key = 12)]
    pub floor_burned_uqtn: u64,
    #[cbor(key = 13)]
    pub burst_burned_uqtn: u64,
    #[cbor(key = 14)]
    pub burned_uqtn: u64,
    #[cbor(key = 15)]
    pub validator_pool_uqtn: u64,
    #[cbor(key = 16)]
    pub signer_pool_uqtn: u64,
    #[cbor(key = 17)]
    pub archive_pool_uqtn: u64,
    #[cbor(key = 18)]
    pub total_supply_uqtn: u64,
    #[cbor(key = 19)]
    pub cumulative_burned_uqtn: u64,
    #[cbor(key = 20)]
    pub finality_c_tilde_hex: String,
    #[cbor(key = 21)]
    pub receipt_count: usize,
    #[cbor(key = 22)]
    pub note: String,
}

/// Result returned when the unified HTTP ACME / PKI gateway settles a service fee against `QuantumTrustChain`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GatewayFeeReceipt {
    #[cbor(key = 1)]
    pub payer_account: AccountId,
    #[cbor(key = 2)]
    pub sponsored: bool,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_id: Option<String>,
    #[cbor(key = 4)]
    pub used_energy: bool,
    #[cbor(key = 5)]
    pub energy_consumed: u64,
    #[cbor(key = 6)]
    pub burst_fee_uqtn: u64,
    #[cbor(key = 7)]
    pub floor_burn_uqtn: u64,
    #[cbor(key = 8)]
    pub total_burned_uqtn: u64,
    #[cbor(key = 9)]
    pub block_height: u64,
}

/// Canonical CBOR-serializable snapshot of `QuantumTrustChain` ledger state (`v0.5.0` persistence).
#[derive(Clone, Debug, Cbor)]
pub struct ChainLedgerSnapshot {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub total_liquid_and_locked_supply_uqtn: u64,
    #[cbor(key = 4)]
    pub cumulative_burned_uqtn: u64,
    #[cbor(key = 5)]
    pub cumulative_fiat_sponsor_burned_uqtn: u64,
    #[cbor(key = 6)]
    pub cumulative_slashed_uqtn: u64,
    #[cbor(key = 7)]
    pub accounts: Vec<PasskeyAccountState>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegations: Vec<(AccountId, AccountId, u64)>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_owners: Vec<(ByteBuf, AccountId)>,
    #[cbor(key = 10)]
    pub smt_snapshot: SmtTreeSnapshot,
    #[cbor(key = 11)]
    pub next_call_id: u64,
    #[cbor(key = 12)]
    pub next_bundle_id: u64,
    #[cbor(key = 13)]
    pub last_block_header_hash: ByteArray<32>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_summaries: Vec<FinalizedBlockSummary>,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_receipts: Vec<(u64, ThresholdSyscallReceipt)>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_syscalls: Vec<QueuedThresholdSyscall>,
}

pub fn validate_passkey_credential(cred: &PasskeyCredential) -> Result<(), String> {
    if cred.cred_id.is_empty() || cred.cred_id.len() > 128 {
        return Err("cred_id must be 1..=128 bytes".into());
    }
    validate_canonical_public_key_bytes(cred.alg, &cred.public_key_bytes)
        .map_err(|e| e.to_string())
}

#[derive(Clone, Debug)]
pub struct FinalizedPublicBlock {
    pub chain_id: String,
    pub height: u64,
    pub prev_block_hash: Hash256,
    pub smt_ct_root: Hash256,
    pub accounts_root: Hash256,
    pub tx_merkle_root: Hash256,
    pub pending_syscalls_root: Hash256,
    pub receipts_root: Hash256,
    pub block_state_root: Hash256,
    pub tx_count: usize,
    pub energy_covered_txs: usize,
    pub paid_burst_txs: usize,
    pub total_energy_consumed: u64,
    pub floor_burned_uqtn: u64,
    pub burst_burned_uqtn: u64,
    pub burned_uqtn: u64,
    pub validator_pool_uqtn: u64,
    pub signer_pool_uqtn: u64,
    pub archive_pool_uqtn: u64,
    pub total_supply_uqtn: u64,
    pub cumulative_burned_uqtn: u64,
    pub pos_seal: ServiceStakedPosSeal,
    pub fast_plane_finality_sig: ConsensusBlockSignature,
    pub delivered_receipts: Vec<ThresholdSyscallReceipt>,
}

impl FinalizedPublicBlock {
    pub fn compute_state_root(
        chain_id: &str,
        height: u64,
        prev_block_hash: &Hash256,
        smt_ct_root: &Hash256,
        accounts_root: &Hash256,
        tx_merkle_root: &Hash256,
        pending_syscalls_root: &Hash256,
        receipts_root: &Hash256,
        total_supply_uqtn: u64,
        cumulative_burned_uqtn: u64,
    ) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-BLOCK-STATE-ROOT-V5|");
        hash_str(&mut h, chain_id);
        sha3::Digest::update(&mut h, height.to_be_bytes());
        sha3::Digest::update(&mut h, prev_block_hash);
        sha3::Digest::update(&mut h, smt_ct_root);
        sha3::Digest::update(&mut h, accounts_root);
        sha3::Digest::update(&mut h, tx_merkle_root);
        sha3::Digest::update(&mut h, pending_syscalls_root);
        sha3::Digest::update(&mut h, receipts_root);
        sha3::Digest::update(&mut h, total_supply_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, cumulative_burned_uqtn.to_be_bytes());
        sha3::Digest::finalize(h).into()
    }

    pub fn header_hash(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-BLOCK-HEADER-V5|");
        sha3::Digest::update(&mut h, self.block_state_root);
        sha3::Digest::update(&mut h, *self.fast_plane_finality_sig.c_tilde);
        sha3::Digest::update(&mut h, self.pos_seal.proposer_account.as_bytes());
        sha3::Digest::update(&mut h, self.pos_seal.view_round.to_be_bytes());
        sha3::Digest::finalize(h).into()
    }

    pub fn to_summary(&self, note: impl Into<String>) -> FinalizedBlockSummary {
        FinalizedBlockSummary {
            chain_id: self.chain_id.clone(),
            height: self.height,
            header_hash_hex: hex::encode(self.header_hash()),
            prev_block_hash_hex: hex::encode(self.prev_block_hash),
            smt_ct_root_hex: hex::encode(self.smt_ct_root),
            accounts_root_hex: hex::encode(self.accounts_root),
            block_state_root_hex: hex::encode(self.block_state_root),
            tx_count: self.tx_count,
            energy_covered_txs: self.energy_covered_txs,
            paid_burst_txs: self.paid_burst_txs,
            total_energy_consumed: self.total_energy_consumed,
            floor_burned_uqtn: self.floor_burned_uqtn,
            burst_burned_uqtn: self.burst_burned_uqtn,
            burned_uqtn: self.burned_uqtn,
            validator_pool_uqtn: self.validator_pool_uqtn,
            signer_pool_uqtn: self.signer_pool_uqtn,
            archive_pool_uqtn: self.archive_pool_uqtn,
            total_supply_uqtn: self.total_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            finality_c_tilde_hex: hex::encode(*self.fast_plane_finality_sig.c_tilde),
            receipt_count: self.delivered_receipts.len(),
            note: note.into(),
        }
    }
}

/// Independent light-client / full-node block finality and header commitment verifier.
pub fn verify_finalized_block(
    block: &FinalizedPublicBlock,
    prev_block: Option<&FinalizedPublicBlock>,
    consensus_pk: &ConsensusPublicKey,
) -> Result<(), String> {
    if let Some(prev) = prev_block {
        if block.height != prev.height + 1 {
            return Err(format!(
                "non-contiguous block height: prev {}, got {}",
                prev.height, block.height
            ));
        }
        if block.prev_block_hash != prev.header_hash() {
            return Err("prev_block_hash mismatch".into());
        }
        if block.chain_id != prev.chain_id {
            return Err("chain_id mismatch across blocks".into());
        }
    }

    let expected_receipts_root = hash_digest_list(
        b"QTN-RECEIPTS-ROOT-V3|",
        &block
            .delivered_receipts
            .iter()
            .map(ThresholdSyscallReceipt::digest)
            .collect::<Vec<_>>(),
    );
    if expected_receipts_root != block.receipts_root {
        return Err("receipts_root mismatch".into());
    }

    let expected_state_root = FinalizedPublicBlock::compute_state_root(
        &block.chain_id,
        block.height,
        &block.prev_block_hash,
        &block.smt_ct_root,
        &block.accounts_root,
        &block.tx_merkle_root,
        &block.pending_syscalls_root,
        &block.receipts_root,
        block.total_supply_uqtn,
        block.cumulative_burned_uqtn,
    );
    if expected_state_root != block.block_state_root {
        return Err("block_state_root commitment mismatch".into());
    }
    if block.fast_plane_finality_sig.block_height != block.height
        || block.fast_plane_finality_sig.state_root != block.block_state_root
    {
        return Err("finality signature height/root mismatch".into());
    }
    if !block.fast_plane_finality_sig.verify(consensus_pk) {
        return Err("43-of-64 fast-plane BFT finality signature INVALID".into());
    }
    if block.burned_uqtn != block.floor_burned_uqtn + block.burst_burned_uqtn {
        return Err("burn breakdown invariant violated".into());
    }
    Ok(())
}

fn hash_digest_list(domain: &[u8], items: &[Hash256]) -> Hash256 {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, domain);
    sha3::Digest::update(&mut h, (items.len() as u64).to_be_bytes());
    for d in items {
        sha3::Digest::update(&mut h, d);
    }
    sha3::Digest::finalize(h).into()
}

fn compute_accounts_root(accounts: &BTreeMap<AccountId, PasskeyAccountState>) -> Hash256 {
    let hashes: Vec<Hash256> = accounts
        .values()
        .map(PasskeyAccountState::canonical_hash)
        .collect();
    hash_digest_list(b"QTN-ACCOUNTS-ROOT-V5|", &hashes)
}

pub struct QuantumTrustChain {
    pub chain_id: String,
    pub height: u64,
    pub total_liquid_and_locked_supply_uqtn: u64,
    pub cumulative_burned_uqtn: u64,
    pub cumulative_fiat_sponsor_burned_uqtn: u64,
    pub cumulative_slashed_uqtn: u64,
    pub accounts: BTreeMap<AccountId, PasskeyAccountState>,
    pub signer_pool_account: AccountId,
    pub archive_pool_account: AccountId,
    /// On-chain PKI Misissuance Insurance Pool funded by 50% of validator slashing events.
    pub insurance_pool_account: AccountId,
    /// Maps `(delegator_account, validator_account)` -> actively delegated `uQTN`.
    pub delegations: BTreeMap<(AccountId, AccountId), u64>,
    /// Maps certificate `serial_be` -> owning `AccountId` (authorizes on-chain `RevokeCert`).
    pub cert_owners: BTreeMap<Vec<u8>, AccountId>,
    pub smt_ct: SparseMerklePkiTree,
    pub fast_consensus: FastConsensusPlane,
    /// L1 PoS multi-vantage dACME validator ML-DSA-65 identity public keys.
    pub dacme_attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    pub p2p_cluster: NetworkedP2pCluster,
    pub ica_transcript: PqKeyTranscript,
    pub ica_dn: DistinguishedName,
    pub ica_ski: [u8; 20],
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
    pub vetkd_mpk: PqVetKdMasterPublicKey,
    pub public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    /// Monotonic pre-signature bundle ID counter for automatic pool replenishment (never reuses WAL IDs).
    pub next_bundle_id: u64,
    /// Requests committed in finalized Block `h`, executed post-finality in Block `h + 1`!
    pub pending_syscalls: Vec<QueuedThresholdSyscall>,
    pub completed_receipts: BTreeMap<u64, ThresholdSyscallReceipt>,
    pub finalized_chain: Vec<FinalizedPublicBlock>,
    pub block_summaries: Vec<FinalizedBlockSummary>,
    pub last_block_header_hash: Hash256,
    next_call_id: u64,
    rng: ChaCha20Rng,
}

impl QuantumTrustChain {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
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
        let signer_pool_account = AccountId::SIGNER_POOL;
        let archive_pool_account = AccountId::ARCHIVE_POOL;
        let insurance_pool_account = AccountId::INSURANCE_POOL;
        let mut accounts = BTreeMap::new();
        for sys_acct in [
            signer_pool_account,
            archive_pool_account,
            insurance_pool_account,
            AccountId::TREASURY_POOL,
        ] {
            accounts.insert(
                sys_acct,
                PasskeyAccountState {
                    account_id: sys_acct,
                    credentials: BTreeMap::new(),
                    pq_lock: true,
                    key_epoch: 1,
                    tx_nonce: 0,
                    locked_bond_uqtn: 0,
                    delegated_uqtn: 0,
                    unbonding_uqtn: 0,
                    unbond_unlock_height: 0,
                    liquid_uqtn: 0,
                    last_energy_epoch: 0,
                    energy_spent_in_epoch: 0,
                    guardian_account: None,
                },
            );
        }

        let start_height = smt_ct.block_height;
        let max_existing_bundle = public_bundle_queue
            .iter()
            .map(|b| b.bundle_id)
            .max()
            .unwrap_or(0);
        let dacme_attestor_pks = p2p_cluster.node_auth_pks.clone();
        Self {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            height: start_height,
            total_liquid_and_locked_supply_uqtn: 0,
            cumulative_burned_uqtn: 0,
            cumulative_fiat_sponsor_burned_uqtn: 0,
            cumulative_slashed_uqtn: 0,
            accounts,
            signer_pool_account,
            archive_pool_account,
            insurance_pool_account,
            delegations: BTreeMap::new(),
            cert_owners: BTreeMap::new(),
            smt_ct,
            fast_consensus,
            dacme_attestor_pks,
            p2p_cluster,
            ica_transcript,
            ica_dn,
            ica_ski,
            root_cert_der,
            ica_cert_der,
            vetkd_mpk,
            public_bundle_queue,
            next_bundle_id: max_existing_bundle.saturating_add(1).max(1),
            pending_syscalls: Vec::new(),
            completed_receipts: BTreeMap::new(),
            finalized_chain: Vec::new(),
            block_summaries: Vec::new(),
            last_block_header_hash: [0u8; 32],
            next_call_id: 1,
            rng: os_seeded_rng(),
        }
    }

    /// Registers a genesis/user account, enforcing non-reserved ID, canonical public key encoding,
    /// `pq_lock` compatibility, and duplicate rejection (strict supply accounting).
    pub fn register_passkey_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        pq_lock: bool,
        locked_bond_uqtn: u64,
        initial_liquid_uqtn: u64,
    ) -> Result<(), String> {
        account_id.ensure_registrable().map_err(|e| e.to_string())?;
        if self.accounts.contains_key(&account_id) {
            return Err("ACCOUNT_ID_ALREADY_EXISTS: account_id already registered".into());
        }
        validate_passkey_credential(&initial_cred)?;
        if pq_lock && initial_cred.alg != CosePasskeyAlg::MlDsa65PostQuantum {
            return Err("cannot create pq_lock account with classical COSE -7 credential".into());
        }
        let added = locked_bond_uqtn
            .checked_add(initial_liquid_uqtn)
            .ok_or("supply overflow")?;
        self.total_liquid_and_locked_supply_uqtn = self
            .total_liquid_and_locked_supply_uqtn
            .checked_add(added)
            .ok_or("total supply overflow")?;

        let mut credentials = BTreeMap::new();
        credentials.insert(initial_cred.cred_id.clone(), initial_cred);
        self.accounts.insert(
            account_id,
            AccountState {
                account_id,
                credentials,
                pq_lock,
                key_epoch: 1,
                tx_nonce: 0,
                locked_bond_uqtn,
                delegated_uqtn: 0,
                unbonding_uqtn: 0,
                unbond_unlock_height: 0,
                liquid_uqtn: initial_liquid_uqtn,
                last_energy_epoch: 0,
                energy_spent_in_epoch: 0,
                guardian_account: None,
            },
        );
        Ok(())
    }

    /// Registers a new user account while strictly verifying `derive_account_id(alg, pk, derivation_nonce)`.
    pub fn register_derived_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        derivation_nonce: u128,
        pq_lock: bool,
        locked_bond_uqtn: u64,
        initial_liquid_uqtn: u64,
    ) -> Result<(), String> {
        validate_passkey_credential(&initial_cred)?;
        verify_user_account_derivation(
            account_id,
            initial_cred.alg,
            &initial_cred.public_key_bytes,
            derivation_nonce,
        )
        .map_err(|e| e.to_string())?;
        self.register_passkey_account(
            account_id,
            initial_cred,
            pq_lock,
            locked_bond_uqtn,
            initial_liquid_uqtn,
        )
    }

    /// **Devnet Faucet helper**: registers a new account if absent (verifying `derivation_nonce`
    /// and rejecting reserved `0..=u32::MAX` IDs), or tops up an existing non-reserved account's
    /// `liquid_uqtn` and `locked_bond_uqtn` while maintaining strict supply accounting.
    pub fn faucet_credit_devnet(
        &mut self,
        account_id: AccountId,
        initial_cred: Option<PasskeyCredential>,
        derivation_nonce: u128,
        pq_lock: bool,
        add_bond_uqtn: u64,
        add_liquid_uqtn: u64,
    ) -> Result<&AccountState, String> {
        account_id.ensure_registrable().map_err(|e| e.to_string())?;
        let added = add_bond_uqtn
            .checked_add(add_liquid_uqtn)
            .ok_or("faucet supply overflow")?;
        if let Some(acct) = self.accounts.get_mut(&account_id) {
            if let Some(cred) = initial_cred {
                validate_passkey_credential(&cred)?;
                acct.credentials.entry(cred.cred_id.clone()).or_insert(cred);
            }
            acct.locked_bond_uqtn = acct
                .locked_bond_uqtn
                .checked_add(add_bond_uqtn)
                .ok_or("bond overflow")?;
            acct.liquid_uqtn = acct
                .liquid_uqtn
                .checked_add(add_liquid_uqtn)
                .ok_or("liquid overflow")?;
            self.total_liquid_and_locked_supply_uqtn = self
                .total_liquid_and_locked_supply_uqtn
                .checked_add(added)
                .ok_or("total supply overflow")?;
        } else {
            let cred = initial_cred.ok_or("initial_cred required when creating a new account")?;
            self.register_derived_account(
                account_id,
                cred,
                derivation_nonce,
                pq_lock,
                add_bond_uqtn,
                add_liquid_uqtn,
            )?;
        }
        Ok(&self.accounts[&account_id])
    }

    /// Automatically replenishes the `9-of-13` threshold `ML-DSA-65` pre-signature bundle queue
    /// over authenticated CBOR / `COSE_Sign1` TCP RPC whenever available bundles drop below
    /// `min_available`. Guarantees continuous issuance without ever stalling after 15 certs!
    pub fn ensure_presig_bundles(
        &mut self,
        min_available: usize,
        refill_batch: usize,
    ) -> Result<usize, String> {
        if self.public_bundle_queue.len() >= min_available {
            return Ok(0);
        }
        let min_dealers = (self.ica_transcript.num_parties - self.ica_transcript.threshold) + 1;
        let to_generate = refill_batch.max(min_available - self.public_bundle_queue.len());
        let mut generated = 0usize;
        for _ in 0..to_generate {
            let bid = self.next_bundle_id;
            self.next_bundle_id = self.next_bundle_id.checked_add(1).ok_or("bundle_id overflow")?;
            let (pub_b, mut shares) = PqPreSignatureStash::generate_bundle_with_id(
                bid,
                &self.ica_transcript,
                18,
                NonceSamplingMode::MpcUniformDealerSum {
                    num_dealers: min_dealers,
                },
                &mut self.rng,
            );
            for id in 1..=(self.ica_transcript.num_parties as u32) {
                let secret_nonce = shares.remove(&id).unwrap();
                self.p2p_cluster.provision_nonce_share(id, &secret_nonce)?;
            }
            self.public_bundle_queue.push_back(pub_b);
            generated += 1;
        }
        Ok(generated)
    }

    /// Charges a unified gateway service operation (ACME X.509 finalize, revoke, ICCSA, `vetKD`)
    /// directly against `QuantumTrustChain`, honoring proportional weighted `Quota` energy,
    /// EIP-1559 50% burst burn, 100% heavy floor burn, and optional Web2 EAB Sponsor buyback-burn,
    /// then seals a finalized PoS-BFT block with `43-of-64` PQ consensus signature!
    #[allow(clippy::too_many_arguments)]
    pub fn settle_gateway_operation(
        &mut self,
        proposer_account: AccountId,
        payer_account: AccountId,
        sponsor: Option<(AccountId, String)>,
        energy_cost: u64,
        burst_price: u64,
        floor_burn: u64,
        note: &str,
    ) -> Result<(FinalizedPublicBlock, GatewayFeeReceipt), String> {
        let new_height = self.height.checked_add(1).ok_or("height overflow")?;
        let prev_block_hash = self
            .finalized_chain
            .last()
            .map(FinalizedPublicBlock::header_hash)
            .unwrap_or(self.last_block_header_hash);

        let mut staged_accounts = self.accounts.clone();
        let (
            used_energy,
            energy_consumed,
            burst_fee_charged,
            floor_burn_charged,
            sponsor_burn_added,
            sponsored,
            sponsor_id,
            billed_acct,
        ) = if let Some((sponsor_acct_id, sid)) = sponsor {
            let total_sponsor_burn = burst_price
                .checked_add(floor_burn)
                .ok_or("sponsor fee overflow")?;
            let sa = staged_accounts
                .get_mut(&sponsor_acct_id)
                .ok_or("unknown EAB sponsor account")?;
            if sa.liquid_uqtn < total_sponsor_burn {
                return Err(format!(
                    "INSUFFICIENT_SPONSOR_QTN: sponsor '{}' needs {} uQTN, has {}",
                    sid, total_sponsor_burn, sa.liquid_uqtn
                ));
            }
            sa.liquid_uqtn -= total_sponsor_burn;
            (
                false,
                0,
                0,
                total_sponsor_burn,
                total_sponsor_burn,
                true,
                Some(sid),
                sponsor_acct_id,
            )
        } else {
            let pa = staged_accounts
                .get_mut(&payer_account)
                .ok_or("unknown payer account (fund via faucet, bond stake, or attach EAB sponsor)")?;
            let can_use_energy = energy_cost > 0 && pa.available_energy_at(new_height) >= energy_cost;
            let fee_debit = if can_use_energy {
                floor_burn
            } else {
                burst_price
                    .checked_add(floor_burn)
                    .ok_or("fee overflow")?
            };
            if pa.liquid_uqtn < fee_debit {
                return Err(format!(
                    "INSUFFICIENT_LIQUID_QTN: need {} uQTN (energy_covered={}), have {} uQTN",
                    fee_debit, can_use_energy, pa.liquid_uqtn
                ));
            }
            if can_use_energy {
                let ok = pa.consume_energy(new_height, energy_cost);
                debug_assert!(ok);
            }
            pa.liquid_uqtn -= fee_debit;
            (
                can_use_energy,
                if can_use_energy { energy_cost } else { 0 },
                if can_use_energy { 0 } else { burst_price },
                floor_burn,
                0,
                false,
                None,
                payer_account,
            )
        };

        let base_emission = block_base_emission_uqtn(new_height);
        let burst_burned_uqtn = burst_fee_charged / 2;
        let fee_to_pool = burst_fee_charged - burst_burned_uqtn;
        let burned_uqtn = burst_burned_uqtn
            .checked_add(floor_burn_charged)
            .ok_or("burn overflow")?;
        let distributable = base_emission
            .checked_add(fee_to_pool)
            .ok_or("pool overflow")?;
        let validator_pool_uqtn = distributable * 40 / 100;
        let signer_pool_uqtn = distributable * 45 / 100;
        let archive_pool_uqtn = distributable - validator_pool_uqtn - signer_pool_uqtn;

        let prop = staged_accounts
            .entry(proposer_account)
            .or_insert(PasskeyAccountState {
                account_id: proposer_account,
                credentials: BTreeMap::new(),
                pq_lock: true,
                key_epoch: 1,
                tx_nonce: 0,
                locked_bond_uqtn: 0,
                delegated_uqtn: 0,
                unbonding_uqtn: 0,
                unbond_unlock_height: 0,
                liquid_uqtn: 0,
                last_energy_epoch: 0,
                energy_spent_in_epoch: 0,
                guardian_account: None,
            });
        prop.liquid_uqtn = prop
            .liquid_uqtn
            .checked_add(validator_pool_uqtn)
            .ok_or("validator reward overflow")?;
        staged_accounts
            .get_mut(&self.signer_pool_account)
            .unwrap()
            .liquid_uqtn += signer_pool_uqtn;
        staged_accounts
            .get_mut(&self.archive_pool_account)
            .unwrap()
            .liquid_uqtn += archive_pool_uqtn;

        let new_total_supply = self
            .total_liquid_and_locked_supply_uqtn
            .checked_add(base_emission)
            .and_then(|s| s.checked_sub(burned_uqtn))
            .ok_or("supply conservation error")?;
        let new_cum_burned = self
            .cumulative_burned_uqtn
            .checked_add(burned_uqtn)
            .ok_or("burn overflow")?;

        self.accounts = staged_accounts;
        self.total_liquid_and_locked_supply_uqtn = new_total_supply;
        self.cumulative_burned_uqtn = new_cum_burned;
        self.cumulative_fiat_sponsor_burned_uqtn = self
            .cumulative_fiat_sponsor_burned_uqtn
            .saturating_add(sponsor_burn_added);

        let mut note_h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut note_h, b"QTN-GATEWAY-OP-V5|");
        sha3::Digest::update(&mut note_h, new_height.to_be_bytes());
        sha3::Digest::update(&mut note_h, billed_acct.as_bytes());
        hash_str(&mut note_h, note);
        let op_digest: Hash256 = sha3::Digest::finalize(note_h).into();

        let smt_ct_root = self.smt_ct.root();
        let accounts_root = compute_accounts_root(&self.accounts);
        let tx_merkle_root = hash_digest_list(b"QTN-TX-ROOT-V3|", &[op_digest]);
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let receipts_root = hash_digest_list(b"QTN-RECEIPTS-ROOT-V3|", &[]);
        let block_state_root = FinalizedPublicBlock::compute_state_root(
            &self.chain_id,
            new_height,
            &prev_block_hash,
            &smt_ct_root,
            &accounts_root,
            &tx_merkle_root,
            &pending_syscalls_root,
            &receipts_root,
            new_total_supply,
            new_cum_burned,
        );
        let consensus_quorum: Vec<u32> = (1..=self.fast_consensus.pk.threshold as u32).collect();
        let r1 = self
            .fast_consensus
            .preprocess_round1(&consensus_quorum, &mut self.rng);
        let fast_plane_finality_sig =
            self.fast_consensus
                .certify_block_root_with_view(r1, new_height, 0, block_state_root);

        let pos_seal = ServiceStakedPosSeal {
            proposer_account,
            epoch: new_height / QUOTA_EPOCH_BLOCKS,
            view_round: 0,
            total_active_stake_uqtn: self.total_active_stake_uqtn(),
            base_emission_uqtn: base_emission,
        };
        self.height = new_height;
        let blk = FinalizedPublicBlock {
            chain_id: self.chain_id.clone(),
            height: new_height,
            prev_block_hash,
            smt_ct_root,
            accounts_root,
            tx_merkle_root,
            pending_syscalls_root,
            receipts_root,
            block_state_root,
            tx_count: 1,
            energy_covered_txs: usize::from(used_energy),
            paid_burst_txs: usize::from(!used_energy),
            total_energy_consumed: energy_consumed,
            floor_burned_uqtn: floor_burn_charged,
            burst_burned_uqtn,
            burned_uqtn,
            validator_pool_uqtn,
            signer_pool_uqtn,
            archive_pool_uqtn,
            total_supply_uqtn: new_total_supply,
            cumulative_burned_uqtn: new_cum_burned,
            pos_seal,
            fast_plane_finality_sig,
            delivered_receipts: Vec::new(),
        };
        self.last_block_header_hash = blk.header_hash();
        self.block_summaries.push(blk.to_summary(note));
        self.finalized_chain.push(blk.clone());
        let receipt = GatewayFeeReceipt {
            payer_account: billed_acct,
            sponsored,
            sponsor_id,
            used_energy,
            energy_consumed,
            burst_fee_uqtn: burst_fee_charged,
            floor_burn_uqtn: floor_burn_charged,
            total_burned_uqtn: burned_uqtn,
            block_height: new_height,
        };
        Ok((blk, receipt))
    }

    /// Exports a canonical CBOR-serializable snapshot of all persistent ledger state.
    pub fn export_ledger_snapshot(&self) -> ChainLedgerSnapshot {
        ChainLedgerSnapshot {
            chain_id: self.chain_id.clone(),
            height: self.height,
            total_liquid_and_locked_supply_uqtn: self.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            cumulative_fiat_sponsor_burned_uqtn: self.cumulative_fiat_sponsor_burned_uqtn,
            cumulative_slashed_uqtn: self.cumulative_slashed_uqtn,
            accounts: self.accounts.values().cloned().collect(),
            delegations: self
                .delegations
                .iter()
                .map(|((d, v), amt)| (*d, *v, *amt))
                .collect(),
            cert_owners: self
                .cert_owners
                .iter()
                .map(|(s, o)| (ByteBuf::from(s.clone()), *o))
                .collect(),
            smt_snapshot: self.smt_ct.to_snapshot(),
            next_call_id: self.next_call_id,
            next_bundle_id: self.next_bundle_id,
            last_block_header_hash: ByteArray::new(self.last_block_header_hash),
            block_summaries: self.block_summaries.clone(),
            completed_receipts: self
                .completed_receipts
                .iter()
                .map(|(id, r)| (*id, r.clone()))
                .collect(),
            pending_syscalls: self.pending_syscalls.clone(),
        }
    }

    /// Restores ledger state from a persisted `ChainLedgerSnapshot` and verifies SMT-CT integrity.
    pub fn restore_ledger_snapshot(&mut self, snap: ChainLedgerSnapshot) -> Result<(), String> {
        let smt = SparseMerklePkiTree::from_snapshot(snap.smt_snapshot)?;
        self.chain_id = snap.chain_id;
        self.height = snap.height;
        self.total_liquid_and_locked_supply_uqtn = snap.total_liquid_and_locked_supply_uqtn;
        self.cumulative_burned_uqtn = snap.cumulative_burned_uqtn;
        self.cumulative_fiat_sponsor_burned_uqtn = snap.cumulative_fiat_sponsor_burned_uqtn;
        self.cumulative_slashed_uqtn = snap.cumulative_slashed_uqtn;
        self.accounts = snap
            .accounts
            .into_iter()
            .map(|a| (a.account_id, a))
            .collect();
        self.delegations = snap
            .delegations
            .into_iter()
            .map(|(d, v, amt)| ((d, v), amt))
            .collect();
        self.cert_owners = snap
            .cert_owners
            .into_iter()
            .map(|(s, o)| (s.into_vec(), o))
            .collect();
        self.smt_ct = smt;
        self.next_call_id = snap.next_call_id;
        self.next_bundle_id = self.next_bundle_id.max(snap.next_bundle_id);
        self.last_block_header_hash = snap.last_block_header_hash.into_array();
        self.block_summaries = snap.block_summaries;
        self.completed_receipts = snap.completed_receipts.into_iter().collect();
        self.pending_syscalls = snap.pending_syscalls;
        Ok(())
    }

    /// Slashes a misbehaving validator/signer account: 50% burned, 50% credited to the PKI Insurance Pool.
    pub fn slash_validator(
        &mut self,
        validator_account: AccountId,
        slash_uqtn: u64,
    ) -> Result<(u64, u64), String> {
        let acct = self
            .accounts
            .get_mut(&validator_account)
            .ok_or("unknown validator account")?;
        if acct.locked_bond_uqtn < slash_uqtn {
            return Err("slash amount exceeds validator bonded stake".into());
        }
        acct.locked_bond_uqtn -= slash_uqtn;
        let burned = slash_uqtn / 2;
        let to_insurance = slash_uqtn - burned;
        self.accounts
            .get_mut(&self.insurance_pool_account)
            .unwrap()
            .liquid_uqtn += to_insurance;
        self.total_liquid_and_locked_supply_uqtn -= burned;
        self.cumulative_burned_uqtn += burned;
        self.cumulative_slashed_uqtn += slash_uqtn;
        Ok((burned, to_insurance))
    }

    /// Models a Web2 fiat/USDC ACME sponsor settling user fees by buying & permanently burning `QTN`.
    pub fn record_fiat_sponsor_burn(
        &mut self,
        sponsor_account: AccountId,
        burn_uqtn: u64,
    ) -> Result<(), String> {
        let acct = self
            .accounts
            .get_mut(&sponsor_account)
            .ok_or("unknown sponsor account")?;
        if acct.liquid_uqtn < burn_uqtn {
            return Err("insufficient sponsor liquid QTN for buyback-and-burn".into());
        }
        acct.liquid_uqtn -= burn_uqtn;
        self.total_liquid_and_locked_supply_uqtn -= burn_uqtn;
        self.cumulative_burned_uqtn += burn_uqtn;
        self.cumulative_fiat_sponsor_burned_uqtn += burn_uqtn;
        Ok(())
    }

    /// Total actively staked `QTN` (self-bonded + delegated) securing the PoS-BFT network.
    pub fn total_active_stake_uqtn(&self) -> u64 {
        self.accounts.values().fold(0u64, |acc, a| {
            acc.saturating_add(a.locked_bond_uqtn)
                .saturating_add(a.delegated_uqtn)
        })
    }

    /// Returns total stake delegated to `validator_account`.
    pub fn validator_delegated_stake_uqtn(&self, validator_account: &AccountId) -> u64 {
        self.delegations
            .iter()
            .filter(|((_, v), _)| v == validator_account)
            .fold(0u64, |acc, (_, &amt)| acc.saturating_add(amt))
    }

    /// Verifies tx `chain_id`, nonce, credential binding, **complete `pq_lock` quantum ratchet**,
    /// and real `COSE -49 (ML-DSA-65, RFC 9964)` or real `COSE -7 (ES256 / NIST P-256)` signature.
    fn verify_passkey_auth_on(
        chain_id: &str,
        accounts: &BTreeMap<AccountId, PasskeyAccountState>,
        tx: &SignedPasskeyTx,
    ) -> Result<CosePasskeyAlg, String> {
        if tx.chain_id != chain_id {
            return Err(format!(
                "wrong chain_id: expected '{}', got '{}'",
                chain_id, tx.chain_id
            ));
        }
        if tx.sender.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: system reserved accounts cannot sign transactions"
                    .into(),
            );
        }
        let acct = accounts
            .get(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let expected_nonce = acct
            .tx_nonce
            .checked_add(1)
            .ok_or("account nonce overflow")?;
        if tx.nonce != expected_nonce {
            return Err(format!(
                "invalid tx nonce: expected {}, got {}",
                expected_nonce, tx.nonce
            ));
        }
        let cred = acct
            .credentials
            .get(&tx.cred_id)
            .ok_or_else(|| format!("credential '{}' not bound to account", tx.cred_id))?;

        // Irreversible One-Way Quantum Ratchet (`pq_lock`):
        // Once active, classical `COSE -7 (ES256)` is blocked from **ALL** operations!
        if acct.pq_lock && cred.alg == CosePasskeyAlg::Es256Classical {
            return Err(
                "QUANTUM_RATCHET_REJECTED: pq_lock is active; classical COSE -7 key is permanently barred from all transactions"
                    .into(),
            );
        }

        let digest = tx.signing_digest();
        let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
        let verified_msg = match cred.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => {
                let pk_arr: [u8; PK_BYTES] = cred
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "bad ML-DSA-65 Passkey PK length (expected 1952 B)")?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| "bad PK")?;
                let verifier = PasskeyMlDsaVerifier { pk: &pk };
                Sign1Message::verify_and_decode(&verifier, &tx.signature, Some(&aad))
                    .map_err(|e| format!("COSE_Sign1 (-49 ML-DSA-65) verification failed: {}", e))?
            }
            CosePasskeyAlg::Es256Classical => {
                let vk = P256VerifyingKey::from_sec1_bytes(&cred.public_key_bytes)
                    .map_err(|_| "bad NIST P-256 SEC1 Passkey public key")?;
                let verifier = PasskeyEs256Verifier { vk: &vk };
                Sign1Message::verify_and_decode(&verifier, &tx.signature, Some(&aad))
                    .map_err(|e| format!("COSE_Sign1 (-7 ES256) verification failed: {}", e))?
            }
        };
        if verified_msg.payload.as_deref() != Some(digest.as_slice()) {
            return Err("COSE_Sign1 payload digest does not match transaction body".into());
        }
        Ok(cred.alg)
    }

    /// Atomically validates & executes Block `h` transactions under proportional weighted `Quota`
    /// energy + EIP-1559 50% burst burn + heavy syscall floor burn, dispatches post-finality `h - 1`
    /// P2P MPC syscalls, distributes **40% Validators / 45% Signers / 15% Archive** PoS-BFT rewards,
    /// and seals Block `h` with a `43-of-64` (128-bit+ PQ) consensus signature.
    ///
    /// **Atomicity Guarantee**: If ANY transaction in `candidate_txs` fails validation, ZERO state
    /// mutations occur and ZERO pre-signature bundles are consumed.
    pub fn produce_and_finalize_block(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<FinalizedPublicBlock, String> {
        let new_height = self.height.checked_add(1).ok_or("height overflow")?;
        let prev_block_hash = self
            .finalized_chain
            .last()
            .map(FinalizedPublicBlock::header_hash)
            .unwrap_or(self.last_block_header_hash);

        // =========================================================================
        // STAGE 1: Execute ALL candidate_txs against an isolated STAGING snapshot!
        // =========================================================================
        let mut staged_accounts = self.accounts.clone();
        let mut staged_delegations = self.delegations.clone();
        let mut staged_smt = self.smt_ct.clone();
        let mut staged_cert_owners = self.cert_owners.clone();
        let mut staged_next_call_id = self.next_call_id;
        let mut newly_queued_syscalls: Vec<QueuedThresholdSyscall> = Vec::new();
        let mut tx_digests: Vec<Hash256> = Vec::with_capacity(candidate_txs.len());

        let mut energy_covered_txs = 0usize;
        let mut paid_burst_txs = 0usize;
        let mut total_energy_consumed = 0u64;
        let mut total_burst_fees_uqtn = 0u64;
        let mut total_floor_burns_uqtn = 0u64;
        let mut total_sponsor_burns_uqtn = 0u64;
        let mut temp_rng = os_seeded_rng();

        for tx in candidate_txs {
            Self::verify_passkey_auth_on(&self.chain_id, &staged_accounts, &tx)?;
            tx_digests.push(tx.signing_digest());

            let (energy_cost, burst_price, floor_burn) = match &tx.payload {
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::RevokePasskey { .. }
                | SystemPrimitivePayload::SetGuardianRecovery { .. }
                | SystemPrimitivePayload::RegisterAccount { .. }
                | SystemPrimitivePayload::TransferQtn { .. }
                | SystemPrimitivePayload::BondStake { .. }
                | SystemPrimitivePayload::DelegateStake { .. }
                | SystemPrimitivePayload::UndelegateStake { .. }
                | SystemPrimitivePayload::InitiateUnbond { .. }
                | SystemPrimitivePayload::ClaimUnbonded
                | SystemPrimitivePayload::SponsorEabFeeBurn { .. } => {
                    (ENERGY_COST_LIGHT_STATE, FEE_LIGHT_STATE_UQTN, 0)
                }
                SystemPrimitivePayload::RegisterMtcCert { .. } => {
                    (ENERGY_COST_MTC_ENTRY, FEE_MTC_ENTRY_UQTN, 0)
                }
                SystemPrimitivePayload::RevokeCert { .. } => {
                    (ENERGY_COST_REVOCATION, FEE_REVOCATION_UQTN, 0)
                }
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. } => (
                    ENERGY_COST_PQ_VETKD,
                    FEE_PQ_VETKD_UQTN,
                    FLOOR_BURN_VETKD_UQTN,
                ),
                SystemPrimitivePayload::RequestThresholdX509Cert { .. } => (
                    ENERGY_COST_THRESHOLD_X509,
                    FEE_THRESHOLD_X509_UQTN,
                    FLOOR_BURN_X509_UQTN,
                ),
            };

            // Pre-validate contract / business invariants before debiting energy/QTN
            let mut validated_x509_quorum: Vec<NodeId> = Vec::new();
            match &tx.payload {
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    ciphertext,
                    ..
                } => {
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                    verify_ciphertext_zk_proof(&self.vetkd_mpk, &enforced_scope, &bound_id, ciphertext)?;
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    ciphertext,
                    ..
                } => {
                    if new_height < *unlock_height {
                        return Err(format!(
                            "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                            new_height, unlock_height
                        ));
                    }
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    verify_ciphertext_zk_proof(&self.vetkd_mpk, &enforced_scope, &bound_id, ciphertext)?;
                }
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    validate_passkey_credential(new_cred)?;
                    if *enable_pq_lock {
                        let has_pq_already = staged_accounts[&tx.sender]
                            .credentials
                            .values()
                            .any(|c| c.alg == CosePasskeyAlg::MlDsa65PostQuantum);
                        if !has_pq_already && new_cred.alg != CosePasskeyAlg::MlDsa65PostQuantum {
                            return Err(
                                "cannot enable pq_lock without at least one COSE -49 ML-DSA-65 credential"
                                    .into(),
                            );
                        }
                    }
                }
                SystemPrimitivePayload::RevokePasskey { cred_id } => {
                    let acct = &staged_accounts[&tx.sender];
                    if !acct.credentials.contains_key(cred_id) {
                        return Err(format!("credential '{}' does not exist on account", cred_id));
                    }
                    if acct.credentials.len() <= 1 {
                        return Err(
                            "LOCKOUT_GUARD: cannot revoke the last remaining Passkey credential"
                                .into(),
                        );
                    }
                    if acct.pq_lock {
                        let remaining_pq = acct
                            .credentials
                            .iter()
                            .filter(|(k, c)| {
                                k.as_str() != cred_id.as_str()
                                    && c.alg == CosePasskeyAlg::MlDsa65PostQuantum
                            })
                            .count();
                        if remaining_pq == 0 {
                            return Err(
                                "LOCKOUT_GUARD: cannot revoke the last COSE -49 ML-DSA-65 credential while pq_lock is enabled"
                                    .into(),
                            );
                        }
                    }
                }
                SystemPrimitivePayload::SetGuardianRecovery { guardian_account } => {
                    if let Some(g) = guardian_account {
                        if *g == tx.sender {
                            return Err("guardian_account cannot be self".into());
                        }
                        if g.is_system_reserved() {
                            return Err(
                                "ACCOUNT_ID_SYSTEM_RESERVED: guardian_account cannot be a system reserved account"
                                    .into(),
                            );
                        }
                        if !staged_accounts.contains_key(g) {
                            return Err("guardian_account must be an existing registered account".into());
                        }
                    }
                }
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id,
                    initial_cred,
                    derivation_nonce,
                    initial_pop,
                    pq_lock,
                    initial_bond_uqtn,
                    initial_liquid_uqtn,
                } => {
                    validate_passkey_credential(initial_cred)?;
                    verify_user_account_derivation(
                        *new_account_id,
                        initial_cred.alg,
                        &initial_cred.public_key_bytes,
                        *derivation_nonce,
                    )
                    .map_err(|e| e.to_string())?;
                    if staged_accounts.contains_key(new_account_id) {
                        return Err("ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered".into());
                    }
                    if *pq_lock && initial_cred.alg != CosePasskeyAlg::MlDsa65PostQuantum {
                        return Err(
                            "cannot enable pq_lock on new account without COSE -49 ML-DSA-65 credential"
                                .into(),
                        );
                    }
                    verify_account_registration_pop(
                        &self.chain_id,
                        *new_account_id,
                        *derivation_nonce,
                        initial_cred,
                        *pq_lock,
                        initial_pop,
                    )?;
                    initial_bond_uqtn
                        .checked_add(*initial_liquid_uqtn)
                        .ok_or("initial account funding overflow")?;
                }
                SystemPrimitivePayload::BondStake { amount_uqtn } => {
                    if *amount_uqtn == 0 {
                        return Err("bond amount must be > 0".into());
                    }
                }
                SystemPrimitivePayload::DelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    if *amount_uqtn == 0 {
                        return Err("delegation amount must be > 0".into());
                    }
                    if validator_account.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot delegate stake to a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(validator_account) {
                        return Err("validator_account must be a registered account".into());
                    }
                }
                SystemPrimitivePayload::UndelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    let cur = staged_delegations
                        .get(&(tx.sender, *validator_account))
                        .copied()
                        .unwrap_or(0);
                    if *amount_uqtn == 0 || cur < *amount_uqtn {
                        return Err(format!(
                            "invalid undelegate amount: requested {}, delegated {}",
                            amount_uqtn, cur
                        ));
                    }
                }
                SystemPrimitivePayload::SponsorEabFeeBurn {
                    sponsor_ref,
                    amount_uqtn,
                } => {
                    if *amount_uqtn == 0 || sponsor_ref.is_empty() || sponsor_ref.len() > 128 {
                        return Err("invalid SponsorEabFeeBurn parameters".into());
                    }
                }
                SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                    let acct = &staged_accounts[&tx.sender];
                    if *amount_uqtn == 0 || acct.locked_bond_uqtn < *amount_uqtn {
                        return Err("invalid unbond amount".into());
                    }
                }
                SystemPrimitivePayload::ClaimUnbonded => {
                    let acct = &staged_accounts[&tx.sender];
                    if acct.unbonding_uqtn == 0 {
                        return Err("no unbonding balance to claim".into());
                    }
                    if new_height < acct.unbond_unlock_height {
                        return Err(format!(
                            "UNBOND_COOLDOWN_ACTIVE: unlocks at block #{} (current #{})",
                            acct.unbond_unlock_height, new_height
                        ));
                    }
                }
                SystemPrimitivePayload::RevokeCert { serial_be, .. } => {
                    let owner = staged_cert_owners
                        .get(serial_be.as_ref())
                        .ok_or("certificate serial not found")?;
                    if *owner != tx.sender {
                        return Err("UNAUTHORIZED_REVOCATION: caller does not own certificate".into());
                    }
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    common_name,
                    dns_sans,
                    subject_pk,
                    dacme_attestations,
                } => {
                    if dns_sans.is_empty() {
                        return Err("DACME_REJECTED: at least 1 DNS SAN required".into());
                    }
                    ml_dsa_65::PublicKey::try_from_bytes(**subject_pk)
                        .map_err(|_| "malformed subject ML-DSA-65 PK")?;
                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(subject_pk)).into();
                    let mut common_set: Option<BTreeSet<NodeId>> = None;
                    let mut norm_sans = Vec::with_capacity(dns_sans.len());
                    for raw_dom in dns_sans {
                        let dom = raw_dom.to_lowercase();
                        if !is_safe_dns_name(&dom) {
                            return Err(format!("invalid DNS SAN '{}'", raw_dom));
                        }
                        let valid_ids: BTreeSet<NodeId> = dacme_attestations
                            .iter()
                            .filter(|att| {
                                att.domain.to_lowercase() == dom
                                    && att.caa_authorized
                                    && att.challenge_verified
                                    && *att.spki_sha256 == spki_sha256
                                    && self
                                        .dacme_attestor_pks
                                        .get(&att.validator_id)
                                        .is_some_and(|pk| att.verify(pk))
                            })
                            .map(|att| att.validator_id)
                            .collect();
                        if valid_ids.len() < self.ica_transcript.threshold {
                            return Err(format!(
                                "DACME_QUORUM_REQUIRED: domain '{}' has only {}/{} signed validator attestations",
                                dom,
                                valid_ids.len(),
                                self.ica_transcript.threshold
                            ));
                        }
                        common_set = Some(match common_set {
                            None => valid_ids,
                            Some(prev) => prev.intersection(&valid_ids).copied().collect(),
                        });
                        norm_sans.push(dom);
                    }
                    if !common_name.is_empty() && !norm_sans.contains(&common_name.to_lowercase()) {
                        return Err("subject CN must match an authorized DNS SAN".into());
                    }
                    let overlap = common_set.unwrap_or_default();
                    if overlap.len() < self.ica_transcript.threshold {
                        return Err("DACME_QUORUM_REQUIRED: insufficient overlapping validator set".into());
                    }
                    validated_x509_quorum = overlap
                        .into_iter()
                        .take(self.ica_transcript.threshold)
                        .collect();
                }
                SystemPrimitivePayload::TransferQtn { to, .. } => {
                    if to.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer QTN to ZERO or a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(to) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::RegisterMtcCert { identity_uri, .. } => {
                    if identity_uri.is_empty() || identity_uri.len() > 256 {
                        return Err("invalid MTC identity_uri length".into());
                    }
                }
            }

            // Charge proportional weighted energy OR liquid QTN burst fee + mandatory floor burn!
            {
                let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                let use_energy = acct.available_energy_at(new_height) >= energy_cost;
                let extra_qtn_debit = match &tx.payload {
                    SystemPrimitivePayload::TransferQtn { amount_uqtn, .. }
                    | SystemPrimitivePayload::BondStake { amount_uqtn }
                    | SystemPrimitivePayload::DelegateStake { amount_uqtn, .. }
                    | SystemPrimitivePayload::SponsorEabFeeBurn { amount_uqtn, .. } => *amount_uqtn,
                    SystemPrimitivePayload::RegisterAccount {
                        initial_bond_uqtn,
                        initial_liquid_uqtn,
                        ..
                    } => initial_bond_uqtn
                        .checked_add(*initial_liquid_uqtn)
                        .ok_or("funding overflow")?,
                    _ => 0,
                };
                let fee_debit = if use_energy {
                    floor_burn
                } else {
                    burst_price
                        .checked_add(floor_burn)
                        .ok_or("fee arithmetic overflow")?
                };
                let total_needed = extra_qtn_debit
                    .checked_add(fee_debit)
                    .ok_or("debit arithmetic overflow")?;
                if acct.liquid_uqtn < total_needed {
                    return Err(format!(
                        "INSUFFICIENT_LIQUID_QTN: need {} uQTN (energy_covered={}), have {}",
                        total_needed, use_energy, acct.liquid_uqtn
                    ));
                }

                if use_energy {
                    let ok = acct.consume_energy(new_height, energy_cost);
                    debug_assert!(ok);
                    total_energy_consumed = total_energy_consumed
                        .checked_add(energy_cost)
                        .ok_or("energy overflow")?;
                    energy_covered_txs += 1;
                } else {
                    total_burst_fees_uqtn = total_burst_fees_uqtn
                        .checked_add(burst_price)
                        .ok_or("burst fee overflow")?;
                    paid_burst_txs += 1;
                }
                acct.liquid_uqtn -= fee_debit;
                total_floor_burns_uqtn = total_floor_burns_uqtn
                    .checked_add(floor_burn)
                    .ok_or("floor burn overflow")?;
                acct.tx_nonce += 1;
            }

            // Apply state transition onto staged snapshot
            match tx.payload {
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.credentials.insert(new_cred.cred_id.clone(), new_cred);
                    if enable_pq_lock {
                        acct.pq_lock = true;
                    }
                    acct.key_epoch += 1;
                }
                SystemPrimitivePayload::RevokePasskey { cred_id } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.credentials.remove(&cred_id);
                    acct.key_epoch += 1;
                }
                SystemPrimitivePayload::SetGuardianRecovery { guardian_account } => {
                    staged_accounts.get_mut(&tx.sender).unwrap().guardian_account =
                        guardian_account;
                }
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id,
                    initial_cred,
                    pq_lock,
                    initial_bond_uqtn,
                    initial_liquid_uqtn,
                    ..
                } => {
                    let total_fund = initial_bond_uqtn + initial_liquid_uqtn;
                    staged_accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= total_fund;
                    let mut credentials = BTreeMap::new();
                    credentials.insert(initial_cred.cred_id.clone(), initial_cred);
                    staged_accounts.insert(
                        new_account_id,
                        PasskeyAccountState {
                            account_id: new_account_id,
                            credentials,
                            pq_lock,
                            key_epoch: 1,
                            tx_nonce: 0,
                            locked_bond_uqtn: initial_bond_uqtn,
                            delegated_uqtn: 0,
                            unbonding_uqtn: 0,
                            unbond_unlock_height: 0,
                            liquid_uqtn: initial_liquid_uqtn,
                            last_energy_epoch: 0,
                            energy_spent_in_epoch: 0,
                            guardian_account: None,
                        },
                    );
                }
                SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
                    staged_accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= amount_uqtn;
                    let dst = staged_accounts.get_mut(&to).unwrap();
                    dst.liquid_uqtn = dst
                        .liquid_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("recipient balance overflow")?;
                }
                SystemPrimitivePayload::BondStake { amount_uqtn } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn -= amount_uqtn;
                    acct.locked_bond_uqtn = acct
                        .locked_bond_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("bond overflow")?;
                }
                SystemPrimitivePayload::DelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn -= amount_uqtn;
                    acct.delegated_uqtn = acct
                        .delegated_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("delegated overflow")?;
                    let entry = staged_delegations
                        .entry((tx.sender, validator_account))
                        .or_insert(0);
                    *entry = entry
                        .checked_add(amount_uqtn)
                        .ok_or("validator delegation overflow")?;
                }
                SystemPrimitivePayload::UndelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    let entry = staged_delegations
                        .get_mut(&(tx.sender, validator_account))
                        .unwrap();
                    *entry -= amount_uqtn;
                    if *entry == 0 {
                        staged_delegations.remove(&(tx.sender, validator_account));
                    }
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.delegated_uqtn -= amount_uqtn;
                    acct.unbonding_uqtn = acct
                        .unbonding_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("unbonding overflow")?;
                    acct.unbond_unlock_height = new_height
                        .checked_add(UNBOND_COOLDOWN_BLOCKS)
                        .ok_or("cooldown overflow")?;
                }
                SystemPrimitivePayload::SponsorEabFeeBurn { amount_uqtn, .. } => {
                    staged_accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= amount_uqtn;
                    total_floor_burns_uqtn = total_floor_burns_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("sponsor burn overflow")?;
                    total_sponsor_burns_uqtn = total_sponsor_burns_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("sponsor burn tracking overflow")?;
                }
                SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.locked_bond_uqtn -= amount_uqtn;
                    acct.unbonding_uqtn = acct
                        .unbonding_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("unbonding overflow")?;
                    acct.unbond_unlock_height = new_height
                        .checked_add(UNBOND_COOLDOWN_BLOCKS)
                        .ok_or("cooldown overflow")?;
                }
                SystemPrimitivePayload::ClaimUnbonded => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    let amt = acct.unbonding_uqtn;
                    acct.unbonding_uqtn = 0;
                    acct.unbond_unlock_height = 0;
                    acct.liquid_uqtn = acct
                        .liquid_uqtn
                        .checked_add(amt)
                        .ok_or("liquid overflow")?;
                }
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    ciphertext,
                    tpk,
                } => {
                    let call_id = staged_next_call_id;
                    staged_next_call_id += 1;
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                    newly_queued_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        ciphertext,
                        tpk,
                    });
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    ciphertext,
                    tpk,
                } => {
                    let call_id = staged_next_call_id;
                    staged_next_call_id += 1;
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    newly_queued_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        ciphertext,
                        tpk,
                    });
                }
                SystemPrimitivePayload::RegisterMtcCert {
                    identity_uri,
                    spki_sha256,
                    ..
                } => {
                    let serial_be = generate_random_serial_16(&mut temp_rng);
                    let smt_key = cert_smt_key(&self.ica_ski, &serial_be);
                    staged_smt.upsert_record(
                        smt_key,
                        CtCertRecord {
                            serial_bytes: ByteBuf::from(serial_be.clone()),
                            subject_dn: identity_uri,
                            spki_sha256,
                            logged_at_height: new_height,
                            updated_at_height: new_height,
                            expires_at_height: new_height + DEFAULT_LEAF_VALIDITY_BLOCKS,
                            status: CertLifecycleStatus::Active,
                        },
                        new_height,
                    );
                    staged_cert_owners.insert(serial_be, tx.sender);
                }
                SystemPrimitivePayload::RevokeCert {
                    serial_be,
                    reason_code,
                    revocation_utc,
                } => {
                    let smt_key = cert_smt_key(&self.ica_ski, &serial_be);
                    staged_smt
                        .revoke_certificate_at(&smt_key, reason_code, &revocation_utc, new_height)
                        .map_err(|e| e.to_string())?;
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    common_name,
                    dns_sans,
                    subject_pk,
                    ..
                } => {
                    let call_id = staged_next_call_id;
                    staged_next_call_id += 1;
                    let serial_be = generate_random_serial_16(&mut temp_rng);
                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(&subject_pk)).into();
                    let smt_key = cert_smt_key(&self.ica_ski, &serial_be);
                    let norm_sans: Vec<String> =
                        dns_sans.into_iter().map(|d| d.to_lowercase()).collect();
                    let subj_dn = DistinguishedName {
                        country: String::new(),
                        organization: String::new(),
                        common_name: if common_name.is_empty() {
                            norm_sans[0].clone()
                        } else {
                            common_name.to_lowercase()
                        },
                    };
                    staged_smt.upsert_record(
                        smt_key,
                        CtCertRecord {
                            serial_bytes: ByteBuf::from(serial_be.clone()),
                            subject_dn: subj_dn.display_dn(),
                            spki_sha256: ByteArray::new(spki_sha256),
                            logged_at_height: new_height,
                            updated_at_height: new_height,
                            expires_at_height: new_height + DEFAULT_LEAF_VALIDITY_BLOCKS,
                            status: CertLifecycleStatus::Active,
                        },
                        new_height,
                    );
                    staged_cert_owners.insert(serial_be.clone(), tx.sender);
                    let smt_proof = staged_smt.generate_proof(&smt_key);
                    let (_, _, not_before_utc, not_after_utc) =
                        leaf_validity_window(DEFAULT_LEAF_VALIDITY_DAYS);
                    let tbs_der = build_tbs_certificate_der(&TbsCertParams {
                        serial_be: serial_be.clone(),
                        issuer: self.ica_dn.clone(),
                        subject: subj_dn,
                        not_before_utc,
                        not_after_utc, // Dynamic UTC, 90 days <= 100-day Chrome 2027 cap
                        subject_pk: subject_pk.into_array(),
                        issuer_ski: self.ica_ski,
                        profile: CertProfile::EndEntityTlsServer, // Pure serverAuth EKU!
                        dns_sans: norm_sans,
                        email_sans: vec![],
                        uri_sans: vec![],
                        crl_dp_url: Some(DEFAULT_PUBLIC_CRL_URL.to_string()),
                        ca_issuers_url: Some(DEFAULT_PUBLIC_ICA_URL.to_string()),
                        smt_ct_proof_bytes: Some(smt_proof.to_bytes()),
                    });
                    newly_queued_syscalls.push(QueuedThresholdSyscall::ThresholdX509Sign {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        signer_quorum: validated_x509_quorum,
                        serial_be: ByteBuf::from(serial_be),
                        tbs_der: ByteBuf::from(tbs_der),
                    });
                }
            }
        }

        // =========================================================================
        // STAGE 2: Execute Post-Finality Threshold Syscalls queued at Block `h - 1`
        // (Only runs AFTER all candidate_txs succeeded!)
        // =========================================================================
        let ready_syscalls = std::mem::take(&mut self.pending_syscalls);
        let mut delivered_receipts = Vec::with_capacity(ready_syscalls.len());
        let default_vetkd_quorum: Vec<NodeId> = (1..=self.vetkd_mpk.threshold as u32).collect();

        for (idx, call) in ready_syscalls.iter().enumerate() {
            let res: Result<ThresholdSyscallReceipt, String> = match call {
                QueuedThresholdSyscall::VetKdDerive {
                    call_id,
                    enforced_scope,
                    identity,
                    ciphertext,
                    tpk,
                    ..
                } => self
                    .p2p_cluster
                    .request_vetkd_aggregated_share(
                        *call_id,
                        enforced_scope,
                        identity,
                        &default_vetkd_quorum,
                        ciphertext,
                        tpk,
                    )
                    .map(|agg| ThresholdSyscallReceipt::VetKdDerived {
                        call_id: *call_id,
                        completed_height: new_height,
                        enforced_scope: enforced_scope.clone(),
                        identity: identity.clone(),
                        aggregated_share: agg,
                    }),
                QueuedThresholdSyscall::ThresholdX509Sign {
                    call_id,
                    signer_quorum,
                    serial_be,
                    tbs_der,
                    ..
                } => {
                    let mut signed_opt = None;
                    for _attempt in 0..4 {
                        self.ensure_presig_bundles(1, 2)?;
                        let Some(pub_b) = self.public_bundle_queue.pop_front() else {
                            break;
                        };
                        let shares = self.p2p_cluster.request_threshold_shares(
                            &pub_b,
                            signer_quorum,
                            tbs_der,
                        )?;
                        match aggregate_bundle_and_finalize(
                            &self.ica_transcript,
                            &pub_b,
                            signer_quorum,
                            &shares,
                            None,
                            None,
                            tbs_der,
                            b"",
                        ) {
                            Ok(done) => {
                                signed_opt = Some((done.signature, done.winning_slot));
                                break;
                            }
                            Err(crate::signer::ThresholdSignError::AllSlotsRejected { .. }) => {
                                continue;
                            }
                            Err(crate::signer::ThresholdSignError::MaliciousShareDetected {
                                disputed_slot,
                                ..
                            }) => {
                                let openings = self.p2p_cluster.request_disputed_slot_masks(
                                    pub_b.bundle_id,
                                    disputed_slot,
                                    signer_quorum,
                                );
                                let audited = aggregate_bundle_and_finalize(
                                    &self.ica_transcript,
                                    &pub_b,
                                    signer_quorum,
                                    &shares,
                                    Some(&openings),
                                    None,
                                    tbs_der,
                                    b"",
                                );
                                return Err(format!("byzantine threshold share: {:?}", audited));
                            }
                            Err(e) => return Err(format!("threshold sign failed: {:?}", e)),
                        }
                    }
                    let (sig, win_slot) =
                        signed_opt.ok_or("exhausted PreSignatureBundles in block execution")?;
                    let cert_der = assemble_x509_certificate_der(tbs_der, &sig);
                    Ok(ThresholdSyscallReceipt::X509CertificateIssued {
                        call_id: *call_id,
                        completed_height: new_height,
                        serial_hex: hex::encode(serial_be),
                        cert_der: ByteBuf::from(cert_der),
                        winning_slot: win_slot,
                    })
                }
            };

            match res {
                Ok(rec) => delivered_receipts.push(rec),
                Err(e) => {
                    // Restore unexecuted syscalls so nothing is silently lost!
                    self.pending_syscalls = ready_syscalls[idx..].to_vec();
                    return Err(e);
                }
            }
        }

        // =========================================================================
        // STAGE 3: EIP-1559 50% Burst Burn + 100% Floor Burn + 40/45/15 PoS-BFT Split
        // =========================================================================
        let base_emission = block_base_emission_uqtn(new_height);
        let burst_burned_uqtn = total_burst_fees_uqtn / 2;
        let fee_to_pool = total_burst_fees_uqtn - burst_burned_uqtn;
        let burned_uqtn = burst_burned_uqtn
            .checked_add(total_floor_burns_uqtn)
            .ok_or("burn overflow")?;
        let distributable_pool = base_emission
            .checked_add(fee_to_pool)
            .ok_or("distributable pool overflow")?;

        let validator_pool_uqtn = distributable_pool * 40 / 100;
        let signer_pool_uqtn = distributable_pool * 45 / 100;
        let archive_pool_uqtn = distributable_pool - validator_pool_uqtn - signer_pool_uqtn;

        let proposer_entry = staged_accounts
            .entry(proposer_account)
            .or_insert(PasskeyAccountState {
                account_id: proposer_account,
                credentials: BTreeMap::new(),
                pq_lock: true,
                key_epoch: 1,
                tx_nonce: 0,
                locked_bond_uqtn: 0,
                delegated_uqtn: 0,
                unbonding_uqtn: 0,
                unbond_unlock_height: 0,
                liquid_uqtn: 0,
                last_energy_epoch: 0,
                energy_spent_in_epoch: 0,
                guardian_account: None,
            });
        proposer_entry.liquid_uqtn = proposer_entry
            .liquid_uqtn
            .checked_add(validator_pool_uqtn)
            .ok_or("validator reward overflow")?;

        let signer_acct = staged_accounts.get_mut(&self.signer_pool_account).unwrap();
        signer_acct.liquid_uqtn = signer_acct
            .liquid_uqtn
            .checked_add(signer_pool_uqtn)
            .ok_or("signer reward overflow")?;

        let archive_acct = staged_accounts.get_mut(&self.archive_pool_account).unwrap();
        archive_acct.liquid_uqtn = archive_acct
            .liquid_uqtn
            .checked_add(archive_pool_uqtn)
            .ok_or("archive reward overflow")?;

        let new_total_supply = self
            .total_liquid_and_locked_supply_uqtn
            .checked_add(base_emission)
            .and_then(|s| s.checked_sub(burned_uqtn))
            .ok_or("supply conservation arithmetic error")?;
        let new_cum_burned = self
            .cumulative_burned_uqtn
            .checked_add(burned_uqtn)
            .ok_or("cumulative burn overflow")?;

        // Commit staged state atomically
        self.accounts = staged_accounts;
        self.delegations = staged_delegations;
        self.smt_ct = staged_smt;
        self.cert_owners = staged_cert_owners;
        self.next_call_id = staged_next_call_id;
        self.pending_syscalls = newly_queued_syscalls;
        self.total_liquid_and_locked_supply_uqtn = new_total_supply;
        self.cumulative_burned_uqtn = new_cum_burned;
        self.cumulative_fiat_sponsor_burned_uqtn = self
            .cumulative_fiat_sponsor_burned_uqtn
            .saturating_add(total_sponsor_burns_uqtn);
        for rec in &delivered_receipts {
            let cid = match rec {
                ThresholdSyscallReceipt::VetKdDerived { call_id, .. }
                | ThresholdSyscallReceipt::X509CertificateIssued { call_id, .. } => *call_id,
            };
            self.completed_receipts.insert(cid, rec.clone());
        }

        // =========================================================================
        // STAGE 4: Full Block State Root + `43-of-64` (128-bit+ PQ) BFT Finality!
        // =========================================================================
        let smt_ct_root = self.smt_ct.root();
        let accounts_root = compute_accounts_root(&self.accounts);
        let tx_merkle_root = hash_digest_list(b"QTN-TX-ROOT-V3|", &tx_digests);
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let receipts_root = hash_digest_list(
            b"QTN-RECEIPTS-ROOT-V3|",
            &delivered_receipts
                .iter()
                .map(ThresholdSyscallReceipt::digest)
                .collect::<Vec<_>>(),
        );
        let block_state_root = FinalizedPublicBlock::compute_state_root(
            &self.chain_id,
            new_height,
            &prev_block_hash,
            &smt_ct_root,
            &accounts_root,
            &tx_merkle_root,
            &pending_syscalls_root,
            &receipts_root,
            new_total_supply,
            new_cum_burned,
        );

        let consensus_quorum: Vec<u32> = (1..=self.fast_consensus.pk.threshold as u32).collect();
        let r1 = self
            .fast_consensus
            .preprocess_round1(&consensus_quorum, &mut self.rng);
        let fast_plane_finality_sig =
            self.fast_consensus
                .certify_block_root_with_view(r1, new_height, 0, block_state_root);

        let pos_seal = ServiceStakedPosSeal {
            proposer_account,
            epoch: new_height / QUOTA_EPOCH_BLOCKS,
            view_round: 0,
            total_active_stake_uqtn: self.total_active_stake_uqtn(),
            base_emission_uqtn: base_emission,
        };

        self.height = new_height;
        let blk = FinalizedPublicBlock {
            chain_id: self.chain_id.clone(),
            height: new_height,
            prev_block_hash,
            smt_ct_root,
            accounts_root,
            tx_merkle_root,
            pending_syscalls_root,
            receipts_root,
            block_state_root,
            tx_count: tx_digests.len(),
            energy_covered_txs,
            paid_burst_txs,
            total_energy_consumed,
            floor_burned_uqtn: total_floor_burns_uqtn,
            burst_burned_uqtn,
            burned_uqtn,
            validator_pool_uqtn,
            signer_pool_uqtn,
            archive_pool_uqtn,
            total_supply_uqtn: new_total_supply,
            cumulative_burned_uqtn: new_cum_burned,
            pos_seal,
            fast_plane_finality_sig,
            delivered_receipts,
        };
        self.last_block_header_hash = blk.header_hash();
        self.block_summaries.push(blk.to_summary(format!("passkey-txs:{}", blk.tx_count)));
        self.finalized_chain.push(blk.clone());
        Ok(blk)
    }
}
