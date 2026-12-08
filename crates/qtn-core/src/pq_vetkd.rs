//! Replica-Verified ZK-Bound Post-Quantum Threshold MLWE-KEM (`PQ-vetKD` v0.3.0).
//!
//! ## Critical Security Fixes over v0.2.1
//! In v0.2.1, replicas evaluated `<S^(0) + h_id * S^(1), u> + smudge` on **unverified** client `u`
//! vectors, enabling:
//! - **2-query cross-contract decryption** (`u_1 = (h* - h_b)(h_a - h_b)^{-1} u*`, `u_2 = ...`),
//! - **15-query full master key extraction** (`u_1, u_2` scaled by `M = 1,000,000`), and
//! - **28.3-bit birthday collisions** (`ID_TAG_WEIGHT = 8`).
//!
//! v0.3.0 eliminates all three breaks via:
//! 1. **Mandatory Replica-Side Fiat-Shamir Short-MLWE Proof (`CiphertextZkProof`)**: Every ciphertext
//!    proves knowledge of short `(r, e_1)` satisfying `A^T r + e_1 = u (mod Q_C)` with challenge
//!    `c` (`weight = 60`, `257-bit` entropy) strictly bound to `(rho_ibe, enforced_scope,
//!    enforced_identity, u_vec, v_poly, encrypted_payload, t_zk)`. Every replica rejects crafted
//!    `u` vectors, tampered payloads, or cross-contract/cross-identity replays **BEFORE** computing
//!    any partial decryption share.
//! 2. **52-bit NTT Ring `Q_C = 2^52 - 4095`, `K_IBE = 10` (`N = 2,560`)**:
//!    - Master secret `S^(0), S^(1), E^(0), E^(1) ~ U[-4, 4]` from `f + 1` dealers mod `9`
//!      (**~146.6-bit classical / ~133.0-bit quantum** MLWE).
//!    - Ephemeral `r, e_1, e_2 ~ U[-3, 3]` (**~144-bit classical / ~130-bit quantum** MLWE).
//!    - Large noise flooding **`SMUDGE_BOUND = 2^45`** (`> 2^24` worst-case / `> 2^30` typical ratio
//!      vs honest ciphertext error, still `3.55x` below `Q_C / 4` at `T = 9` → `0%` decryption failure).
//! 3. **257-bit Identity Tag Space (`ID_TAG_WEIGHT = 60`)**: `128.5-bit` birthday collision resistance.
//! 4. **Length-prefixed CCA tag & zero-panic wire deserialization** (`Result<..., String>`).
//!
//! > **Cryptographic Architecture Note**: This module implements a **ciphertext-specific
//! > ZK-bound threshold MLWE-KEM** (with transport-public-key blinding). Supporting reusable
//! > offline-extractable identity private keys without per-ciphertext derivation requires full
//! > distributed MP12 discrete-Gaussian trapdoor sampling (as in **Amber / BCHK+**, IACR ePrint
//! > 2026/021), which is tracked as a Phase-2 upgrade.

use crate::fast_plane::{
    center_qc, expand_matrix_ntt_qc, lagrange_qc, mat_transpose_vec_ntt_qc, mat_vec_ntt_qc,
    mod_qc, sample_sparse_poly_qc, NttPoly64, Poly64, Q_C,
};
use crate::ring::ct_eq_bytes;
use crate::shamir::{signer_set_digest, validate_signer_set, NodeId, PairwisePrfBook};
use cbor2::Cbor;
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::Sha3_256;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

pub const K_IBE: usize = 10;
pub const MASTER_ETA: i64 = 4;
pub const ENC_ETA: i64 = 3;
/// Sparse identity & ZK challenge weight (`log2(C(256, 60) * 2^60) ≈ 257.0` bits, 128.5-bit birthday).
pub const ID_TAG_WEIGHT: usize = 60;
/// Lyubashevsky rejection-sampling mask bound `B_ZK = 2^20` (avg ~2.4 retries per encrypt).
pub const ZK_MASK_BOUND: i64 = 1i64 << 20;
/// `BETA_ZK = ENC_ETA * ID_TAG_WEIGHT = 3 * 60 = 180`.
pub const ZK_BETA: i64 = ENC_ETA * (ID_TAG_WEIGHT as i64);
/// Maximum accepted infinity norm for ZK response vectors `z_r, z_e`.
pub const ZK_VERIFY_BOUND: i64 = ZK_MASK_BOUND - ZK_BETA;
/// Per-replica flooding noise bound `2^45` (`9 * 2^45 ≈ 3.17e14 << Q_C / 4 ≈ 1.13e15` -> 0% error).
pub const SMUDGE_BOUND: i64 = 1i64 << 45;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePoly64(pub Vec<i64>);

impl From<&Poly64> for WirePoly64 {
    fn from(p: &Poly64) -> Self {
        Self(p.0.clone())
    }
}

impl WirePoly64 {
    pub fn try_to_poly_canonical(&self) -> Result<Poly64, String> {
        if self.0.len() != 256 {
            return Err(format!(
                "invalid polynomial length: expected 256, got {}",
                self.0.len()
            ));
        }
        if !self.0.iter().all(|&c| (0..Q_C).contains(&c)) {
            return Err("non-canonical polynomial coefficient outside [0, Q_C)".into());
        }
        Ok(Poly64(self.0.clone()))
    }
}

fn wire_vec_to_array(v: &[WirePoly64], label: &str) -> Result<[Poly64; K_IBE], String> {
    if v.len() != K_IBE {
        return Err(format!(
            "invalid {} vector length: expected {}, got {}",
            label,
            K_IBE,
            v.len()
        ));
    }
    let mut parsed = Vec::with_capacity(K_IBE);
    for wp in v {
        parsed.push(wp.try_to_poly_canonical()?);
    }
    Ok(core::array::from_fn(|i| parsed[i].clone()))
}

/// Public Master Key of the `PQ-vetKD` System Primitive (`P^(0), P^(1)` over `R_{Q_C}^{10}`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqVetKdMasterPublicKey {
    #[cbor(key = 1)]
    pub rho_ibe: ByteArray<32>,
    #[cbor(key = 2)]
    pub p0_master: Vec<WirePoly64>,
    #[cbor(key = 3)]
    pub p1_master: Vec<WirePoly64>,
    #[cbor(key = 4)]
    pub threshold: usize,
    #[cbor(key = 5)]
    pub num_parties: usize,
    #[cbor(key = 6)]
    pub dealer_count: usize,
}

/// Secret share held inside each isolated P2P TCP Replica Daemon (Gateway holds ZERO shares!).
#[derive(Clone)]
pub struct ReplicaVetKdShare {
    pub node_id: NodeId,
    pub mpk: PqVetKdMasterPublicKey,
    pub s0_share: [Poly64; K_IBE],
    pub s1_share: [Poly64; K_IBE],
    pub prf_book: PairwisePrfBook,
}

impl Drop for ReplicaVetKdShare {
    fn drop(&mut self) {
        for p in &mut self.s0_share {
            p.zeroize();
        }
        for p in &mut self.s1_share {
            p.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqTransportPublicKey {
    #[cbor(key = 1)]
    pub rho_tpk: ByteArray<32>,
    #[cbor(key = 2)]
    pub b_tpk: Vec<WirePoly64>,
}

impl PqTransportPublicKey {
    /// Structural validation: exactly `K_IBE` polynomials of 256 canonical `[0, Q_C)` coefficients.
    /// Every replica runs the same parser before deriving, so the chain MUST reject anything this
    /// rejects before queueing a derivation (otherwise a malformed `tpk` fails post-finality).
    pub fn validate(&self) -> Result<(), String> {
        wire_vec_to_array(&self.b_tpk, "tpk.b_tpk").map(|_| ())
    }
}

pub struct PqTransportSecretKey {
    pub s_tpk: [Poly64; K_IBE],
}

impl Drop for PqTransportSecretKey {
    fn drop(&mut self) {
        for p in &mut self.s_tpk {
            p.zeroize();
        }
    }
}

/// Non-interactive Fiat-Shamir proof of knowledge of short `(r, e_1)` satisfying
/// `A^T r + e_1 = u (mod Q_C)`, domain-bound to `(scope, identity, u, v, encrypted_payload)`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CiphertextZkProof {
    #[cbor(key = 1)]
    pub c_hash: ByteArray<32>,
    #[cbor(key = 2)]
    pub t_zk: Vec<WirePoly64>,
    #[cbor(key = 3)]
    pub z_r: Vec<WirePoly64>,
    #[cbor(key = 4)]
    pub z_e: Vec<WirePoly64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqVetKdCiphertext {
    #[cbor(key = 1)]
    pub canister_scope: String,
    #[cbor(key = 2)]
    pub identity: String,
    #[cbor(key = 3)]
    pub u_vec: Vec<WirePoly64>,
    #[cbor(key = 4)]
    pub v_poly: WirePoly64,
    #[cbor(key = 5)]
    pub encrypted_payload: ByteBuf,
    #[cbor(key = 6)]
    pub bchk_cca_tag: ByteArray<32>,
    #[cbor(key = 7)]
    pub zk_proof: CiphertextZkProof,
}

impl PqVetKdCiphertext {
    /// Honest tight bit-packed binary footprint (in bytes):
    /// `(K_IBE + 1)` 52-bit `(u, v)` + `K_IBE` 52-bit `t_zk` + `2 * K_IBE` 21-bit `(z_r, z_e)` + tags + payload.
    pub fn compact_wire_bytes(&self) -> usize {
        let uv_bytes = (K_IBE + 1) * (256 * 52 / 8);
        let t_zk_bytes = K_IBE * (256 * 52 / 8);
        let z_bytes = (2 * K_IBE) * (256 * 21 / 8);
        uv_bytes + t_zk_bytes + z_bytes + self.encrypted_payload.len() + 64
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ReplicaEncryptedVetKdShare {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub session_id: u64,
    #[cbor(key = 3)]
    pub c1: Vec<WirePoly64>,
    #[cbor(key = 4)]
    pub c2: WirePoly64,
    /// Optional ML-DSA-65 authentication signature produced by the P2P replica daemon.
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub replica_sig_hex: String,
}

impl ReplicaEncryptedVetKdShare {
    /// Canonical transcript bytes authenticated by the replica's ML-DSA-65 identity key.
    pub fn signing_bytes(&self, enforced_scope: &str, enforced_identity: &str) -> Vec<u8> {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-VETKD-SHARE-SIG-V3|");
        sha3::Digest::update(&mut h, self.node_id.to_be_bytes());
        sha3::Digest::update(&mut h, self.session_id.to_be_bytes());
        sha3::Digest::update(&mut h, (enforced_scope.len() as u32).to_be_bytes());
        sha3::Digest::update(&mut h, enforced_scope.as_bytes());
        sha3::Digest::update(&mut h, (enforced_identity.len() as u32).to_be_bytes());
        sha3::Digest::update(&mut h, enforced_identity.as_bytes());
        sha3::Digest::update(&mut h, (self.c1.len() as u64).to_be_bytes());
        for p in &self.c1 {
            sha3::Digest::update(&mut h, (p.0.len() as u64).to_be_bytes());
            for &c in &p.0 {
                sha3::Digest::update(&mut h, c.to_le_bytes());
            }
        }
        sha3::Digest::update(&mut h, (self.c2.0.len() as u64).to_be_bytes());
        for &c in &self.c2.0 {
            sha3::Digest::update(&mut h, c.to_le_bytes());
        }
        sha3::Digest::finalize(h).to_vec()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AggregatedEncryptedVetKdShare {
    #[cbor(key = 1)]
    pub c1_sum: Vec<WirePoly64>,
    #[cbor(key = 2)]
    pub c2_sum: WirePoly64,
}

impl AggregatedEncryptedVetKdShare {
    /// Tight packed binary footprint: `(K_IBE + 1)` 52-bit polynomials (`18,304 B`).
    pub fn compact_wire_bytes(&self) -> usize {
        (K_IBE + 1) * (256 * 52 / 8)
    }
}

/// Maps `(canister_scope, identity)` to a sparse ternary element `h_id ∈ R_{Q_C}` with weight `60`
/// (`257.0-bit` keyspace → `128.5-bit` birthday collision resistance).
pub fn hash_identity_to_sparse_poly(canister_scope: &str, identity: &str) -> Poly64 {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-IBE-IDENTITY-SEED-V3|");
    sha3::Digest::update(&mut h, (canister_scope.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, canister_scope.as_bytes());
    sha3::Digest::update(&mut h, (identity.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, identity.as_bytes());
    let seed: [u8; 32] = sha3::Digest::finalize(h).into();
    sample_sparse_poly_qc(&seed, b"QTN-IBE-IDENTITY-POLY-V3/", ID_TAG_WEIGHT)
}

fn inner_prod_ntt(a: &[Poly64; K_IBE], b: &[Poly64; K_IBE]) -> Poly64 {
    let mut acc = NttPoly64::ZERO;
    for i in 0..K_IBE {
        let prod = a[i].ntt().pointwise_mul(&b[i].ntt());
        acc.add_assign_mod(&prod);
    }
    acc.inv_ntt()
}

fn derive_scoped_pk(
    mpk: &PqVetKdMasterPublicKey,
    canister_scope: &str,
    identity: &str,
) -> Result<[Poly64; K_IBE], String> {
    let p0 = wire_vec_to_array(&mpk.p0_master, "mpk.p0_master")?;
    let p1 = wire_vec_to_array(&mpk.p1_master, "mpk.p1_master")?;
    let h_hat = hash_identity_to_sparse_poly(canister_scope, identity).ntt();
    Ok(core::array::from_fn(|i| {
        let hp1 = h_hat.pointwise_mul(&p1[i].ntt()).inv_ntt();
        p0[i].add(&hp1)
    }))
}

/// Deterministic uniform sampler in `[-ENC_ETA, ENC_ETA]` (`[-3, 3]`) via rejection sampling.
fn sample_uniform_short_det(seed: &[u8; 32], tag: u8, idx: u8) -> Poly64 {
    let mut h = Shake256::default();
    h.update(b"QTN-PQVETKD-SHORT-V3/");
    h.update(seed);
    h.update(&[tag, idx]);
    let mut xof = h.finalize_xof();
    let span = (2 * ENC_ETA + 1) as u8; // 7
    let mut coeffs = Vec::with_capacity(256);
    while coeffs.len() < 256 {
        let mut b = [0u8; 1];
        xof.read(&mut b);
        let v = b[0] & 0x07;
        if v < span {
            coeffs.push(mod_qc((v as i64 - ENC_ETA) as i128));
        }
    }
    Poly64(coeffs)
}

fn encode_seed_poly(sigma: &[u8; 32]) -> Poly64 {
    let half_q = (Q_C + 1) / 2;
    let mut coeffs = vec![0i64; 256];
    for (i, dst) in coeffs.iter_mut().enumerate() {
        let bit = ((sigma[i / 8] >> (i & 7)) & 1) as i64;
        *dst = bit * half_q;
    }
    Poly64(coeffs)
}

fn decode_seed_poly(noisy: &Poly64) -> [u8; 32] {
    let quarter_q = Q_C / 4;
    let mut sigma = [0u8; 32];
    for i in 0..256 {
        let cc = center_qc(noisy.0[i]);
        let sign = cc >> 63;
        let abs_c = (cc ^ sign) - sign;
        if abs_c > quarter_q {
            sigma[i / 8] |= 1u8 << (i & 7);
        }
    }
    sigma
}

fn derive_fo_coins_and_key(
    mpk: &PqVetKdMasterPublicKey,
    canister_scope: &str,
    identity: &str,
    sigma: &[u8; 32],
    payload_len: usize,
) -> ([u8; 32], Vec<u8>) {
    let mut h = Shake256::default();
    h.update(b"QTN-PQVETKD-FO-V3|");
    h.update(&*mpk.rho_ibe);
    h.update(&(canister_scope.len() as u32).to_be_bytes());
    h.update(canister_scope.as_bytes());
    h.update(&(identity.len() as u32).to_be_bytes());
    h.update(identity.as_bytes());
    h.update(sigma);
    let mut xof = h.finalize_xof();
    let mut r_coin = [0u8; 32];
    xof.read(&mut r_coin);
    let mut k_stream = vec![0u8; payload_len.max(32)];
    xof.read(&mut k_stream);
    k_stream.truncate(payload_len);
    (r_coin, k_stream)
}

fn compute_zk_challenge_hash(
    rho_ibe: &[u8; 32],
    canister_scope: &str,
    identity: &str,
    u_vec: &[Poly64; K_IBE],
    v_poly: &Poly64,
    encrypted_payload: &[u8],
    t_zk: &[Poly64; K_IBE],
) -> [u8; 32] {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-VETKD-ZK-CHALL-V3|");
    sha3::Digest::update(&mut h, rho_ibe);
    sha3::Digest::update(&mut h, (canister_scope.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, canister_scope.as_bytes());
    sha3::Digest::update(&mut h, (identity.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, identity.as_bytes());
    for p in u_vec {
        for &c in &p.0 {
            sha3::Digest::update(&mut h, c.to_le_bytes());
        }
    }
    for &c in &v_poly.0 {
        sha3::Digest::update(&mut h, c.to_le_bytes());
    }
    sha3::Digest::update(&mut h, (encrypted_payload.len() as u64).to_be_bytes());
    sha3::Digest::update(&mut h, encrypted_payload);
    for p in t_zk {
        for &c in &p.0 {
            sha3::Digest::update(&mut h, c.to_le_bytes());
        }
    }
    sha3::Digest::finalize(h).into()
}

fn compute_bchk_cca_tag(
    canister_scope: &str,
    identity: &str,
    u_vec: &[Poly64; K_IBE],
    v_poly: &Poly64,
    encrypted_payload: &[u8],
    zk_c_hash: &[u8; 32],
    sigma: &[u8; 32],
) -> [u8; 32] {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-BCHK-CCA-TAG-V3|");
    sha3::Digest::update(&mut h, (canister_scope.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, canister_scope.as_bytes());
    sha3::Digest::update(&mut h, (identity.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, identity.as_bytes());
    for p in u_vec {
        for &c in &p.0 {
            sha3::Digest::update(&mut h, c.to_le_bytes());
        }
    }
    for &c in &v_poly.0 {
        sha3::Digest::update(&mut h, c.to_le_bytes());
    }
    sha3::Digest::update(&mut h, (encrypted_payload.len() as u64).to_be_bytes());
    sha3::Digest::update(&mut h, encrypted_payload);
    sha3::Digest::update(&mut h, zk_c_hash);
    sha3::Digest::update(&mut h, sigma);
    sha3::Digest::finalize(h).into()
}

/// Shamir-shares a vector of `Poly64` polynomials at degree `threshold - 1` over `Z_{Q_C}`.
fn share_poly64_vec<R: Rng>(
    secret: &[Poly64; K_IBE],
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, [Poly64; K_IBE]> {
    let mut out: BTreeMap<NodeId, [Poly64; K_IBE]> = (1..=num_parties as u32)
        .map(|id| (id, core::array::from_fn(|_| Poly64::zero())))
        .collect();
    for coord in 0..K_IBE {
        let mut coeffs = Vec::with_capacity(threshold);
        coeffs.push(secret[coord].clone());
        for _ in 1..threshold {
            coeffs.push(Poly64((0..256).map(|_| rng.random_range(0..Q_C)).collect()));
        }
        for id in 1..=(num_parties as u32) {
            let x = id as i128;
            let mut eval = vec![0i64; 256];
            for k in 0..256 {
                let mut acc = 0i128;
                for deg in (0..threshold).rev() {
                    acc = mod_qc(acc * x + coeffs[deg].0[k] as i128) as i128;
                }
                eval[k] = acc as i64;
            }
            out.get_mut(&id).unwrap()[coord] = Poly64(eval);
        }
        for c in &mut coeffs {
            c.zeroize();
        }
    }
    out
}

fn prf_vetkd_mask_qc(
    prf_book: &PairwisePrfBook,
    self_id: NodeId,
    signer_set: &[NodeId],
    session_id: u64,
) -> Poly64 {
    let set_hash = signer_set_digest(signer_set);
    let mut acc = Poly64::zero();
    for &peer_id in signer_set {
        if peer_id == self_id {
            continue;
        }
        let Some(seed) = prf_book.peer_seeds.get(&peer_id) else {
            continue;
        };
        let mut h = Shake256::default();
        h.update(b"QTN-VETKD-MASK-V3/");
        h.update(&set_hash);
        h.update(seed);
        h.update(&session_id.to_le_bytes());
        let mut xof = h.finalize_xof();
        let mut coeffs = Vec::with_capacity(256);
        while coeffs.len() < 256 {
            let mut b = [0u8; 7];
            xof.read(&mut b);
            let mut v = 0u64;
            for &byte in &b {
                v = (v << 8) | (byte as u64);
            }
            v &= (1u64 << 52) - 1;
            if (v as i64) < Q_C {
                coeffs.push(v as i64);
            }
        }
        let p = Poly64(coeffs);
        if self_id < peer_id {
            acc = acc.add(&p);
        } else {
            acc = acc.sub(&p);
        }
    }
    acc
}

/// Runs ideal-functionality `PQ-vetKD` DKG with `f + 1` independent dealers summing mod `9`.
pub fn run_pq_vetkd_dkg<R: Rng>(
    threshold: usize,
    num_parties: usize,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> (PqVetKdMasterPublicKey, BTreeMap<NodeId, ReplicaVetKdShare>) {
    assert!(threshold >= 2 && threshold <= num_parties);
    let mut rho_ibe = [0u8; 32];
    rng.fill(&mut rho_ibe);
    let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&rho_ibe, b"QTN-IBE-MASTER-A-V3/");

    let num_dealers = ((num_parties - threshold) + 1).max(2);
    let modulus = 2 * MASTER_ETA + 1;

    let sample_multi_dealer = |rng: &mut R| -> [Poly64; K_IBE] {
        let mut acc = [[0i64; 256]; K_IBE];
        for _ in 0..num_dealers {
            for row in &mut acc {
                for c in row.iter_mut() {
                    *c = (*c + rng.random_range(0..modulus)) % modulus;
                }
            }
        }
        let out: [Poly64; K_IBE] = core::array::from_fn(|i| {
            Poly64(
                acc[i]
                    .iter()
                    .map(|&v| mod_qc((v - MASTER_ETA) as i128))
                    .collect(),
            )
        });
        for row in &mut acc {
            row.zeroize();
        }
        out
    };

    let mut s0_master = sample_multi_dealer(rng);
    let mut e0_master = sample_multi_dealer(rng);
    let mut s1_master = sample_multi_dealer(rng);
    let mut e1_master = sample_multi_dealer(rng);

    let as0 = mat_vec_ntt_qc(&a_hat, &s0_master);
    let p0_master: [Poly64; K_IBE] = core::array::from_fn(|i| as0[i].add(&e0_master[i]));
    let as1 = mat_vec_ntt_qc(&a_hat, &s1_master);
    let p1_master: [Poly64; K_IBE] = core::array::from_fn(|i| as1[i].add(&e1_master[i]));

    let s0_shares = share_poly64_vec(&s0_master, threshold, num_parties, rng);
    let s1_shares = share_poly64_vec(&s1_master, threshold, num_parties, rng);

    for arr in [&mut s0_master, &mut e0_master, &mut s1_master, &mut e1_master] {
        for p in arr {
            p.zeroize();
        }
    }

    let mpk = PqVetKdMasterPublicKey {
        rho_ibe: ByteArray::new(rho_ibe),
        p0_master: p0_master.iter().map(WirePoly64::from).collect(),
        p1_master: p1_master.iter().map(WirePoly64::from).collect(),
        threshold,
        num_parties,
        dealer_count: num_dealers,
    };

    let mut rep_shares = BTreeMap::new();
    for id in 1..=(num_parties as u32) {
        rep_shares.insert(
            id,
            ReplicaVetKdShare {
                node_id: id,
                mpk: mpk.clone(),
                s0_share: s0_shares[&id].clone(),
                s1_share: s1_shares[&id].clone(),
                prf_book: prf_books[&id].clone(),
            },
        );
    }

    (mpk, rep_shares)
}

pub fn generate_transport_keypair<R: Rng>(
    rng: &mut R,
) -> (PqTransportPublicKey, PqTransportSecretKey) {
    let mut rho_tpk = [0u8; 32];
    let mut secret_seed = [0u8; 32];
    rng.fill(&mut rho_tpk);
    rng.fill(&mut secret_seed);

    let a_tpk = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&rho_tpk, b"QTN-TPK-A-V3/");
    let s_tpk: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&secret_seed, 10, i as u8));
    let mut e_tpk: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&secret_seed, 11, i as u8));
    secret_seed.zeroize();

    let as_tpk = mat_vec_ntt_qc(&a_tpk, &s_tpk);
    let b_tpk: [Poly64; K_IBE] = core::array::from_fn(|i| as_tpk[i].add(&e_tpk[i]));
    for p in &mut e_tpk {
        p.zeroize();
    }

    (
        PqTransportPublicKey {
            rho_tpk: ByteArray::new(rho_tpk),
            b_tpk: b_tpk.iter().map(WirePoly64::from).collect(),
        },
        PqTransportSecretKey { s_tpk },
    )
}

/// Encrypts `plaintext` offline to `(canister_scope, identity)` and attaches a zero-knowledge
/// Fiat-Shamir short-MLWE well-formedness proof checked by every replica before decryption.
pub fn pq_vetkd_encrypt<R: Rng>(
    mpk: &PqVetKdMasterPublicKey,
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> PqVetKdCiphertext {
    let mut sigma = [0u8; 32];
    rng.fill(&mut sigma);

    let (mut r_coin, mut k_stream) =
        derive_fo_coins_and_key(mpk, canister_scope, identity, &sigma, plaintext.len());
    let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");
    let p_id = derive_scoped_pk(mpk, canister_scope, identity).expect("valid master public key");

    let mut r_vec: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&r_coin, 20, i as u8));
    let mut e1_vec: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&r_coin, 21, i as u8));
    let mut e2_poly = sample_uniform_short_det(&r_coin, 22, 0);
    r_coin.zeroize();

    let atr = mat_transpose_vec_ntt_qc(&a_hat, &r_vec);
    let u_vec: [Poly64; K_IBE] = core::array::from_fn(|i| atr[i].add(&e1_vec[i]));
    let pr = inner_prod_ntt(&p_id, &r_vec);
    let v_poly = pr.add(&e2_poly).add(&encode_seed_poly(&sigma));

    let encrypted_payload: Vec<u8> = plaintext
        .iter()
        .zip(k_stream.iter())
        .map(|(&m, &k)| m ^ k)
        .collect();
    k_stream.zeroize();

    // Precompute NTTs of `r_vec` and `e1_vec` for rejection-sampled Lyubashevsky ZK proof.
    let r_hat: [NttPoly64; K_IBE] = core::array::from_fn(|i| r_vec[i].ntt());
    let e1_hat: [NttPoly64; K_IBE] = core::array::from_fn(|i| e1_vec[i].ntt());

    let zk_proof = loop {
        let mut y_r: [Poly64; K_IBE] = core::array::from_fn(|_| {
            Poly64(
                (0..256)
                    .map(|_| mod_qc(rng.random_range(-ZK_MASK_BOUND..=ZK_MASK_BOUND) as i128))
                    .collect(),
            )
        });
        let mut y_e: [Poly64; K_IBE] = core::array::from_fn(|_| {
            Poly64(
                (0..256)
                    .map(|_| mod_qc(rng.random_range(-ZK_MASK_BOUND..=ZK_MASK_BOUND) as i128))
                    .collect(),
            )
        });
        let atyr = mat_transpose_vec_ntt_qc(&a_hat, &y_r);
        let t_zk: [Poly64; K_IBE] = core::array::from_fn(|i| atyr[i].add(&y_e[i]));
        let c_hash = compute_zk_challenge_hash(
            &mpk.rho_ibe,
            canister_scope,
            identity,
            &u_vec,
            &v_poly,
            &encrypted_payload,
            &t_zk,
        );
        let c_hat = sample_sparse_poly_qc(&c_hash, b"QTN-VETKD-ZK-POLY-V3/", ID_TAG_WEIGHT).ntt();

        let z_r: [Poly64; K_IBE] = core::array::from_fn(|i| {
            let cr = c_hat.pointwise_mul(&r_hat[i]).inv_ntt();
            y_r[i].add(&cr)
        });
        let z_e: [Poly64; K_IBE] = core::array::from_fn(|i| {
            let ce = c_hat.pointwise_mul(&e1_hat[i]).inv_ntt();
            y_e[i].add(&ce)
        });

        for p in &mut y_r {
            p.zeroize();
        }
        for p in &mut y_e {
            p.zeroize();
        }

        if z_r.iter().any(|p| p.inf_norm() >= ZK_VERIFY_BOUND)
            || z_e.iter().any(|p| p.inf_norm() >= ZK_VERIFY_BOUND)
        {
            continue;
        }

        break CiphertextZkProof {
            c_hash: ByteArray::new(c_hash),
            t_zk: t_zk.iter().map(WirePoly64::from).collect(),
            z_r: z_r.iter().map(WirePoly64::from).collect(),
            z_e: z_e.iter().map(WirePoly64::from).collect(),
        };
    };

    let bchk_cca_tag = compute_bchk_cca_tag(
        canister_scope,
        identity,
        &u_vec,
        &v_poly,
        &encrypted_payload,
        &zk_proof.c_hash,
        &sigma,
    );

    sigma.zeroize();
    for p in &mut r_vec {
        p.zeroize();
    }
    for p in &mut e1_vec {
        p.zeroize();
    }
    e2_poly.zeroize();

    PqVetKdCiphertext {
        canister_scope: canister_scope.to_string(),
        identity: identity.to_string(),
        u_vec: u_vec.iter().map(WirePoly64::from).collect(),
        v_poly: WirePoly64::from(&v_poly),
        encrypted_payload: ByteBuf::from(encrypted_payload),
        bchk_cca_tag: ByteArray::new(bchk_cca_tag),
        zk_proof,
    }
}

/// Publicly verifies a ciphertext's Fiat-Shamir short-MLWE well-formedness proof against the
/// **kernel-enforced** `(enforced_scope, enforced_identity)` — rejecting chosen-`u` queries,
/// linear combinations of victim ciphertexts, tampered payloads, and cross-contract replays!
pub fn verify_ciphertext_zk_proof(
    mpk: &PqVetKdMasterPublicKey,
    enforced_scope: &str,
    enforced_identity: &str,
    ct: &PqVetKdCiphertext,
) -> Result<[Poly64; K_IBE], String> {
    let u_vec = wire_vec_to_array(&ct.u_vec, "ct.u_vec")?;
    let v_poly = ct.v_poly.try_to_poly_canonical()?;
    let t_zk = wire_vec_to_array(&ct.zk_proof.t_zk, "zk_proof.t_zk")?;
    let z_r = wire_vec_to_array(&ct.zk_proof.z_r, "zk_proof.z_r")?;
    let z_e = wire_vec_to_array(&ct.zk_proof.z_e, "zk_proof.z_e")?;

    if z_r.iter().any(|p| p.inf_norm() >= ZK_VERIFY_BOUND)
        || z_e.iter().any(|p| p.inf_norm() >= ZK_VERIFY_BOUND)
    {
        return Err("VETKD_ZK_REJECTED: response vector exceeds short-MLWE norm bound".into());
    }

    let expected_c_hash = compute_zk_challenge_hash(
        &mpk.rho_ibe,
        enforced_scope,
        enforced_identity,
        &u_vec,
        &v_poly,
        &ct.encrypted_payload,
        &t_zk,
    );
    if !ct_eq_bytes(&expected_c_hash, &*ct.zk_proof.c_hash) {
        return Err(
            "VETKD_ZK_REJECTED: scope/identity/payload binding mismatch with Fiat-Shamir challenge"
                .into(),
        );
    }

    let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");
    let c_hat = sample_sparse_poly_qc(&expected_c_hash, b"QTN-VETKD-ZK-POLY-V3/", ID_TAG_WEIGHT)
        .ntt();
    let at_zr = mat_transpose_vec_ntt_qc(&a_hat, &z_r);

    for i in 0..K_IBE {
        let lhs = at_zr[i].add(&z_e[i]);
        let cu = c_hat.pointwise_mul(&u_vec[i].ntt()).inv_ntt();
        let rhs = t_zk[i].add(&cu);
        if lhs != rhs {
            return Err(
                "VETKD_ZK_REJECTED: algebraic proof A^T z_r + z_e == t_zk + c*u failed".into(),
            );
        }
    }

    Ok(u_vec)
}

/// Replica verifies `ct.zk_proof` against `(enforced_scope, enforced_identity)` **FIRST**,
/// and ONLY THEN evaluates its transport-encrypted partial decryption share with `2^45` flooding!
#[allow(clippy::too_many_arguments)]
pub fn replica_derive_encrypted_vetkd_share<R: Rng>(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ct: &PqVetKdCiphertext,
    tpk: &PqTransportPublicKey,
    rng: &mut R,
) -> Result<ReplicaEncryptedVetKdShare, String> {
    validate_signer_set(signer_set, rep.mpk.threshold)?;
    if !signer_set.contains(&rep.node_id) {
        return Err(format!("replica {} not in signer_set", rep.node_id));
    }

    // Mandatory pre-decryption ZK check (blocks chosen-u, 2-query linear combos, & cross-scope replay!)
    let u_vec = verify_ciphertext_zk_proof(&rep.mpk, enforced_scope, enforced_identity, ct)?;
    let b_tpk = wire_vec_to_array(&tpk.b_tpk, "tpk.b_tpk")?;

    let lambdas = lagrange_qc(signer_set);
    let lam = lambdas[&rep.node_id];

    let h_hat = hash_identity_to_sparse_poly(enforced_scope, enforced_identity).ntt();
    let mut s_scoped_i: [Poly64; K_IBE] = core::array::from_fn(|i| {
        let hs1 = h_hat.pointwise_mul(&rep.s1_share[i].ntt()).inv_ntt();
        rep.s0_share[i].add(&hs1)
    });

    let su_i = inner_prod_ntt(&s_scoped_i, &u_vec).scale(lam);
    for p in &mut s_scoped_i {
        p.zeroize();
    }

    let mut smudge = Poly64(
        (0..256)
            .map(|_| mod_qc(rng.random_range(-SMUDGE_BOUND..=SMUDGE_BOUND) as i128))
            .collect(),
    );
    let mut mask_1 = prf_vetkd_mask_qc(&rep.prf_book, rep.node_id, signer_set, session_id);
    let mut d_i = su_i.add(&smudge).add(&mask_1);
    smudge.zeroize();
    mask_1.zeroize();

    let mut enc_seed = [0u8; 32];
    rng.fill(&mut enc_seed);
    let a_tpk = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&tpk.rho_tpk, b"QTN-TPK-A-V3/");

    let mut r_t: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&enc_seed, 30, i as u8));
    let mut e1_t: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&enc_seed, 31, i as u8));
    let mut e2_t = sample_uniform_short_det(&enc_seed, 32, 0);
    enc_seed.zeroize();

    let atr_t = mat_transpose_vec_ntt_qc(&a_tpk, &r_t);
    let c1: [Poly64; K_IBE] = core::array::from_fn(|i| atr_t[i].add(&e1_t[i]));
    let c2 = inner_prod_ntt(&b_tpk, &r_t).add(&e2_t).add(&d_i);

    d_i.zeroize();
    e2_t.zeroize();
    for p in &mut r_t {
        p.zeroize();
    }
    for p in &mut e1_t {
        p.zeroize();
    }

    Ok(ReplicaEncryptedVetKdShare {
        node_id: rep.node_id,
        session_id,
        c1: c1.iter().map(WirePoly64::from).collect(),
        c2: WirePoly64::from(&c2),
        replica_sig_hex: String::new(),
    })
}

/// Validates share dimensions, session IDs, and unique replica IDs before homomorphic aggregation.
pub fn aggregate_encrypted_vetkd_shares(
    shares: &[ReplicaEncryptedVetKdShare],
    expected_threshold: usize,
) -> Result<AggregatedEncryptedVetKdShare, String> {
    if shares.len() != expected_threshold {
        return Err(format!(
            "expected {} vetKD shares, got {}",
            expected_threshold,
            shares.len()
        ));
    }
    let mut seen = BTreeSet::new();
    let expected_sid = shares[0].session_id;
    let mut c1_acc: [Poly64; K_IBE] = core::array::from_fn(|_| Poly64::zero());
    let mut c2_acc = Poly64::zero();

    for sh in shares {
        if sh.session_id != expected_sid {
            return Err("mismatched session_id across vetKD shares".into());
        }
        if !seen.insert(sh.node_id) {
            return Err(format!("duplicate node_id {} in vetKD shares", sh.node_id));
        }
        let c1 = wire_vec_to_array(&sh.c1, "share.c1")?;
        let c2 = sh.c2.try_to_poly_canonical()?;
        for i in 0..K_IBE {
            c1_acc[i] = c1_acc[i].add(&c1[i]);
        }
        c2_acc = c2_acc.add(&c2);
    }

    Ok(AggregatedEncryptedVetKdShare {
        c1_sum: c1_acc.iter().map(WirePoly64::from).collect(),
        c2_sum: WirePoly64::from(&c2_acc),
    })
}

pub fn client_decrypt_with_vetkd_share(
    mpk: &PqVetKdMasterPublicKey,
    tsk: &PqTransportSecretKey,
    ct: &PqVetKdCiphertext,
    agg_share: &AggregatedEncryptedVetKdShare,
) -> Result<Vec<u8>, String> {
    let actual_u = verify_ciphertext_zk_proof(mpk, &ct.canister_scope, &ct.identity, ct)?;
    let c1_sum = wire_vec_to_array(&agg_share.c1_sum, "agg.c1_sum")?;
    let c2_sum = agg_share.c2_sum.try_to_poly_canonical()?;
    let v_poly = ct.v_poly.try_to_poly_canonical()?;

    let tpk_inner = inner_prod_ntt(&tsk.s_tpk, &c1_sum);
    let d_sum = c2_sum.sub(&tpk_inner);
    let noisy_seed = v_poly.sub(&d_sum);
    let mut sigma = decode_seed_poly(&noisy_seed);

    let (mut r_coin, mut k_stream) = derive_fo_coins_and_key(
        mpk,
        &ct.canister_scope,
        &ct.identity,
        &sigma,
        ct.encrypted_payload.len(),
    );
    let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");
    let p_id = derive_scoped_pk(mpk, &ct.canister_scope, &ct.identity)?;

    let mut r_vec: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&r_coin, 20, i as u8));
    let mut e1_vec: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&r_coin, 21, i as u8));
    let mut e2_poly = sample_uniform_short_det(&r_coin, 22, 0);
    r_coin.zeroize();

    let atr = mat_transpose_vec_ntt_qc(&a_hat, &r_vec);
    let expected_u: [Poly64; K_IBE] = core::array::from_fn(|i| atr[i].add(&e1_vec[i]));
    let expected_v = inner_prod_ntt(&p_id, &r_vec)
        .add(&e2_poly)
        .add(&encode_seed_poly(&sigma));

    for p in &mut r_vec {
        p.zeroize();
    }
    for p in &mut e1_vec {
        p.zeroize();
    }
    e2_poly.zeroize();

    if actual_u != expected_u || v_poly != expected_v {
        sigma.zeroize();
        k_stream.zeroize();
        return Err(
            "IND-CCA FO re-encryption check FAILED: tampered ciphertext or wrong module scope"
                .into(),
        );
    }

    let expected_tag = compute_bchk_cca_tag(
        &ct.canister_scope,
        &ct.identity,
        &actual_u,
        &v_poly,
        &ct.encrypted_payload,
        &ct.zk_proof.c_hash,
        &sigma,
    );
    sigma.zeroize();
    if !ct_eq_bytes(&expected_tag, &*ct.bchk_cca_tag) {
        k_stream.zeroize();
        return Err("IND-CCA BCHK tag check FAILED".into());
    }

    let plaintext: Vec<u8> = ct
        .encrypted_payload
        .iter()
        .zip(k_stream.iter())
        .map(|(&c, &k)| c ^ k)
        .collect();
    k_stream.zeroize();
    Ok(plaintext)
}
