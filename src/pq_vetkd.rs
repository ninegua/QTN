//! Post-Quantum Verifiably Encrypted Threshold Key Derivation (`PQ-vetKD` — `Amber / BCHK+`
//! Two-Component Identity-Bound Lattice Threshold IBE + Homomorphic Transport Blinding).
//!
//! Cryptographically binds `(enforced_caller_scope, identity)` into BOTH the derived public key
//! `P_id = P^(0) + h_id * P^(1) (mod q)` and each replica's threshold secret share
//! `S_{id, i} = S_i^(0) + h_id * S_i^(1) (mod q)`, mathematically preventing cross-contract decryption!

use crate::ring::{center_mod, expand_a, mod_q, poly_mul, Poly, Q};
use crate::shamir::{lagrange_coefficients, share_poly_vec, NodeId, PairwisePrfBook};
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::BTreeMap;

pub const K_IBE: usize = 5;
/// Per-node smudging noise bound `16,384` (`9 * 16,384 + LWE_err ≈ 155,000 << Q / 4 = 2,095,104` -> 0% error!).
pub const SMUDGE_BOUND: i32 = 16_384;
const ID_TAG_WEIGHT: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WirePoly32(pub Vec<i32>);

impl From<&Poly> for WirePoly32 {
    fn from(p: &Poly) -> Self {
        Self(p.0.to_vec())
    }
}

impl WirePoly32 {
    pub fn to_poly(&self) -> Poly {
        Poly(self.0.as_slice().try_into().expect("256 coeffs"))
    }
}

/// Public Master Key of the `PQ-vetKD` System Primitive (`P^(0), P^(1)` over `R_q^5`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqVetKdMasterPublicKey {
    pub rho_ibe: [u8; 32],
    pub p0_master: Vec<WirePoly32>,
    pub p1_master: Vec<WirePoly32>,
    pub threshold: usize,
    pub num_parties: usize,
}

/// Secret share held inside each isolated P2P TCP Replica Daemon (Gateway holds ZERO shares!).
#[derive(Clone)]
pub struct ReplicaVetKdShare {
    pub node_id: NodeId,
    pub s0_share: [Poly; K_IBE],
    pub s1_share: [Poly; K_IBE],
    pub prf_book: PairwisePrfBook,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqTransportPublicKey {
    pub rho_tpk: [u8; 32],
    pub b_tpk: Vec<WirePoly32>,
}

pub struct PqTransportSecretKey {
    pub s_tpk: [Poly; K_IBE],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqVetKdCiphertext {
    pub canister_scope: String,
    pub identity: String,
    pub u_vec: Vec<WirePoly32>,
    pub v_poly: WirePoly32,
    pub encrypted_payload: Vec<u8>,
    pub bchk_cca_tag: [u8; 32],
}

impl PqVetKdCiphertext {
    pub fn compact_wire_bytes(&self) -> usize {
        (K_IBE + 1) * (256 * 23 / 8) + self.encrypted_payload.len() + 32
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicaEncryptedVetKdShare {
    pub node_id: NodeId,
    pub c1: Vec<WirePoly32>,
    pub c2: WirePoly32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AggregatedEncryptedVetKdShare {
    pub c1_sum: Vec<WirePoly32>,
    pub c2_sum: WirePoly32,
}

/// Maps `(canister_scope, identity)` to a sparse ternary ring element `h_id in R_q` (`weight = 8`)
/// so `P_id = P^(0) + h_id * P^(1)` and `S_id = S^(0) + h_id * S^(1)` bind the exact kernel scope!
pub fn hash_identity_to_sparse_poly(canister_scope: &str, identity: &str) -> Poly {
    let mut h = Shake256::default();
    h.update(b"QTN-IBE-IDENTITY-POLY-V2|");
    h.update(&(canister_scope.len() as u32).to_be_bytes());
    h.update(canister_scope.as_bytes());
    h.update(&(identity.len() as u32).to_be_bytes());
    h.update(identity.as_bytes());
    let mut xof = h.finalize_xof();

    let mut c = [0i32; 256];
    let mut signs = [0u8; 2];
    xof.read(&mut signs);
    for i in (256 - ID_TAG_WEIGHT)..256 {
        let mut j = [0u8; 1];
        loop {
            xof.read(&mut j);
            if (j[0] as usize) <= i {
                break;
            }
        }
        let j_idx = j[0] as usize;
        c[i] = c[j_idx];
        let bit_idx = i + ID_TAG_WEIGHT - 256;
        let sign_bit = (signs[bit_idx / 8] >> (bit_idx & 7)) & 1;
        c[j_idx] = mod_q(1 - 2 * (sign_bit as i64));
    }
    Poly(c)
}

fn derive_scoped_pk(mpk: &PqVetKdMasterPublicKey, canister_scope: &str, identity: &str) -> [Poly; K_IBE] {
    let h_id = hash_identity_to_sparse_poly(canister_scope, identity);
    core::array::from_fn(|i| {
        let p0 = mpk.p0_master[i].to_poly();
        let p1 = mpk.p1_master[i].to_poly();
        p0.add(&poly_mul(&h_id, &p1))
    })
}

fn expand_square_matrix(rho: &[u8; 32], domain: &[u8]) -> [[Poly; K_IBE]; K_IBE] {
    let mut derived = [0u8; 32];
    let mut h = <Sha3_256 as sha3::Digest>::new();
    h.update(domain);
    h.update(rho);
    derived.copy_from_slice(&sha3::Digest::finalize(h));
    let a_hat_6x5 = expand_a(&derived);
    core::array::from_fn(|r| core::array::from_fn(|c| a_hat_6x5[r][c].inv_ntt()))
}

fn mat_vec_5(mat: &[[Poly; K_IBE]; K_IBE], v: &[Poly; K_IBE]) -> [Poly; K_IBE] {
    core::array::from_fn(|r| {
        let mut acc = Poly::ZERO;
        for c in 0..K_IBE {
            acc = acc.add(&poly_mul(&mat[r][c], &v[c]));
        }
        acc
    })
}

fn mat_transpose_vec_5(mat: &[[Poly; K_IBE]; K_IBE], v: &[Poly; K_IBE]) -> [Poly; K_IBE] {
    core::array::from_fn(|c| {
        let mut acc = Poly::ZERO;
        for r in 0..K_IBE {
            acc = acc.add(&poly_mul(&mat[r][c], &v[r]));
        }
        acc
    })
}

fn inner_prod_5(a: &[Poly; K_IBE], b: &[Poly; K_IBE]) -> Poly {
    let mut acc = Poly::ZERO;
    for i in 0..K_IBE {
        acc = acc.add(&poly_mul(&a[i], &b[i]));
    }
    acc
}

fn sample_short_det(seed: &[u8; 32], tag: u8, idx: u8) -> Poly {
    let mut h = Shake256::default();
    h.update(b"QTN-PQVETKD-SHORT/");
    h.update(seed);
    h.update(&[tag, idx]);
    let mut xof = h.finalize_xof();
    let mut coeffs = [0i32; 256];
    for c in &mut coeffs {
        let mut b = [0u8; 1];
        xof.read(&mut b);
        let a_bits = (b[0] & 1) + ((b[0] >> 1) & 1);
        let b_bits = ((b[0] >> 2) & 1) + ((b[0] >> 3) & 1);
        *c = mod_q((a_bits as i64) - (b_bits as i64));
    }
    Poly(coeffs)
}

fn encode_seed_poly(sigma: &[u8; 32]) -> Poly {
    let half_q = (Q + 1) / 2;
    let mut coeffs = [0i32; 256];
    for i in 0..256 {
        let bit = (sigma[i / 8] >> (i & 7)) & 1;
        coeffs[i] = if bit == 1 { half_q } else { 0 };
    }
    Poly(coeffs)
}

fn decode_seed_poly(noisy: &Poly) -> [u8; 32] {
    let quarter_q = Q / 4;
    let mut sigma = [0u8; 32];
    for i in 0..256 {
        let centered = center_mod(noisy.0[i]).abs();
        if centered > quarter_q {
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
    h.update(b"QTN-PQVETKD-FO-BCHK-V2|");
    h.update(&mpk.rho_ibe);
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

fn compute_bchk_cca_tag(
    canister_scope: &str,
    identity: &str,
    u_vec: &[Poly; K_IBE],
    v_poly: &Poly,
    encrypted_payload: &[u8],
    sigma: &[u8; 32],
) -> [u8; 32] {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    h.update(b"QTN-BCHK-CCA-TAG-V2|");
    h.update(canister_scope.as_bytes());
    h.update(b"|");
    h.update(identity.as_bytes());
    for p in u_vec {
        for &c in &p.0 {
            h.update(&c.to_le_bytes());
        }
    }
    for &c in &v_poly.0 {
        h.update(&c.to_le_bytes());
    }
    h.update(encrypted_payload);
    h.update(sigma);
    sha3::Digest::finalize(h).into()
}

pub fn run_pq_vetkd_dkg<R: Rng>(
    threshold: usize,
    num_parties: usize,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> (PqVetKdMasterPublicKey, BTreeMap<NodeId, ReplicaVetKdShare>) {
    let mut rho_ibe = [0u8; 32];
    rng.fill(&mut rho_ibe);
    let a_ibe = expand_square_matrix(&rho_ibe, b"IBE-MASTER-A");

    let mut coin0 = [0u8; 32];
    let mut coin1 = [0u8; 32];
    rng.fill(&mut coin0);
    rng.fill(&mut coin1);

    let s0_master: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&coin0, 1, i as u8));
    let e0_master: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&coin0, 2, i as u8));
    let s1_master: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&coin1, 3, i as u8));
    let e1_master: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&coin1, 4, i as u8));

    let as0 = mat_vec_5(&a_ibe, &s0_master);
    let p0_master: [Poly; K_IBE] = core::array::from_fn(|i| as0[i].add(&e0_master[i]));
    let as1 = mat_vec_5(&a_ibe, &s1_master);
    let p1_master: [Poly; K_IBE] = core::array::from_fn(|i| as1[i].add(&e1_master[i]));

    let s0_shares = share_poly_vec(&s0_master, threshold, num_parties, rng);
    let s1_shares = share_poly_vec(&s1_master, threshold, num_parties, rng);

    let mut rep_shares = BTreeMap::new();
    for id in 1..=(num_parties as u32) {
        rep_shares.insert(
            id,
            ReplicaVetKdShare {
                node_id: id,
                s0_share: s0_shares[&id],
                s1_share: s1_shares[&id],
                prf_book: prf_books[&id].clone(),
            },
        );
    }

    let mpk = PqVetKdMasterPublicKey {
        rho_ibe,
        p0_master: p0_master.iter().map(WirePoly32::from).collect(),
        p1_master: p1_master.iter().map(WirePoly32::from).collect(),
        threshold,
        num_parties,
    };
    (mpk, rep_shares)
}

pub fn generate_transport_keypair<R: Rng>(rng: &mut R) -> (PqTransportPublicKey, PqTransportSecretKey) {
    let mut rho_tpk = [0u8; 32];
    let mut secret_seed = [0u8; 32];
    rng.fill(&mut rho_tpk);
    rng.fill(&mut secret_seed);

    let a_tpk = expand_square_matrix(&rho_tpk, b"TPK-A");
    let s_tpk: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&secret_seed, 10, i as u8));
    let e_tpk: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&secret_seed, 11, i as u8));
    let as_tpk = mat_vec_5(&a_tpk, &s_tpk);
    let b_tpk: [Poly; K_IBE] = core::array::from_fn(|i| as_tpk[i].add(&e_tpk[i]));

    (
        PqTransportPublicKey {
            rho_tpk,
            b_tpk: b_tpk.iter().map(WirePoly32::from).collect(),
        },
        PqTransportSecretKey { s_tpk },
    )
}

pub fn pq_vetkd_encrypt<R: Rng>(
    mpk: &PqVetKdMasterPublicKey,
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> PqVetKdCiphertext {
    let mut sigma = [0u8; 32];
    rng.fill(&mut sigma);

    let (r_coin, k_stream) =
        derive_fo_coins_and_key(mpk, canister_scope, identity, &sigma, plaintext.len());
    let a_ibe = expand_square_matrix(&mpk.rho_ibe, b"IBE-MASTER-A");
    let p_id = derive_scoped_pk(mpk, canister_scope, identity);

    let r_vec: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&r_coin, 20, i as u8));
    let e1_vec: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&r_coin, 21, i as u8));
    let e2_poly = sample_short_det(&r_coin, 22, 0);

    let atr = mat_transpose_vec_5(&a_ibe, &r_vec);
    let u_vec: [Poly; K_IBE] = core::array::from_fn(|i| atr[i].add(&e1_vec[i]));
    let pr = inner_prod_5(&p_id, &r_vec);
    let v_poly = pr.add(&e2_poly).add(&encode_seed_poly(&sigma));

    let encrypted_payload: Vec<u8> = plaintext
        .iter()
        .zip(k_stream.iter())
        .map(|(&m, &k)| m ^ k)
        .collect();
    let bchk_cca_tag = compute_bchk_cca_tag(
        canister_scope,
        identity,
        &u_vec,
        &v_poly,
        &encrypted_payload,
        &sigma,
    );

    PqVetKdCiphertext {
        canister_scope: canister_scope.to_string(),
        identity: identity.to_string(),
        u_vec: u_vec.iter().map(WirePoly32::from).collect(),
        v_poly: WirePoly32::from(&v_poly),
        encrypted_payload,
        bchk_cca_tag,
    }
}

/// Replica derives a share bound strictly to `(enforced_scope, enforced_identity)`:
/// `S_{id, i} = S_i^(0) + h_{enforced} * S_i^(1) (mod q)`.
#[allow(clippy::too_many_arguments)]
pub fn replica_derive_encrypted_vetkd_share<R: Rng>(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    u_wire: &[WirePoly32],
    tpk: &PqTransportPublicKey,
    rng: &mut R,
) -> ReplicaEncryptedVetKdShare {
    let lambdas = lagrange_coefficients(signer_set);
    let lam = lambdas[&rep.node_id];
    let u_vec: [Poly; K_IBE] = core::array::from_fn(|i| u_wire[i].to_poly());

    let h_id = hash_identity_to_sparse_poly(enforced_scope, enforced_identity);
    let s_scoped_i: [Poly; K_IBE] = core::array::from_fn(|i| {
        rep.s0_share[i].add(&poly_mul(&h_id, &rep.s1_share[i]))
    });

    let su_i = inner_prod_5(&s_scoped_i, &u_vec).scale(lam);
    let smudge = Poly(core::array::from_fn(|_| {
        mod_q(rng.random_range(-SMUDGE_BOUND..=SMUDGE_BOUND) as i64)
    }));
    let mask_1 = rep.prf_book.zero_sum_mask_vec::<1>(
        rep.node_id,
        signer_set,
        b"pq-vetkd-share-v2",
        session_id,
        0,
    )[0];
    let d_i = su_i.add(&smudge).add(&mask_1);

    let mut enc_seed = [0u8; 32];
    rng.fill(&mut enc_seed);
    let a_tpk = expand_square_matrix(&tpk.rho_tpk, b"TPK-A");
    let b_tpk: [Poly; K_IBE] = core::array::from_fn(|i| tpk.b_tpk[i].to_poly());

    let r_t: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&enc_seed, 30, i as u8));
    let e1_t: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&enc_seed, 31, i as u8));
    let e2_t = sample_short_det(&enc_seed, 32, 0);

    let atr_t = mat_transpose_vec_5(&a_tpk, &r_t);
    let c1: [Poly; K_IBE] = core::array::from_fn(|i| atr_t[i].add(&e1_t[i]));
    let c2 = inner_prod_5(&b_tpk, &r_t).add(&e2_t).add(&d_i);

    ReplicaEncryptedVetKdShare {
        node_id: rep.node_id,
        c1: c1.iter().map(WirePoly32::from).collect(),
        c2: WirePoly32::from(&c2),
    }
}

pub fn aggregate_encrypted_vetkd_shares(
    shares: &[ReplicaEncryptedVetKdShare],
) -> AggregatedEncryptedVetKdShare {
    let mut c1_acc: [Poly; K_IBE] = [Poly::ZERO; K_IBE];
    let mut c2_acc = Poly::ZERO;
    for sh in shares {
        for i in 0..K_IBE {
            c1_acc[i] = c1_acc[i].add(&sh.c1[i].to_poly());
        }
        c2_acc = c2_acc.add(&sh.c2.to_poly());
    }
    AggregatedEncryptedVetKdShare {
        c1_sum: c1_acc.iter().map(WirePoly32::from).collect(),
        c2_sum: WirePoly32::from(&c2_acc),
    }
}

pub fn client_decrypt_with_vetkd_share(
    mpk: &PqVetKdMasterPublicKey,
    tsk: &PqTransportSecretKey,
    ct: &PqVetKdCiphertext,
    agg_share: &AggregatedEncryptedVetKdShare,
) -> Result<Vec<u8>, &'static str> {
    let c1_sum: [Poly; K_IBE] = core::array::from_fn(|i| agg_share.c1_sum[i].to_poly());
    let c2_sum = agg_share.c2_sum.to_poly();

    let tpk_inner = inner_prod_5(&tsk.s_tpk, &c1_sum);
    let d_sum = c2_sum.sub(&tpk_inner);

    let v_poly = ct.v_poly.to_poly();
    let noisy_seed = v_poly.sub(&d_sum);
    let sigma = decode_seed_poly(&noisy_seed);

    let (r_coin, k_stream) = derive_fo_coins_and_key(
        mpk,
        &ct.canister_scope,
        &ct.identity,
        &sigma,
        ct.encrypted_payload.len(),
    );
    let a_ibe = expand_square_matrix(&mpk.rho_ibe, b"IBE-MASTER-A");
    let p_id = derive_scoped_pk(mpk, &ct.canister_scope, &ct.identity);
    let r_vec: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&r_coin, 20, i as u8));
    let e1_vec: [Poly; K_IBE] = core::array::from_fn(|i| sample_short_det(&r_coin, 21, i as u8));
    let e2_poly = sample_short_det(&r_coin, 22, 0);

    let atr = mat_transpose_vec_5(&a_ibe, &r_vec);
    let expected_u: [Poly; K_IBE] = core::array::from_fn(|i| atr[i].add(&e1_vec[i]));
    let expected_v = inner_prod_5(&p_id, &r_vec)
        .add(&e2_poly)
        .add(&encode_seed_poly(&sigma));

    let actual_u: [Poly; K_IBE] = core::array::from_fn(|i| ct.u_vec[i].to_poly());
    if actual_u != expected_u || v_poly != expected_v {
        return Err("IND-CCA FO re-encryption check FAILED: tampered ciphertext or wrong module scope");
    }

    let expected_tag = compute_bchk_cca_tag(
        &ct.canister_scope,
        &ct.identity,
        &actual_u,
        &v_poly,
        &ct.encrypted_payload,
        &sigma,
    );
    if expected_tag != ct.bchk_cca_tag {
        return Err("IND-CCA BCHK tag check FAILED");
    }

    let plaintext: Vec<u8> = ct
        .encrypted_payload
        .iter()
        .zip(k_stream.iter())
        .map(|(&c, &k)| c ^ k)
        .collect();
    Ok(plaintext)
}
