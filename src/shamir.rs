//! Shamir Secret Sharing over R_q = Z_q[X]/(X^256 + 1) and Pairwise-Canceling
//! PRF Zero-Sum Masks (`arXiv:2601.20917` secondary technique).

use crate::ring::{mod_q, Poly, Q};
use rand::{Rng, RngExt};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::BTreeMap;

pub type NodeId = u32; // 1-indexed evaluation point x_i = i in Z_q^*

/// Modular exponentiation a^exp mod Q.
pub fn pow_mod_q(mut base: i64, mut exp: u32) -> i32 {
    base = mod_q(base) as i64;
    let mut acc = 1i64;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % (Q as i64);
        }
        base = (base * base) % (Q as i64);
        exp >>= 1;
    }
    acc as i32
}

#[inline]
pub fn inv_mod_q(a: i32) -> i32 {
    let r = mod_q(a as i64);
    assert!(r != 0, "cannot invert 0 in Z_q");
    pow_mod_q(r as i64, (Q - 2) as u32)
}

/// Computes Lagrange interpolation coefficients lambda_{i, S} at x = 0 for a T-subset S.
pub fn lagrange_coefficients(signer_set: &[NodeId]) -> BTreeMap<NodeId, i32> {
    let mut out = BTreeMap::new();
    for &i in signer_set {
        let xi = i as i64;
        let mut num = 1i64;
        let mut den = 1i64;
        for &j in signer_set {
            if i == j {
                continue;
            }
            let xj = j as i64;
            num = mod_q(num * (-xj)) as i64;
            den = mod_q(den * (xi - xj)) as i64;
        }
        let coeff = mod_q(num * inv_mod_q(den as i32) as i64);
        out.insert(i, coeff);
    }
    out
}

/// Shares a secret polynomial `secret` into `num_parties` shares using degree `threshold - 1`
/// Shamir secret sharing over Z_q independently on each of the 256 coefficients.
pub fn share_poly<R: Rng>(
    secret: &Poly,
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, Poly> {
    assert!(threshold >= 1 && threshold <= num_parties);
    // Random higher-degree polynomials a_1, ..., a_{T-1}
    let mut coeffs: Vec<Poly> = Vec::with_capacity(threshold);
    coeffs.push(Poly(core::array::from_fn(|k| mod_q(secret.0[k] as i64))));
    for _ in 1..threshold {
        let rand_poly = Poly(core::array::from_fn(|_| rng.random_range(0..Q)));
        coeffs.push(rand_poly);
    }

    let mut shares = BTreeMap::new();
    for party in 1..=(num_parties as u32) {
        let x = party as i64;
        let mut eval = [0i32; 256];
        for k in 0..256 {
            // Horner's method from degree T-1 down to 0
            let mut acc = 0i64;
            for deg in (0..threshold).rev() {
                acc = mod_q(acc * x + coeffs[deg].0[k] as i64) as i64;
            }
            eval[k] = acc as i32;
        }
        shares.insert(party, Poly(eval));
    }
    shares
}

pub fn share_poly_vec<const N: usize, R: Rng>(
    secret: &[Poly; N],
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, [Poly; N]> {
    let per_coord: [BTreeMap<NodeId, Poly>; N] =
        core::array::from_fn(|idx| share_poly(&secret[idx], threshold, num_parties, rng));
    let mut result = BTreeMap::new();
    for party in 1..=(num_parties as u32) {
        let arr: [Poly; N] = core::array::from_fn(|idx| per_coord[idx][&party]);
        result.insert(party, arr);
    }
    result
}

/// Symmetric pairwise seed store established between every pair of committee replicas (e.g. via ML-KEM-768).
#[derive(Clone)]
pub struct PairwisePrfBook {
    /// For replica `self_id`, maps peer `peer_id != self_id` -> 32-byte shared secret.
    pub peer_seeds: BTreeMap<NodeId, [u8; 32]>,
}

pub fn setup_pairwise_prf_network<R: Rng>(
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, PairwisePrfBook> {
    let mut raw = BTreeMap::new();
    for i in 1..=(num_parties as u32) {
        for j in (i + 1)..=(num_parties as u32) {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            raw.insert((i, j), seed);
        }
    }

    let mut books = BTreeMap::new();
    for i in 1..=(num_parties as u32) {
        let mut peer_seeds = BTreeMap::new();
        for j in 1..=(num_parties as u32) {
            if i == j {
                continue;
            }
            let key = if i < j { (i, j) } else { (j, i) };
            peer_seeds.insert(j, raw[&key]);
        }
        books.insert(i, PairwisePrfBook { peer_seeds });
    }
    books
}

fn prf_poly(seed: &[u8; 32], domain: &[u8], session_id: u64, slot_idx: u32, coord_idx: u32) -> Poly {
    let mut h = Shake256::default();
    h.update(b"qtn-pairwise-mask-v1/");
    h.update(domain);
    h.update(seed);
    h.update(&session_id.to_le_bytes());
    h.update(&slot_idx.to_le_bytes());
    h.update(&coord_idx.to_le_bytes());
    let mut xof = h.finalize_xof();

    let mut coeffs = [0i32; 256];
    let mut idx = 0usize;
    while idx < 256 {
        let mut b = [0u8; 3];
        xof.read(&mut b);
        let z = ((b[2] as i32 & 0x7F) << 16) | ((b[1] as i32) << 8) | (b[0] as i32);
        if z < Q {
            coeffs[idx] = z;
            idx += 1;
        }
    }
    Poly(coeffs)
}

impl PairwisePrfBook {
    /// Generates node `self_id`'s pairwise-canceling mask vector over `signer_set` such that
    /// summing over all `i in signer_set` yields identically `[Poly::ZERO; N] (mod q)`.
    pub fn zero_sum_mask_vec<const N: usize>(
        &self,
        self_id: NodeId,
        signer_set: &[NodeId],
        domain: &[u8],
        session_id: u64,
        slot_idx: u32,
    ) -> [Poly; N] {
        let mut acc = [Poly::ZERO; N];
        for &peer_id in signer_set {
            if peer_id == self_id {
                continue;
            }
            let seed = &self.peer_seeds[&peer_id];
            for coord in 0..N {
                let p = prf_poly(seed, domain, session_id, slot_idx, coord as u32);
                if self_id < peer_id {
                    acc[coord] = acc[coord].add(&p);
                } else {
                    acc[coord] = acc[coord].sub(&p);
                }
            }
        }
        acc
    }
}
