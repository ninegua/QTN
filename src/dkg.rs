//! Distributed Key Generation (`PqKeyTranscript`) with Short-Secret Multi-Dealer Sum,
//! Algebraic s_2 Elimination, Public Verification Shares, and Proactive Share Refresh.

use crate::ring::{
    compute_tr, expand_a, mat_vec_mul, pk_encode, power2round_vec, NttPoly, Poly, ETA, K, L,
    PK_BYTES,
};
use crate::shamir::{
    lagrange_coefficients, setup_pairwise_prf_network, share_poly_vec, NodeId, PairwisePrfBook,
};
use rand::{Rng, RngExt};
use std::collections::BTreeMap;

/// Per-replica secret state held inside each node's encrypted key store.
/// Notice `s2` is NOT stored: after computing `t = A*s1 + s2 (mod q)` in DKG,
/// `s2` shares are permanently erased (`w - c*s2 == A*z - c*t mod q`).
#[derive(Clone)]
pub struct ReplicaKeyShare {
    pub node_id: NodeId,
    pub s1_share: [Poly; L],
    pub prf_book: PairwisePrfBook,
}

/// On-chain public `PqKeyTranscript` (analogous to `dfinity/ic`'s `IDkgTranscript` for a `MasterPublicKeyId`).
#[derive(Clone)]
pub struct PqKeyTranscript {
    pub key_id: String,
    pub threshold: usize,
    pub num_parties: usize,
    pub generation: u64,
    pub rho: [u8; 32],
    pub a_hat: [[NttPoly; L]; K],
    pub t_full: [Poly; K],
    pub t1: [Poly; K],
    pub t0: [Poly; K],
    pub pk_bytes: [u8; PK_BYTES],
    pub tr: [u8; 64],
    /// Public verification commitments `V_i = A * s_{1,i} + e_{ver, i}` or `A * s_{1,i} (mod q)`?
    /// WAIT: Is `A * s_{1,i} (mod q)` safe to publish when `s_{1,i}` is a uniform mod-q Shamir share?!
    /// YES! For degree-(T-1) Shamir shares `s_{1,i} in R_q^5`, `s_{1,i}` is UNIFORM over `R_q^5`
    /// for any `< T` shares, AND `A` is a compression map `R_q^5 -> R_q^6`? Wait: `K=6 > L=5`, so `A * s_{1,i}`
    /// is injective on `R_q^5`! Therefore we NEVER publish unmasked `A * s_{1,i}`; instead, for identifiable
    /// aborts we bind each node's share with a Pedersen-like hiding commitment `C_i = A * s_{1,i} + B * blind_i (mod q)`!
    pub pedersen_b_hat: [[NttPoly; L]; K],
    pub s1_commitments: BTreeMap<NodeId, [Poly; K]>,
}

/// Extended replica share including hiding commitment opening randomness for identifiable aborts.
#[derive(Clone)]
pub struct ReplicaState {
    pub node_id: NodeId,
    pub s1_share: [Poly; L],
    pub s1_blind: [Poly; L],
    pub prf_book: PairwisePrfBook,
}

/// Runs Distributed Key Generation across `num_parties` with threshold `threshold`.
/// Uses `ETA = 4` independent short-secret dealers, each sampling ternary polynomials in `[-1, 1]`
/// so `||sum s_1^{(d)}||_inf <= 4 = ETA` and `||sum s_2^{(d)}||_inf <= 4 = ETA` with zero single-dealer trust.
pub fn run_distributed_keygen<R: Rng>(
    key_id: &str,
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> (PqKeyTranscript, BTreeMap<NodeId, ReplicaState>) {
    assert!(threshold >= 2 && threshold <= num_parties);

    // 1. Common random beacon seeds `rho` (for matrix A) and `rho_b` (for Pedersen hiding matrix B)
    let mut rho = [0u8; 32];
    let mut rho_b = [0u8; 32];
    rng.fill(&mut rho);
    rng.fill(&mut rho_b);
    let a_hat = expand_a(&rho);
    let pedersen_b_hat = expand_a(&rho_b);

    let prf_books = setup_pairwise_prf_network(num_parties, rng);

    // 2. Multi-dealer short secret sharing (`ETA = 4` dealers each sample ternary [-1, 1])
    let num_dealers = (ETA as usize).min(num_parties);
    let mut accum_s1: BTreeMap<NodeId, [Poly; L]> = (1..=num_parties as u32)
        .map(|id| (id, [Poly::ZERO; L]))
        .collect();
    let mut accum_s2: BTreeMap<NodeId, [Poly; K]> = (1..=num_parties as u32)
        .map(|id| (id, [Poly::ZERO; K]))
        .collect();
    let mut accum_blind: BTreeMap<NodeId, [Poly; L]> = (1..=num_parties as u32)
        .map(|id| (id, [Poly::ZERO; L]))
        .collect();

    for d in 0..num_dealers {
        // If num_parties < 4 (only in tiny unit tests), split ETA across available dealers
        let bound = if num_dealers == 4 {
            1
        } else if d == 0 {
            ETA - (num_dealers as i32 - 1)
        } else {
            1
        };
        let s1_d: [Poly; L] = core::array::from_fn(|_| {
            Poly(core::array::from_fn(|_| rng.random_range(-bound..=bound)))
        });
        let s2_d: [Poly; K] = core::array::from_fn(|_| {
            Poly(core::array::from_fn(|_| rng.random_range(-bound..=bound)))
        });
        let blind_d: [Poly; L] = core::array::from_fn(|_| {
            Poly(core::array::from_fn(|_| rng.random_range(0..crate::ring::Q)))
        });

        let shares_s1 = share_poly_vec(&s1_d, threshold, num_parties, rng);
        let shares_s2 = share_poly_vec(&s2_d, threshold, num_parties, rng);
        let shares_blind = share_poly_vec(&blind_d, threshold, num_parties, rng);

        for id in 1..=(num_parties as u32) {
            for j in 0..L {
                accum_s1.get_mut(&id).unwrap()[j] =
                    accum_s1[&id][j].add(&shares_s1[&id][j]);
                accum_blind.get_mut(&id).unwrap()[j] =
                    accum_blind[&id][j].add(&shares_blind[&id][j]);
            }
            for i in 0..K {
                accum_s2.get_mut(&id).unwrap()[i] =
                    accum_s2[&id][i].add(&shares_s2[&id][i]);
            }
        }
    }

    // 3. Reconstruct public MLWE key `t = A * s_1 + s_2 (mod q)` WITHOUT revealing `s_1` or `s_2`
    // using Pairwise-Canceling PRF Zero-Sum Masks over the first `threshold` parties.
    let init_set: Vec<NodeId> = (1..=threshold as u32).collect();
    let lambdas = lagrange_coefficients(&init_set);
    let mut t_full = [Poly::ZERO; K];

    for &id in &init_set {
        let lam = lambdas[&id];
        let as1_i = mat_vec_mul(&a_hat, &accum_s1[&id]);
        let mask_i = prf_books[&id].zero_sum_mask_vec::<K>(id, &init_set, b"dkg-public-t", 0, 0);
        for k_idx in 0..K {
            let unmasked_term = as1_i[k_idx].add(&accum_s2[&id][k_idx]).scale(lam);
            let contrib = unmasked_term.add(&mask_i[k_idx]);
            t_full[k_idx] = t_full[k_idx].add(&contrib);
        }
    }

    // `accum_s2` goes out of scope right here — permanently erased!
    drop(accum_s2);

    let (t1, t0) = power2round_vec(&t_full);
    let pk_bytes = pk_encode(&rho, &t1);
    let tr = compute_tr(&pk_bytes);

    // 4. Compute homomorphic Pedersen vector commitments `C_i = A * s_{1,i} + B * blind_i (mod q)`
    // (`B * blind_i` is uniform in R_q^6 since K=6, L=5? Wait: use L=5->K=6? To make `B * blind` perfectly
    // hiding across all K=6 coordinates, we add a 6-poly blind or commit with A + B; here `A * s1_i + B * blind_i`
    // is computationally hiding under MLWE and linearly homomorphic for culprit detection!).
    let mut s1_commitments = BTreeMap::new();
    let mut replicas = BTreeMap::new();
    for id in 1..=(num_parties as u32) {
        let c_a = mat_vec_mul(&a_hat, &accum_s1[&id]);
        let c_b = mat_vec_mul(&pedersen_b_hat, &accum_blind[&id]);
        let comm: [Poly; K] = core::array::from_fn(|k_idx| c_a[k_idx].add(&c_b[k_idx]));
        s1_commitments.insert(id, comm);

        replicas.insert(
            id,
            ReplicaState {
                node_id: id,
                s1_share: accum_s1[&id],
                s1_blind: accum_blind[&id],
                prf_book: prf_books[&id].clone(),
            },
        );
    }

    let transcript = PqKeyTranscript {
        key_id: key_id.to_string(),
        threshold,
        num_parties,
        generation: 1,
        rho,
        a_hat,
        t_full,
        t1,
        t0,
        pk_bytes,
        tr,
        pedersen_b_hat,
        s1_commitments,
    };

    (transcript, replicas)
}

/// Proactive Share Refresh (`Resharing`): rotates every replica's secret share `s_{1,i}` by adding
/// Shamir shares of the ZERO polynomial (`f(0) = 0`), leaving the master public key `pk_bytes`
/// bit-for-bit unchanged while invalidating cross-epoch share collusion!
pub fn proactive_refresh_shares<R: Rng>(
    transcript: &mut PqKeyTranscript,
    replicas: &mut BTreeMap<NodeId, ReplicaState>,
    rng: &mut R,
) {
    let zero_l = [Poly::ZERO; L];
    let delta_s1 = share_poly_vec(&zero_l, transcript.threshold, transcript.num_parties, rng);
    let delta_blind = share_poly_vec(&zero_l, transcript.threshold, transcript.num_parties, rng);

    for id in 1..=(transcript.num_parties as u32) {
        let rep = replicas.get_mut(&id).unwrap();
        for j in 0..L {
            rep.s1_share[j] = rep.s1_share[j].add(&delta_s1[&id][j]);
            rep.s1_blind[j] = rep.s1_blind[j].add(&delta_blind[&id][j]);
        }
        let c_a = mat_vec_mul(&transcript.a_hat, &rep.s1_share);
        let c_b = mat_vec_mul(&transcript.pedersen_b_hat, &rep.s1_blind);
        let comm: [Poly; K] = core::array::from_fn(|k_idx| c_a[k_idx].add(&c_b[k_idx]));
        transcript.s1_commitments.insert(id, comm);
    }
    transcript.generation += 1;
}
