//! Distributed Key Generation (`PqKeyTranscript`) — v0.3.0 Hardened Ideal-Functionality Prototype.
//!
//! Security upgrades over v0.2.1:
//! 1. **Dealer quorum `>= f + 1`**: Uses `num_dealers = (num_parties - threshold) + 1` (e.g., 5 for
//!    `9-of-13`, 6 for `11-of-16`) instead of capping at `ETA = 4`, preventing `f` Byzantine nodes
//!    from controlling every DKG dealer.
//! 2. **Exact FIPS 204 uniform secret distribution `U[-ETA, ETA]`**: Dealers contribute uniform
//!    values in `0..(2*ETA + 1)` summed modulo `9` and centered to `[-4, 4]`, restoring full
//!    standard variance (`80/12 ≈ 6.67`, ~182-bit classical / ~165-bit quantum MLWE).
//! 3. **Full-rank invertible `K x K` (`6 x 6`) Pedersen blinding matrix `B`**: Eliminates the v0.2.1
//!    `6 x 5` left-kernel leak (`v^T B = 0 => v^T C_i = (v^T A) s_{1,i}`) so `s1_commitments` are
//!    information-theoretically hiding (0 bits of `s_1` leaked).
//! 4. **Automatic zeroization** of secret polynomials and pairwise PRF seeds on drop.
//!
//! > **Prototype Boundary Notice**: `run_distributed_keygen` executes the offline MPC mod-9
//! > summation inside a single Rust process (ideal functionality). Mainnet deployment requires
//! > an interactive distributed MPC ceremony (VSS/RSS + ZK range proofs) or `t-of-n` independent
//! > FIPS 140-3 Level 3 HSM keys (see `mtc_cqrp::IndependentMirrorCosignature`).
//! > Also note that an invertible mod-`q` matrix `B` with uniform mod-`q` blinders provides
//! > *perfect hiding* (and detects uncoordinated corruption), whereas full *binding* against a
//! > strategic adversary knowing `B^{-1}` additionally requires SPDZ MACs or short-randomness BDLOP proofs.

use crate::ring::{
    compute_tr, expand_a, expand_invertible_k_ntt, mat_vec_mul, mat_vec_mul_k, pk_encode,
    power2round_vec, NttPoly, Poly, ETA, K, L, PK_BYTES, Q,
};
use crate::shamir::{
    setup_pairwise_prf_network, share_poly_vec, NodeId, PairwisePrfBook,
};
use rand::{Rng, RngExt};
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Per-replica secret state held inside each node's encrypted key store.
#[derive(Clone)]
pub struct ReplicaKeyShare {
    pub node_id: NodeId,
    pub s1_share: [Poly; L],
    pub prf_book: PairwisePrfBook,
}

impl Drop for ReplicaKeyShare {
    fn drop(&mut self) {
        for p in &mut self.s1_share {
            p.zeroize();
        }
    }
}

/// Committee-wide `PqKeyTranscript` (`pk_bytes`, `rho`, `t1`, `tr`, and perfectly-hiding `6 x 6`
/// commitments `C_i = A * s_{1,i} + B * blind_i (mod q)`).
///
/// Note: `t_full` and `t0` are committee-internal fields used strictly inside the private signing
/// aggregation boundary (`t0` is part of the secret key in NIST FIPS 204 and should NOT be exposed
/// on public endpoints).
#[derive(Clone)]
pub struct PqKeyTranscript {
    pub key_id: String,
    pub threshold: usize,
    pub num_parties: usize,
    pub dealer_count: usize,
    pub generation: u64,
    pub rho: [u8; 32],
    pub a_hat: [[NttPoly; L]; K],
    /// Committee-internal full `t = A * s_1 + s_2 (mod q)` (kept private to signing quorum).
    pub t_full: [Poly; K],
    pub t1: [Poly; K],
    /// Committee-internal `t0` (per FIPS 204, NOT public key material).
    pub t0: [Poly; K],
    pub pk_bytes: [u8; PK_BYTES],
    pub tr: [u8; 64],
    /// Provably invertible `K x K` (`6 x 6`) matrix `B` over `R_q` (`ker(B^T) = {0}`).
    pub pedersen_b_hat: [[NttPoly; K]; K],
    /// Perfectly-hiding linear commitments `C_i = A * s_{1,i} + B * blind_i (mod q)`.
    pub s1_commitments: BTreeMap<NodeId, [Poly; K]>,
}

/// Extended replica share including full-rank `K = 6` hiding commitment opening randomness.
#[derive(Clone)]
pub struct ReplicaState {
    pub node_id: NodeId,
    pub s1_share: [Poly; L],
    pub s1_blind: [Poly; K],
    pub prf_book: PairwisePrfBook,
}

impl Drop for ReplicaState {
    fn drop(&mut self) {
        for p in &mut self.s1_share {
            p.zeroize();
        }
        for p in &mut self.s1_blind {
            p.zeroize();
        }
    }
}

impl ReplicaState {
    /// Opens ONLY the single-use zero-sum mask vectors `(mask_z, mask_b)` for one disputed
    /// `(bundle_id, slot_idx)` during identifiable-abort resolution — NEVER reveals long-term seeds!
    pub fn open_disputed_slot_masks(
        &self,
        signer_set: &[NodeId],
        bundle_id: u64,
        slot_idx: u32,
    ) -> ([Poly; L], [Poly; K]) {
        let mask_z = self.prf_book.zero_sum_mask_vec::<L>(
            self.node_id,
            signer_set,
            b"online-z-resp",
            bundle_id,
            slot_idx,
        );
        let mask_b = self.prf_book.zero_sum_mask_vec::<K>(
            self.node_id,
            signer_set,
            b"online-b-open",
            bundle_id,
            slot_idx,
        );
        (mask_z, mask_b)
    }
}

/// Runs ideal-functionality Distributed Key Generation across `num_parties` with threshold `threshold`.
///
/// Uses `num_dealers = (num_parties - threshold) + 1` (`f + 1`) independent dealers summing uniform
/// entries modulo `2 * ETA + 1 = 9`, then centering to `[-4, 4]`. Even if `f` dealers are Byzantine,
/// `(s_1, s_2)` are exactly uniform over `[-ETA, ETA]` matching FIPS 204 `ML-DSA-65`.
pub fn run_distributed_keygen<R: Rng>(
    key_id: &str,
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> (PqKeyTranscript, BTreeMap<NodeId, ReplicaState>) {
    assert!(threshold >= 2 && threshold <= num_parties);

    let mut rho = [0u8; 32];
    let mut rho_b = [0u8; 32];
    rng.fill(&mut rho);
    rng.fill(&mut rho_b);
    let a_hat = expand_a(&rho);
    let pedersen_b_hat = expand_invertible_k_ntt(&rho_b, b"QTN-PEDERSEN-B-6X6-V3/");

    let prf_books = setup_pairwise_prf_network(num_parties, rng);

    // Strictly `f + 1 = (N - T) + 1` independent dealers (at least 2).
    let num_dealers = ((num_parties - threshold) + 1).max(2);
    let modulus_eta = 2 * ETA + 1; // 9 for ML-DSA-65 (ETA = 4)

    // Ideal-functionality MPC summation mod (2*ETA + 1) -> exact FIPS 204 uniform [-ETA, ETA].
    let mut s1_mod = [[0i32; 256]; L];
    let mut s2_mod = [[0i32; 256]; K];
    let mut blind_master = [Poly::ZERO; K];

    for _ in 0..num_dealers {
        for j in 0..L {
            for c in &mut s1_mod[j] {
                *c = (*c + rng.random_range(0..modulus_eta)) % modulus_eta;
            }
        }
        for i in 0..K {
            for c in &mut s2_mod[i] {
                *c = (*c + rng.random_range(0..modulus_eta)) % modulus_eta;
            }
            let b_d = Poly(core::array::from_fn(|_| rng.random_range(0..Q)));
            blind_master[i] = blind_master[i].add(&b_d);
        }
    }

    let mut s1_master: [Poly; L] = core::array::from_fn(|j| {
        Poly(core::array::from_fn(|n| crate::ring::mod_q((s1_mod[j][n] - ETA) as i64)))
    });
    let mut s2_master: [Poly; K] = core::array::from_fn(|i| {
        Poly(core::array::from_fn(|n| crate::ring::mod_q((s2_mod[i][n] - ETA) as i64)))
    });

    // Public MLWE key `t = A * s_1 + s_2 (mod q)`
    let as1 = mat_vec_mul(&a_hat, &s1_master);
    let t_full: [Poly; K] = core::array::from_fn(|i| as1[i].add(&s2_master[i]));

    // Shamir-share `s1_master` and full-rank `blind_master` at degree `threshold - 1`.
    let accum_s1 = share_poly_vec(&s1_master, threshold, num_parties, rng);
    let accum_blind = share_poly_vec(&blind_master, threshold, num_parties, rng);

    // Immediately wipe all plaintext master secrets (`s1`, `s2`, `blind`) from memory!
    for arr in &mut s1_mod {
        arr.zeroize();
    }
    for arr in &mut s2_mod {
        arr.zeroize();
    }
    for p in &mut s1_master {
        p.zeroize();
    }
    for p in &mut s2_master {
        p.zeroize();
    }
    for p in &mut blind_master {
        p.zeroize();
    }

    let (t1, t0) = power2round_vec(&t_full);
    let pk_bytes = pk_encode(&rho, &t1);
    let tr = compute_tr(&pk_bytes);

    // Compute perfectly-hiding full-rank `6 x 6` commitments `C_i = A * s_{1,i} + B * blind_i (mod q)`.
    let mut s1_commitments = BTreeMap::new();
    let mut replicas = BTreeMap::new();
    for id in 1..=(num_parties as u32) {
        let c_a = mat_vec_mul(&a_hat, &accum_s1[&id]);
        let c_b = mat_vec_mul_k(&pedersen_b_hat, &accum_blind[&id]);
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
        dealer_count: num_dealers,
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

/// Proactive Share Refresh (`Resharing`): rotates every replica's secret share `s_{1,i}` and
/// blinding share `blind_i` by adding degree-`(T-1)` Shamir shares of the ZERO polynomial (`f(0)=0`),
/// preserving `pk_bytes` bit-for-bit while invalidating cross-epoch share collusion.
pub fn proactive_refresh_shares<R: Rng>(
    transcript: &mut PqKeyTranscript,
    replicas: &mut BTreeMap<NodeId, ReplicaState>,
    rng: &mut R,
) {
    let zero_l = [Poly::ZERO; L];
    let zero_k = [Poly::ZERO; K];
    let delta_s1 = share_poly_vec(&zero_l, transcript.threshold, transcript.num_parties, rng);
    let delta_blind = share_poly_vec(&zero_k, transcript.threshold, transcript.num_parties, rng);

    for id in 1..=(transcript.num_parties as u32) {
        let rep = replicas.get_mut(&id).unwrap();
        for j in 0..L {
            rep.s1_share[j] = rep.s1_share[j].add(&delta_s1[&id][j]);
        }
        for k_idx in 0..K {
            rep.s1_blind[k_idx] = rep.s1_blind[k_idx].add(&delta_blind[&id][k_idx]);
        }
        let c_a = mat_vec_mul(&transcript.a_hat, &rep.s1_share);
        let c_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &rep.s1_blind);
        let comm: [Poly; K] = core::array::from_fn(|k_idx| c_a[k_idx].add(&c_b[k_idx]));
        transcript.s1_commitments.insert(id, comm);
    }
    transcript.generation += 1;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::{center_mod, is_full_rank_k_ntt};
    use crate::shamir::lagrange_coefficients;
    use fips204::ml_dsa_65;
    use fips204::traits::SerDes;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn interpolate_s1(reps: &BTreeMap<NodeId, ReplicaState>, subset: &[NodeId]) -> [Poly; L] {
        let lam = lagrange_coefficients(subset);
        core::array::from_fn(|j| {
            subset
                .iter()
                .fold(Poly::ZERO, |acc, id| acc.add(&reps[id].s1_share[j].scale(lam[id])))
        })
    }

    fn commitment(tr: &PqKeyTranscript, rep: &ReplicaState) -> [Poly; K] {
        let ca = mat_vec_mul(&tr.a_hat, &rep.s1_share);
        let cb = mat_vec_mul_k(&tr.pedersen_b_hat, &rep.s1_blind);
        core::array::from_fn(|k| ca[k].add(&cb[k]))
    }

    #[test]
    fn transcript_is_a_consistent_fips204_public_key() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let (tr, reps) = run_distributed_keygen("unit-dkg", 3, 5, &mut rng);
        assert_eq!((tr.threshold, tr.num_parties, tr.generation), (3, 5, 1));
        assert_eq!(tr.dealer_count, 3, "f + 1 = (5 - 3) + 1 dealers");
        assert_eq!((reps.len(), tr.s1_commitments.len()), (5, 5));
        assert_eq!(power2round_vec(&tr.t_full), (tr.t1, tr.t0));
        assert_eq!(tr.pk_bytes, pk_encode(&tr.rho, &tr.t1));
        assert_eq!(tr.tr, compute_tr(&tr.pk_bytes));
        assert_eq!(tr.a_hat, expand_a(&tr.rho));
        assert!(is_full_rank_k_ntt(&tr.pedersen_b_hat));
        assert!(ml_dsa_65::PublicKey::try_from_bytes(tr.pk_bytes).is_ok());
        // The dealer quorum never drops below 2, even for n-of-n committees.
        assert_eq!(run_distributed_keygen("n-of-n", 2, 2, &mut rng).0.dealer_count, 2);
        assert_eq!(run_distributed_keygen("4-of-7", 4, 7, &mut rng).0.dealer_count, 4);
    }

    #[test]
    fn any_quorum_reconstructs_the_same_short_secret_key() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let (tr, reps) = run_distributed_keygen("unit-dkg-secret", 4, 7, &mut rng);
        let s1 = interpolate_s1(&reps, &[1, 2, 3, 4]);
        assert_eq!(s1, interpolate_s1(&reps, &[7, 5, 3, 2]));
        assert!(s1.iter().all(|p| p.inf_norm() <= ETA));
        // t = A*s1 + s2 with a short s2 as well.
        let as1 = mat_vec_mul(&tr.a_hat, &s1);
        let s2: [Poly; K] = core::array::from_fn(|i| tr.t_full[i].sub(&as1[i]));
        assert!(s2.iter().all(|p| p.inf_norm() <= ETA));
        // Uniform over the FULL [-ETA, ETA] range (2,816 samples, ~313 expected per value).
        let mut hist = [0usize; 9];
        for p in s1.iter().chain(s2.iter()) {
            for &c in &p.0 {
                hist[(center_mod(c) + ETA) as usize] += 1;
            }
        }
        assert!(hist.iter().all(|&h| h > 200), "{hist:?}");
        // Fewer than `threshold` shares do not interpolate the key.
        assert_ne!(interpolate_s1(&reps, &[1, 2, 3]), s1);
    }

    #[test]
    fn commitments_open_to_every_replica_share() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let (tr, reps) = run_distributed_keygen("unit-dkg-comm", 3, 5, &mut rng);
        for (id, rep) in &reps {
            assert_eq!(rep.node_id, *id);
            assert_eq!(tr.s1_commitments[id], commitment(&tr, rep));
        }
    }

    #[test]
    fn keygen_is_reproducible_only_from_the_same_seed() {
        let pk = |seed| run_distributed_keygen("x", 2, 3, &mut ChaCha20Rng::seed_from_u64(seed)).0.pk_bytes;
        assert_eq!(pk(5), pk(5));
        assert_ne!(pk(5), pk(6));
    }

    #[test]
    fn proactive_refresh_rotates_shares_but_preserves_the_key() {
        let mut rng = ChaCha20Rng::seed_from_u64(4);
        let (mut tr, mut reps) = run_distributed_keygen("unit-refresh", 3, 5, &mut rng);
        let pk = tr.pk_bytes;
        let secret = interpolate_s1(&reps, &[1, 2, 3]);
        let old_shares: BTreeMap<NodeId, [Poly; L]> = reps.iter().map(|(&id, r)| (id, r.s1_share)).collect();
        let old_comms = tr.s1_commitments.clone();

        proactive_refresh_shares(&mut tr, &mut reps, &mut rng);

        assert_eq!((tr.pk_bytes, tr.generation), (pk, 2));
        assert_eq!(interpolate_s1(&reps, &[1, 2, 3]), secret);
        assert_eq!(interpolate_s1(&reps, &[3, 4, 5]), secret);
        for (id, rep) in &reps {
            assert_ne!(rep.s1_share, old_shares[id]);
            assert_ne!(tr.s1_commitments[id], old_comms[id]);
            assert_eq!(tr.s1_commitments[id], commitment(&tr, rep));
        }
        // Shares from different epochs do not combine.
        let lam = lagrange_coefficients(&[1, 2, 3]);
        let mixed: [Poly; L] = core::array::from_fn(|j| {
            old_shares[&1][j]
                .scale(lam[&1])
                .add(&reps[&2].s1_share[j].scale(lam[&2]))
                .add(&reps[&3].s1_share[j].scale(lam[&3]))
        });
        assert_ne!(mixed, secret);
    }

    #[test]
    fn disputed_slot_openings_equal_the_online_response_masks() {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let (_, reps) = run_distributed_keygen("unit-open", 3, 5, &mut rng);
        let set = [1u32, 2, 4];
        let (mz, mb) = reps[&2].open_disputed_slot_masks(&set, 77, 3);
        assert_eq!(mz, reps[&2].prf_book.zero_sum_mask_vec::<L>(2, &set, b"online-z-resp", 77, 3));
        assert_eq!(mb, reps[&2].prf_book.zero_sum_mask_vec::<K>(2, &set, b"online-b-open", 77, 3));
        let (sum_z, sum_b) = set.iter().fold(([Poly::ZERO; L], [Poly::ZERO; K]), |(az, ab), id| {
            let (z, b) = reps[id].open_disputed_slot_masks(&set, 77, 3);
            (core::array::from_fn(|j| az[j].add(&z[j])), core::array::from_fn(|k| ab[k].add(&b[k])))
        });
        assert_eq!((sum_z, sum_b), ([Poly::ZERO; L], [Poly::ZERO; K]));
    }

    #[test]
    #[should_panic(expected = "threshold >= 2")]
    fn keygen_rejects_a_threshold_below_two() {
        let _ = run_distributed_keygen("bad", 1, 3, &mut ChaCha20Rng::seed_from_u64(0));
    }
}
