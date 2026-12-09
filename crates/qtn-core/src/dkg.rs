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
    lagrange_coefficients, setup_pairwise_prf_network, share_poly_vec, validate_signer_set, NodeId,
    PairwisePrfBook,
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

/// Committee redistribution (`Resharing` to a **new membership set**): converts the existing
/// `t-of-n` Shamir shares of `s_1` and the Pedersen blinding vector into fresh `t'-of-n'` shares,
/// while leaving `pk_bytes`, `rho`, `t_full`, `t1`, `t0`, `tr` and the Pedersen matrix `B`
/// bit-for-bit unchanged.
///
/// Each dealer in `old_authorized_set` (exactly `transcript.threshold` members) samples a fresh
/// degree-`(t' - 1)` polynomial per coefficient whose constant term is its current share, then
/// sends one evaluation to every new member. New member `j` sums its evaluations with the old
/// Lagrange coefficients `lambda_i` for `old_authorized_set`:
///
/// ```text
/// s'_{1,j} = sum_{i in S_old} lambda_i * g_i(j),   g_i(0) = s_{1,i}
/// ```
///
/// Any `t'` new shares therefore interpolate to
/// `sum_i lambda_i * g_i(0) = sum_i lambda_i * s_{1,i} = s_1`, so the MLWE public key is preserved.
/// The blind shares are redistributed identically, keeping `C_j = A * s'_{1,j} + B * blind'_j`
/// consistent for the signing aggregate. Pairwise PRF books are freshly negotiated for the new
/// committee only, so old masks and cross-epoch peer seeds cannot be reused.
///
/// > **Prototype boundary**: this is the in-process *ideal functionality* (trusted dealer /
/// > single process), matching [`run_distributed_keygen`]. A multi-host version must add
/// > encrypted point-to-point delivery, an authenticated dealer-set transcript, Feldman/Pedersen
/// > VSS for each dealt polynomial, and identifiable-abort complaints. In particular the existing
/// > `s1_commitments` hide `s_1` but are not binding on `s_1` alone (`B` is invertible), so a
/// > malicious dealer could substitute a different `s_1` constant with a compensating blind;
/// > production resharing needs a binding commitment to the old share or a post-reshare signature
/// > self-test before the new epoch is activated.
///
/// Old shares are *not* erased by this function: the caller must wipe retired replicas/backups and
/// must never keep a `t`-subset of any single epoch. The mobile-adversary guarantee is exactly the
/// standard proactive-secret-sharing one: fewer than `t` old **and** fewer than `t'` new
/// corruptions per epoch, with erased history.
pub fn reshare_to_new_committee<R: Rng>(
    transcript: &PqKeyTranscript,
    old_replicas: &BTreeMap<NodeId, ReplicaState>,
    old_authorized_set: &[NodeId],
    new_threshold: usize,
    new_num_parties: usize,
    rng: &mut R,
) -> Result<(PqKeyTranscript, BTreeMap<NodeId, ReplicaState>), String> {
    validate_signer_set(old_authorized_set, transcript.threshold)?;
    if new_threshold < 2 || new_threshold > new_num_parties {
        return Err(format!(
            "invalid new committee parameters: threshold {} / num_parties {}",
            new_threshold, new_num_parties
        ));
    }
    if new_num_parties == 0 || new_num_parties >= Q as usize {
        return Err(format!(
            "new_num_parties {} is outside the valid Shamir evaluation-point range",
            new_num_parties
        ));
    }
    for &id in old_authorized_set {
        if !old_replicas.contains_key(&id) {
            return Err(format!(
                "resharing dealer {} is not a member of the old committee",
                id
            ));
        }
    }

    let old_lambdas = lagrange_coefficients(old_authorized_set);
    let new_prf_books = setup_pairwise_prf_network(new_num_parties, rng);

    let mut new_s1: BTreeMap<NodeId, [Poly; L]> = (1..=new_num_parties as u32)
        .map(|id| (id, [Poly::ZERO; L]))
        .collect();
    let mut new_blind: BTreeMap<NodeId, [Poly; K]> = (1..=new_num_parties as u32)
        .map(|id| (id, [Poly::ZERO; K]))
        .collect();

    for &dealer_id in old_authorized_set {
        let dealer = &old_replicas[&dealer_id];
        let lam = old_lambdas[&dealer_id];

        // g_i has degree (t' - 1) and g_i(0) == dealer's current share. Fresh random higher
        // coefficients re-randomize every new share, so old and new epochs are unlinkable.
        let mut dealt_s1 =
            share_poly_vec(&dealer.s1_share, new_threshold, new_num_parties, rng);
        let mut dealt_blind =
            share_poly_vec(&dealer.s1_blind, new_threshold, new_num_parties, rng);

        for id in 1..=(new_num_parties as u32) {
            let s1_acc = new_s1.get_mut(&id).unwrap();
            for (dst, src) in s1_acc.iter_mut().zip(dealt_s1[&id].iter()) {
                let term = src.scale(lam);
                *dst = dst.add(&term);
            }
            let b_acc = new_blind.get_mut(&id).unwrap();
            for (dst, src) in b_acc.iter_mut().zip(dealt_blind[&id].iter()) {
                let term = src.scale(lam);
                *dst = dst.add(&term);
            }
        }

        for arr in dealt_s1.values_mut() {
            for p in arr {
                p.zeroize();
            }
        }
        for arr in dealt_blind.values_mut() {
            for p in arr {
                p.zeroize();
            }
        }
    }

    let mut s1_commitments = BTreeMap::new();
    let mut new_replicas = BTreeMap::new();
    for id in 1..=(new_num_parties as u32) {
        let s1_share = new_s1.remove(&id).unwrap();
        let s1_blind = new_blind.remove(&id).unwrap();
        let c_a = mat_vec_mul(&transcript.a_hat, &s1_share);
        let c_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &s1_blind);
        let comm: [Poly; K] = core::array::from_fn(|k_idx| c_a[k_idx].add(&c_b[k_idx]));
        s1_commitments.insert(id, comm);
        new_replicas.insert(
            id,
            ReplicaState {
                node_id: id,
                s1_share,
                s1_blind,
                prf_book: new_prf_books[&id].clone(),
            },
        );
    }

    let mut new_transcript = transcript.clone();
    new_transcript.threshold = new_threshold;
    new_transcript.num_parties = new_num_parties;
    new_transcript.dealer_count = ((new_num_parties - new_threshold) + 1).max(2);
    new_transcript.generation = transcript
        .generation
        .checked_add(1)
        .ok_or("resharing generation overflow")?;
    new_transcript.s1_commitments = s1_commitments;

    Ok((new_transcript, new_replicas))
}
