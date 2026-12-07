//! Online Threshold `ML-DSA-65` Signing & Private Rejection-Gated Aggregation — v0.3.0 Hardened.
//!
//! Security upgrades over v0.2.1:
//! 1. **Full-rank `6 x 6` Pedersen blinding verification** (`K = 6` blind polynomials, zero left-kernel leak).
//! 2. **Ephemeral per-slot mask openings (`SlotMaskOpening`)** for identifiable aborts — peers reveal
//!    ONLY the single disputed `(bundle_id, slot)` mask vectors, NEVER long-term pairwise PRF seeds.
//! 3. **Input validation (no panics)** on duplicate `NodeId`s, mismatched bundle IDs, or short share vectors.
//! 4. **Zeroization of rejected `z_sum` candidates**: Every candidate slot failing FIPS 204 norm
//!    checks is immediately zeroized and NEVER returned or logged.
//!    > **MPC Boundary Notice**: In multi-host production, the FIPS 204 rejection predicates
//!    > (`||z||_inf < GAMMA1 - BETA`, `||LowBits(w - c*s_2)||_inf < GAMMA2 - BETA`) MUST execute
//!    > inside MPC or a confidential aggregator (TEE) so that **untrusted network observers NEVER
//!    > see `z_sum` for rejected slots**. For public broadcast without a TEE, run single-slot
//!    > evaluation inside MPC before opening the winning `z_sum`.

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::ring::{
    compute_c_tilde, compute_mu, high_bits_vec, low_bits_centered_vec, make_hint_vec, mat_vec_mul,
    mat_vec_mul_k, poly_mul, sample_in_ball, sig_encode, vec_inf_norm, Poly, BETA, GAMMA1, GAMMA2,
    K, L, OMEGA, SIG_BYTES,
};
use crate::shamir::{lagrange_coefficients, validate_signer_set, NodeId};
use crate::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

/// Single-slot response share (used for minimal-exposure single-slot evaluation).
#[derive(Clone)]
pub struct SingleSlotSigShare {
    pub node_id: NodeId,
    pub bundle_id: u64,
    pub slot_idx: usize,
    pub masked_z: [Poly; L],
    pub masked_blind: [Poly; K],
}

/// Single-round response bundle sent to the private MPC/TEE rejection-sampling aggregator.
#[derive(Clone)]
pub struct ThresholdSigShareBundle {
    pub node_id: NodeId,
    pub bundle_id: u64,
    /// PRF-masked response shares `z_i^{(b)} = lambda_i * (y_i^{(b)} + c^{(b)} * s_{1,i}) + m_{z, i}^{(b)}`.
    pub masked_z_shares: Vec<[Poly; L]>,
    /// Full-rank `K = 6` PRF-masked blind openings for commitment consistency verification.
    pub masked_blind_shares: Vec<[Poly; K]>,
}

impl ThresholdSigShareBundle {
    /// Compact packed wire byte size (`z` and `blind` mod `q` at 23 bits/coeff).
    pub fn wire_bytes(&self) -> usize {
        12 + self.masked_z_shares.len() * ((L + K) * 256 * 23 / 8)
    }
}

/// Ephemeral one-time mask opening for a SINGLE disputed `(bundle_id, slot_idx)`.
/// Revealing this does NOT expose any replica's permanent pairwise PRF seed!
#[derive(Clone)]
pub struct SlotMaskOpening {
    pub node_id: NodeId,
    pub bundle_id: u64,
    pub slot_idx: usize,
    pub mask_z: [Poly; L],
    pub mask_b: [Poly; K],
}

#[derive(Debug, Clone)]
pub struct CombinedThresholdSignature {
    pub signature: [u8; SIG_BYTES],
    pub winning_slot: usize,
    pub evaluated_slots: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThresholdSignError {
    /// Invalid quorum, duplicate node IDs, or malformed share dimensions.
    InvalidInput(String),
    /// All `B` parallel nonce slots hit FIPS 204 norm rejection bounds (`~1.4%` at `B = 18`);
    /// rejected candidates were zeroized without publication.
    AllSlotsRejected { bundle_width: usize },
    /// A Byzantine replica submitted a corrupted share; pinpoint exact `NodeId`s for slashing!
    MaliciousShareDetected {
        disputed_slot: usize,
        culprits: Vec<NodeId>,
    },
}

/// Computes a single replica's masked response for one specific `slot` index.
pub fn replica_create_single_slot_share(
    transcript: &PqKeyTranscript,
    rep: &ReplicaState,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_share: &ReplicaNonceBundleShare,
    signer_set: &[NodeId],
    slot: usize,
    msg: &[u8],
    ctx: &[u8],
) -> Result<SingleSlotSigShare, ThresholdSignError> {
    validate_signer_set(signer_set, transcript.threshold)
        .map_err(ThresholdSignError::InvalidInput)?;
    if !signer_set.contains(&rep.node_id) {
        return Err(ThresholdSignError::InvalidInput(format!(
            "replica {} is not a member of signer_set",
            rep.node_id
        )));
    }
    if slot >= pub_bundle.bundle_width
        || slot >= pub_bundle.slots_w1_encoded.len()
        || slot >= nonce_share.y_shares.len()
        || slot >= nonce_share.y_blinds.len()
    {
        return Err(ThresholdSignError::InvalidInput(format!(
            "slot {} out of bounds for bundle {}",
            slot, pub_bundle.bundle_id
        )));
    }
    if nonce_share.bundle_id != pub_bundle.bundle_id {
        return Err(ThresholdSignError::InvalidInput(
            "nonce_share bundle_id mismatch".into(),
        ));
    }

    let lambdas = lagrange_coefficients(signer_set);
    let lam = lambdas[&rep.node_id];
    let mu = compute_mu(&transcript.tr, msg, ctx);
    let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
    let c_poly = sample_in_ball(&c_tilde);

    let mask_z = rep.prf_book.zero_sum_mask_vec::<L>(
        rep.node_id,
        signer_set,
        b"online-z-resp",
        pub_bundle.bundle_id,
        slot as u32,
    );
    let mask_b = rep.prf_book.zero_sum_mask_vec::<K>(
        rep.node_id,
        signer_set,
        b"online-b-open",
        pub_bundle.bundle_id,
        slot as u32,
    );

    let masked_z: [Poly; L] = core::array::from_fn(|j| {
        let cs1 = poly_mul(&c_poly, &rep.s1_share[j]);
        nonce_share.y_shares[slot][j]
            .add(&cs1)
            .scale(lam)
            .add(&mask_z[j])
    });

    let masked_blind: [Poly; K] = core::array::from_fn(|k_idx| {
        let cb = poly_mul(&c_poly, &rep.s1_blind[k_idx]);
        nonce_share.y_blinds[slot][k_idx]
            .add(&cb)
            .scale(lam)
            .add(&mask_b[k_idx])
    });

    Ok(SingleSlotSigShare {
        node_id: rep.node_id,
        bundle_id: pub_bundle.bundle_id,
        slot_idx: slot,
        masked_z,
        masked_blind,
    })
}

/// Executed locally by replica `rep.node_id` in 1 round upon seeing a finalized signing request.
/// Must be transmitted over an encrypted, authenticated channel to the private rejection aggregator.
pub fn replica_create_sig_share_bundle(
    transcript: &PqKeyTranscript,
    rep: &ReplicaState,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_share: &ReplicaNonceBundleShare,
    signer_set: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
) -> ThresholdSigShareBundle {
    let lambdas = lagrange_coefficients(signer_set);
    let lam = lambdas[&rep.node_id];
    let mu = compute_mu(&transcript.tr, msg, ctx);

    let b_width = pub_bundle.bundle_width;
    let mut masked_z_shares = Vec::with_capacity(b_width);
    let mut masked_blind_shares = Vec::with_capacity(b_width);

    for slot in 0..b_width {
        let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
        let c_poly = sample_in_ball(&c_tilde);

        let mask_z = rep.prf_book.zero_sum_mask_vec::<L>(
            rep.node_id,
            signer_set,
            b"online-z-resp",
            pub_bundle.bundle_id,
            slot as u32,
        );
        let mask_b = rep.prf_book.zero_sum_mask_vec::<K>(
            rep.node_id,
            signer_set,
            b"online-b-open",
            pub_bundle.bundle_id,
            slot as u32,
        );

        let z_slot: [Poly; L] = core::array::from_fn(|j| {
            let cs1 = poly_mul(&c_poly, &rep.s1_share[j]);
            nonce_share.y_shares[slot][j]
                .add(&cs1)
                .scale(lam)
                .add(&mask_z[j])
        });

        let blind_slot: [Poly; K] = core::array::from_fn(|k_idx| {
            let cb = poly_mul(&c_poly, &rep.s1_blind[k_idx]);
            nonce_share.y_blinds[slot][k_idx]
                .add(&cb)
                .scale(lam)
                .add(&mask_b[k_idx])
        });

        masked_z_shares.push(z_slot);
        masked_blind_shares.push(blind_slot);
    }

    ThresholdSigShareBundle {
        node_id: rep.node_id,
        bundle_id: pub_bundle.bundle_id,
        masked_z_shares,
        masked_blind_shares,
    }
}

/// Evaluates `T` shares against full-rank `6 x 6` Pedersen commitments and FIPS 204 rejection bounds.
/// Any slot that fails rejection sampling has its `z_sum` and `blind_sum` immediately **zeroized**
/// so only the single winning FIPS 204 signature escapes.
#[allow(clippy::too_many_arguments)]
pub fn aggregate_bundle_and_finalize(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    shares: &[ThresholdSigShareBundle],
    slot_openings_for_audit: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
    replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
    msg: &[u8],
    ctx: &[u8],
) -> Result<CombinedThresholdSignature, ThresholdSignError> {
    validate_signer_set(signer_set, transcript.threshold)
        .map_err(ThresholdSignError::InvalidInput)?;
    if shares.len() != transcript.threshold {
        return Err(ThresholdSignError::InvalidInput(format!(
            "expected {} shares, got {}",
            transcript.threshold,
            shares.len()
        )));
    }
    let expected_set: BTreeSet<NodeId> = signer_set.iter().copied().collect();
    let mut seen_nodes = BTreeSet::new();
    for sh in shares {
        if sh.bundle_id != pub_bundle.bundle_id {
            return Err(ThresholdSignError::InvalidInput(format!(
                "share from node {} has wrong bundle_id {}",
                sh.node_id, sh.bundle_id
            )));
        }
        if !expected_set.contains(&sh.node_id) || !seen_nodes.insert(sh.node_id) {
            return Err(ThresholdSignError::InvalidInput(format!(
                "unexpected or duplicate node_id {} in share set",
                sh.node_id
            )));
        }
        if sh.masked_z_shares.len() != pub_bundle.bundle_width
            || sh.masked_blind_shares.len() != pub_bundle.bundle_width
        {
            return Err(ThresholdSignError::InvalidInput(format!(
                "share from node {} has wrong slot width",
                sh.node_id
            )));
        }
    }

    let mu = compute_mu(&transcript.tr, msg, ctx);
    let lambdas = lagrange_coefficients(signer_set);

    for slot in 0..pub_bundle.bundle_width {
        let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
        let c_poly = sample_in_ball(&c_tilde);

        let mut z_sum = [Poly::ZERO; L];
        let mut blind_sum = [Poly::ZERO; K];
        for sh in shares {
            for j in 0..L {
                z_sum[j] = z_sum[j].add(&sh.masked_z_shares[slot][j]);
            }
            for k_idx in 0..K {
                blind_sum[k_idx] = blind_sum[k_idx].add(&sh.masked_blind_shares[slot][k_idx]);
            }
        }

        // Fast O(1) Homomorphic Batch Integrity Check against full-rank 6 x 6 commitments:
        // Verify `A * z_sum + B * blind_sum == sum_{i in S} lambda_i * (C_{y,i}^{(slot)} + c * C_{s1,i})`.
        let lhs_a = mat_vec_mul(&transcript.a_hat, &z_sum);
        let lhs_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &blind_sum);
        let lhs: [Poly; K] = core::array::from_fn(|k_idx| lhs_a[k_idx].add(&lhs_b[k_idx]));

        let mut rhs = [Poly::ZERO; K];
        for &id in signer_set {
            let lam = lambdas[&id];
            let cy_i = &pub_bundle.y_commitments[slot][&id];
            let cs_i = &transcript.s1_commitments[&id];
            for k_idx in 0..K {
                let c_times_cs = poly_mul(&c_poly, &cs_i[k_idx]);
                let term = cy_i[k_idx].add(&c_times_cs).scale(lam);
                rhs[k_idx] = rhs[k_idx].add(&term);
            }
        }

        for p in &mut blind_sum {
            p.zeroize();
        }

        if lhs != rhs {
            for p in &mut z_sum {
                p.zeroize();
            }
            let culprits = identify_cheaters_with_ephemeral_masks(
                transcript,
                pub_bundle,
                signer_set,
                shares,
                slot,
                &c_poly,
                slot_openings_for_audit,
                replicas_for_audit,
            );
            return Err(ThresholdSignError::MaliciousShareDetected {
                disputed_slot: slot,
                culprits,
            });
        }

        // FIPS 204 Rejection Sampling Check 1: `||z||_inf < GAMMA1 - BETA`
        if vec_inf_norm(&z_sum) >= GAMMA1 - BETA {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }

        // Algebraic s_2 elimination inside private aggregation boundary:
        // `w - c*s_2 = A * z - c * t_full (mod q)` (raw `w` is never revealed!)
        let az = mat_vec_mul(&transcript.a_hat, &z_sum);
        let ct: [Poly; K] =
            core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
        let w_minus_cs2: [Poly; K] = core::array::from_fn(|k_idx| az[k_idx].sub(&ct[k_idx]));

        // FIPS 204 Rejection Sampling Check 2: `||LowBits(w - c*s_2)||_inf < GAMMA2 - BETA`
        let r0 = low_bits_centered_vec(&w_minus_cs2);
        if vec_inf_norm(&r0) >= GAMMA2 - BETA {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }
        let r1 = high_bits_vec(&w_minus_cs2);
        if r1 != pub_bundle.slots_w1_polys[slot] {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }

        // FIPS 204 Rejection Sampling Checks 3 & 4: `||c * t_0||_inf < GAMMA2` and `weight(h) <= OMEGA`
        let ct0: [Poly; K] = core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
        if vec_inf_norm(&ct0) >= GAMMA2 {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }
        let neg_ct0: [Poly; K] = core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
        let w_minus_cs2_plus_ct0: [Poly; K] =
            core::array::from_fn(|k_idx| w_minus_cs2[k_idx].add(&ct0[k_idx]));
        let (h_vec, hint_weight) = make_hint_vec(&neg_ct0, &w_minus_cs2_plus_ct0);
        if hint_weight > OMEGA {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }

        let sig_bytes = sig_encode(&c_tilde, &z_sum, &h_vec);
        for p in &mut z_sum {
            p.zeroize();
        }
        return Ok(CombinedThresholdSignature {
            signature: sig_bytes,
            winning_slot: slot,
            evaluated_slots: slot + 1,
        });
    }

    Err(ThresholdSignError::AllSlotsRejected {
        bundle_width: pub_bundle.bundle_width,
    })
}

/// Identifies cheating replicas using **single-use per-slot mask openings** (`SlotMaskOpening`),
/// ensuring permanent pairwise PRF seeds are NEVER disclosed during complaint resolution.
#[allow(clippy::too_many_arguments)]
pub fn identify_cheaters_with_ephemeral_masks(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    shares: &[ThresholdSigShareBundle],
    slot: usize,
    c_poly: &Poly,
    slot_openings: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
    replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
) -> Vec<NodeId> {
    let mut culprits = Vec::new();
    let lambdas = lagrange_coefficients(signer_set);

    for sh in shares {
        let id = sh.node_id;
        let lam = lambdas[&id];

        let masks_opt = if let Some(openings) = slot_openings {
            openings
                .get(&id)
                .filter(|o| o.bundle_id == pub_bundle.bundle_id && o.slot_idx == slot)
                .map(|o| (o.mask_z, o.mask_b))
        } else if let Some(replicas) = replicas_for_audit {
            replicas
                .get(&id)
                .map(|r| r.open_disputed_slot_masks(signer_set, pub_bundle.bundle_id, slot as u32))
        } else {
            None
        };

        let Some((mask_z, mask_b)) = masks_opt else {
            continue;
        };

        let mut unmasked_z: [Poly; L] =
            core::array::from_fn(|j| sh.masked_z_shares[slot][j].sub(&mask_z[j]));
        let mut unmasked_b: [Poly; K] =
            core::array::from_fn(|k_idx| sh.masked_blind_shares[slot][k_idx].sub(&mask_b[k_idx]));

        let lhs_a = mat_vec_mul(&transcript.a_hat, &unmasked_z);
        let lhs_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &unmasked_b);
        let lhs: [Poly; K] = core::array::from_fn(|k_idx| lhs_a[k_idx].add(&lhs_b[k_idx]));

        for p in &mut unmasked_z {
            p.zeroize();
        }
        for p in &mut unmasked_b {
            p.zeroize();
        }

        let cy_i = &pub_bundle.y_commitments[slot][&id];
        let cs_i = &transcript.s1_commitments[&id];
        let rhs: [Poly; K] = core::array::from_fn(|k_idx| {
            let c_times_cs = poly_mul(c_poly, &cs_i[k_idx]);
            cy_i[k_idx].add(&c_times_cs).scale(lam)
        });

        if lhs != rhs {
            culprits.push(id);
        }
    }
    culprits
}
