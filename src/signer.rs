//! Online Single-Round Threshold Signing (`ThresholdSigner`) & `ChainKeyPayloadBuilder`
//! Aggregation with Algebraic `s_2` Elimination and Homomorphic Identifiable Abort Detection.

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::ring::{
    compute_c_tilde, compute_mu, high_bits_vec, low_bits_centered_vec, make_hint_vec, mat_vec_mul,
    poly_mul, sample_in_ball, sig_encode, vec_inf_norm, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA,
    SIG_BYTES,
};
use crate::shamir::{lagrange_coefficients, NodeId};
use crate::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};

/// Single-round broadcast artifact emitted by each replica `node_id` in `IDkgPool`.
#[derive(Clone)]
pub struct ThresholdSigShareBundle {
    pub node_id: NodeId,
    pub bundle_id: u64,
    /// PRF-masked response shares `z_i^{(b)} = lambda_i * (y_i^{(b)} + c^{(b)} * s_{1,i}) + m_{z, i}^{(b)}`.
    pub masked_z_shares: Vec<[Poly; L]>,
    /// PRF-masked blind openings `blind_i^{(b)} = lambda_i * (y_blind_i^{(b)} + c^{(b)} * s1_blind_i) + m_{b, i}^{(b)}`
    /// enabling algebraic verification against Pedersen commitments when a fault occurs.
    pub masked_blind_shares: Vec<[Poly; L]>,
}

impl ThresholdSigShareBundle {
    /// Serialized P2P wire byte size of a single replica's response bundle (`z` shares mod q: 23 bits/coeff).
    pub fn wire_bytes(&self) -> usize {
        // 8 bytes header + B * L * 256 * 23 / 8 bytes for masked z shares
        8 + self.masked_z_shares.len() * (L * 256 * 23 / 8)
    }
}

#[derive(Debug, Clone)]
pub struct CombinedThresholdSignature {
    pub signature: [u8; SIG_BYTES],
    pub winning_slot: usize,
    pub evaluated_slots: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThresholdSignError {
    /// All `B` parallel nonce slots hit FIPS 204 norm rejection bounds (`< 1.2%` at `B = 18`);
    /// DSM automatically pairs the next bundle at height `h + 1`.
    AllSlotsRejected { bundle_width: usize },
    /// A Byzantine replica submitted a corrupted share; pinpoint exact `NodeId`s for slashing!
    MaliciousShareDetected { culprits: Vec<NodeId> },
}

/// Executed locally by replica `rep.node_id` in 1 round upon seeing `SignWithThresholdContext`.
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
        let mask_b = rep.prf_book.zero_sum_mask_vec::<L>(
            rep.node_id,
            signer_set,
            b"online-b-open",
            pub_bundle.bundle_id,
            slot as u32,
        );

        let z_slot: [Poly; L] = core::array::from_fn(|j| {
            let cs1 = poly_mul(&c_poly, &rep.s1_share[j]);
            let unmasked = nonce_share.y_shares[slot][j].add(&cs1).scale(lam);
            unmasked.add(&mask_z[j])
        });

        let blind_slot: [Poly; L] = core::array::from_fn(|j| {
            let cb = poly_mul(&c_poly, &rep.s1_blind[j]);
            let unmasked = nonce_share.y_blinds[slot][j].add(&cb).scale(lam);
            unmasked.add(&mask_b[j])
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

/// Executed by `ChainKeyPayloadBuilder`: aggregates `T` share bundles, checks commitment
/// consistency (identifiable abort on tampering), evaluates all `B` FIPS 204 predicates using
/// algebraic `s_2` elimination (`w - c*s_2 = A*z - c*t`), and emits the standard 3,309-byte signature.
pub fn aggregate_bundle_and_finalize(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    shares: &[ThresholdSigShareBundle],
    replicas_for_audit: Option<&std::collections::BTreeMap<NodeId, ReplicaState>>,
    nonce_shares_for_audit: Option<&std::collections::BTreeMap<NodeId, ReplicaNonceBundleShare>>,
    msg: &[u8],
    ctx: &[u8],
) -> Result<CombinedThresholdSignature, ThresholdSignError> {
    assert_eq!(shares.len(), transcript.threshold);
    let mu = compute_mu(&transcript.tr, msg, ctx);
    let lambdas = lagrange_coefficients(signer_set);

    for slot in 0..pub_bundle.bundle_width {
        let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
        let c_poly = sample_in_ball(&c_tilde);

        // 1. Sum PRF-masked response shares: pairwise masks cancel out exactly mod q!
        let mut z_sum = [Poly::ZERO; L];
        let mut blind_sum = [Poly::ZERO; L];
        for sh in shares {
            for j in 0..L {
                z_sum[j] = z_sum[j].add(&sh.masked_z_shares[slot][j]);
                blind_sum[j] = blind_sum[j].add(&sh.masked_blind_shares[slot][j]);
            }
        }

        // 2. Fast O(1) Homomorphic Batch Integrity Check against Pedersen Commitments:
        // Verify `A * z_sum + B * blind_sum == sum_{i in S} lambda_i * (C_{y,i}^{(slot)} + c * C_{s1,i})`.
        let lhs_a = mat_vec_mul(&transcript.a_hat, &z_sum);
        let lhs_b = mat_vec_mul(&transcript.pedersen_b_hat, &blind_sum);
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

        if lhs != rhs {
            // Batch check failed -> trigger Identifiable Abort opening to pinpoint exact Byzantine node(s)!
            let culprits = identify_cheaters(
                transcript,
                pub_bundle,
                signer_set,
                shares,
                slot,
                &c_poly,
                replicas_for_audit,
                nonce_shares_for_audit,
            );
            return Err(ThresholdSignError::MaliciousShareDetected { culprits });
        }

        // 3. FIPS 204 Rejection Sampling Check 1: `||z||_inf < GAMMA1 - BETA`
        if vec_inf_norm(&z_sum) >= GAMMA1 - BETA {
            continue;
        }

        // 4. Algebraic s_2 Elimination: `w_approx = A * z - c * t == w - c * s_2 (mod q)`
        let az = mat_vec_mul(&transcript.a_hat, &z_sum);
        let ct: [Poly; K] = core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
        let w_minus_cs2: [Poly; K] = core::array::from_fn(|k_idx| az[k_idx].sub(&ct[k_idx]));

        // 5. FIPS 204 Rejection Sampling Check 2: `||LowBits(w - c*s_2)||_inf < GAMMA2 - BETA`
        // and high bits match committed `w_1^{(slot)}`.
        let r0 = low_bits_centered_vec(&w_minus_cs2);
        if vec_inf_norm(&r0) >= GAMMA2 - BETA {
            continue;
        }
        let r1 = high_bits_vec(&w_minus_cs2);
        if r1 != pub_bundle.slots_w1_polys[slot] {
            continue;
        }

        // 6. FIPS 204 Rejection Sampling Check 3 & 4: `||c * t_0||_inf < GAMMA2` and `weight(h) <= OMEGA`
        let ct0: [Poly; K] = core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
        if vec_inf_norm(&ct0) >= GAMMA2 {
            continue;
        }
        let neg_ct0: [Poly; K] = core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
        let w_minus_cs2_plus_ct0: [Poly; K] =
            core::array::from_fn(|k_idx| w_minus_cs2[k_idx].add(&ct0[k_idx]));
        let (h_vec, hint_weight) = make_hint_vec(&neg_ct0, &w_minus_cs2_plus_ct0);
        if hint_weight > OMEGA {
            continue;
        }

        // Winning slot `slot` passed all FIPS 204 predicates! Pack standard 3,309-byte ML-DSA-65 signature.
        let sig_bytes = sig_encode(&c_tilde, &z_sum, &h_vec);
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

/// Complaint / Opening mechanism (analogous to `dfinity/ic`'s `rs/consensus/idkg/src/complaints.rs`):
/// Honest peers reveal pairwise PRF mask seeds for the disputed `(bundle_id, slot)` so each
/// node's unmasked `(z_i, blind_i)` is checked directly against its on-chain Pedersen commitment!
#[allow(clippy::too_many_arguments)]
fn identify_cheaters(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    shares: &[ThresholdSigShareBundle],
    slot: usize,
    c_poly: &Poly,
    replicas_for_audit: Option<&std::collections::BTreeMap<NodeId, ReplicaState>>,
    _nonce_shares: Option<&std::collections::BTreeMap<NodeId, ReplicaNonceBundleShare>>,
) -> Vec<NodeId> {
    let mut culprits = Vec::new();
    let Some(replicas) = replicas_for_audit else {
        return culprits;
    };
    let lambdas = lagrange_coefficients(signer_set);

    for sh in shares {
        let id = sh.node_id;
        let lam = lambdas[&id];
        // Reconstruct pairwise masks from peer seeds opened during complaint resolution
        let mask_z = replicas[&id].prf_book.zero_sum_mask_vec::<L>(
            id,
            signer_set,
            b"online-z-resp",
            pub_bundle.bundle_id,
            slot as u32,
        );
        let mask_b = replicas[&id].prf_book.zero_sum_mask_vec::<L>(
            id,
            signer_set,
            b"online-b-open",
            pub_bundle.bundle_id,
            slot as u32,
        );

        let unmasked_z: [Poly; L] =
            core::array::from_fn(|j| sh.masked_z_shares[slot][j].sub(&mask_z[j]));
        let unmasked_b: [Poly; L] =
            core::array::from_fn(|j| sh.masked_blind_shares[slot][j].sub(&mask_b[j]));

        let lhs_a = mat_vec_mul(&transcript.a_hat, &unmasked_z);
        let lhs_b = mat_vec_mul(&transcript.pedersen_b_hat, &unmasked_b);
        let lhs: [Poly; K] = core::array::from_fn(|k_idx| lhs_a[k_idx].add(&lhs_b[k_idx]));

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
