//! ICP-Style `PqPreSignatureStash` & Parallel Nonce Bundles (`PreSignatureBundle`).
//! Pre-computes `B` message-independent Shamir nonce sharings and high-bit commitments `w_1^{(b)}`
//! in the background so online FIPS 204 signing completes in a single consensus round.

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::ring::{high_bits_vec, mat_vec_mul, w1_encode, Poly, GAMMA1, K, L, Q, W1_BYTES};
use crate::shamir::{lagrange_coefficients, share_poly_vec, NodeId};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};

/// Selects how bounded masking polynomials `y^{(b)}` are distributed during offline Nonce DKG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceSamplingMode {
    /// `f + 1` dealers each contribute uniform bounded masks in `[-floor((GAMMA1-1)/(f+1)), +...]`
    /// guaranteeing at least 1 honest dealer and >17.7 bits/coeff conditional min-entropy (`arXiv:2601.20917`).
    BoundedDealerSum { num_dealers: usize },
    /// Exact FIPS 204 uniform mask in `[-GAMMA1 + 1, GAMMA1]` shared via degree-(T-1) Shamir DKG
    /// (models ideal uniform rejection-sampling baseline `p ≈ 21%`).
    UniformFipsBaseline,
}

/// Public on-chain reference to a pre-computed bundle of `B` parallel lattice commitments.
#[derive(Clone)]
pub struct PreSignatureBundlePublic {
    pub bundle_id: u64,
    pub bundle_width: usize,
    pub slots_w1_encoded: Vec<[u8; W1_BYTES]>,
    pub slots_w1_polys: Vec<[Poly; K]>,
    /// Homomorphic commitments `C_{y, i}^{(b)} = A * y_i^{(b)} + B * y_blind_i^{(b)}` for identifiable abort.
    pub y_commitments: Vec<BTreeMap<NodeId, [Poly; K]>>,
}

/// Secret nonce share held locally by replica `node_id` for one `PreSignatureBundle`.
#[derive(Clone)]
pub struct ReplicaNonceBundleShare {
    pub bundle_id: u64,
    pub y_shares: Vec<[Poly; L]>,
    pub y_blinds: Vec<[Poly; L]>,
}

/// Replicated state stash matching `dfinity/ic`'s `PreSignatureStash`.
pub struct PqPreSignatureStash {
    next_bundle_id: u64,
    pub available_public: VecDeque<PreSignatureBundlePublic>,
    pub replica_shares: BTreeMap<NodeId, VecDeque<ReplicaNonceBundleShare>>,
}

impl PqPreSignatureStash {
    pub fn new(num_parties: usize) -> Self {
        let replica_shares = (1..=num_parties as u32)
            .map(|id| (id, VecDeque::new()))
            .collect();
        Self {
            next_bundle_id: 1,
            available_public: VecDeque::new(),
            replica_shares,
        }
    }

    pub fn len(&self) -> usize {
        self.available_public.len()
    }

    pub fn is_empty(&self) -> bool {
        self.available_public.is_empty()
    }

    /// Generates one `PreSignatureBundle` of width `bundle_width` in parallel across slots using `rayon`,
    /// computing public `w_1^{(b)} = HighBits(A * y^{(b)})` via Pairwise-Canceling PRF Masks.
    pub fn replenish_bundle<R: Rng>(
        &mut self,
        transcript: &PqKeyTranscript,
        replicas: &BTreeMap<NodeId, ReplicaState>,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) {
        let bundle_id = self.next_bundle_id;
        self.next_bundle_id += 1;

        let slot_seeds: Vec<[u8; 32]> = (0..bundle_width)
            .map(|_| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            })
            .collect();

        let commit_committee: Vec<NodeId> = (1..=transcript.threshold as u32).collect();
        let lambdas = lagrange_coefficients(&commit_committee);

        // Parallelize across the B independent nonce slots
        let slot_outputs: Vec<(
            [u8; W1_BYTES],
            [Poly; K],
            BTreeMap<NodeId, [Poly; L]>,
            BTreeMap<NodeId, [Poly; L]>,
            BTreeMap<NodeId, [Poly; K]>,
        )> = slot_seeds
            .into_par_iter()
            .enumerate()
            .map(|(slot_idx, seed)| {
                let mut slot_rng = ChaCha20Rng::from_seed(seed);
                let mut y_shares_map: BTreeMap<NodeId, [Poly; L]> = (1..=transcript.num_parties as u32)
                    .map(|id| (id, [Poly::ZERO; L]))
                    .collect();
                let mut y_blinds_map: BTreeMap<NodeId, [Poly; L]> = (1..=transcript.num_parties as u32)
                    .map(|id| (id, [Poly::ZERO; L]))
                    .collect();

                match mode {
                    NonceSamplingMode::BoundedDealerSum { num_dealers } => {
                        let kd = num_dealers.max(2).min(transcript.num_parties);
                        let bound = (GAMMA1 - 1) / (kd as i32);
                        for _ in 0..kd {
                            let y_d: [Poly; L] = core::array::from_fn(|_| {
                                Poly(core::array::from_fn(|_| slot_rng.random_range(-bound..=bound)))
                            });
                            let b_d: [Poly; L] = core::array::from_fn(|_| {
                                Poly(core::array::from_fn(|_| slot_rng.random_range(0..Q)))
                            });
                            let sh_y = share_poly_vec(
                                &y_d,
                                transcript.threshold,
                                transcript.num_parties,
                                &mut slot_rng,
                            );
                            let sh_b = share_poly_vec(
                                &b_d,
                                transcript.threshold,
                                transcript.num_parties,
                                &mut slot_rng,
                            );
                            for id in 1..=(transcript.num_parties as u32) {
                                for j in 0..L {
                                    y_shares_map.get_mut(&id).unwrap()[j] =
                                        y_shares_map[&id][j].add(&sh_y[&id][j]);
                                    y_blinds_map.get_mut(&id).unwrap()[j] =
                                        y_blinds_map[&id][j].add(&sh_b[&id][j]);
                                }
                            }
                        }
                    }
                    NonceSamplingMode::UniformFipsBaseline => {
                        let y_full: [Poly; L] = core::array::from_fn(|_| {
                            Poly(core::array::from_fn(|_| {
                                slot_rng.random_range(-(GAMMA1 - 1)..=GAMMA1)
                            }))
                        });
                        let b_full: [Poly; L] = core::array::from_fn(|_| {
                            Poly(core::array::from_fn(|_| slot_rng.random_range(0..Q)))
                        });
                        y_shares_map = share_poly_vec(
                            &y_full,
                            transcript.threshold,
                            transcript.num_parties,
                            &mut slot_rng,
                        );
                        y_blinds_map = share_poly_vec(
                            &b_full,
                            transcript.threshold,
                            transcript.num_parties,
                            &mut slot_rng,
                        );
                    }
                }

                // Compute `w = A * y (mod q)` using Pairwise-Canceling PRF Masks (revealing ONLY w)
                let mut w_poly = [Poly::ZERO; K];
                for &id in &commit_committee {
                    let lam = lambdas[&id];
                    let ay_i = mat_vec_mul(&transcript.a_hat, &y_shares_map[&id]);
                    let mask_i = replicas[&id].prf_book.zero_sum_mask_vec::<K>(
                        id,
                        &commit_committee,
                        b"presig-w-commit",
                        bundle_id,
                        slot_idx as u32,
                    );
                    for k_idx in 0..K {
                        let contrib = ay_i[k_idx].scale(lam).add(&mask_i[k_idx]);
                        w_poly[k_idx] = w_poly[k_idx].add(&contrib);
                    }
                }

                let w1_polys = high_bits_vec(&w_poly);
                let w1_bytes = w1_encode(&w1_polys);

                // Compute homomorphic commitments `C_{y, i}^{(b)} = A * y_i^{(b)} + B * blind_i^{(b)}`
                let mut y_comm_slot = BTreeMap::new();
                for id in 1..=(transcript.num_parties as u32) {
                    let c_a = mat_vec_mul(&transcript.a_hat, &y_shares_map[&id]);
                    let c_b = mat_vec_mul(&transcript.pedersen_b_hat, &y_blinds_map[&id]);
                    let comm: [Poly; K] = core::array::from_fn(|k_idx| c_a[k_idx].add(&c_b[k_idx]));
                    y_comm_slot.insert(id, comm);
                }

                (w1_bytes, w1_polys, y_shares_map, y_blinds_map, y_comm_slot)
            })
            .collect();

        let mut slots_w1_encoded = Vec::with_capacity(bundle_width);
        let mut slots_w1_polys = Vec::with_capacity(bundle_width);
        let mut y_commitments = Vec::with_capacity(bundle_width);
        let mut per_node_y: BTreeMap<NodeId, Vec<[Poly; L]>> = (1..=transcript.num_parties as u32)
            .map(|id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_b: BTreeMap<NodeId, Vec<[Poly; L]>> = (1..=transcript.num_parties as u32)
            .map(|id| (id, Vec::with_capacity(bundle_width)))
            .collect();

        for (w1_b, w1_p, y_map, b_map, y_comm) in slot_outputs {
            slots_w1_encoded.push(w1_b);
            slots_w1_polys.push(w1_p);
            y_commitments.push(y_comm);
            for id in 1..=(transcript.num_parties as u32) {
                per_node_y.get_mut(&id).unwrap().push(y_map[&id]);
                per_node_b.get_mut(&id).unwrap().push(b_map[&id]);
            }
        }

        self.available_public.push_back(PreSignatureBundlePublic {
            bundle_id,
            bundle_width,
            slots_w1_encoded,
            slots_w1_polys,
            y_commitments,
        });

        for id in 1..=(transcript.num_parties as u32) {
            self.replica_shares
                .get_mut(&id)
                .unwrap()
                .push_back(ReplicaNonceBundleShare {
                    bundle_id,
                    y_shares: per_node_y.remove(&id).unwrap(),
                    y_blinds: per_node_b.remove(&id).unwrap(),
                });
        }
    }

    /// Pops one matched `PreSignatureBundle` for Deterministic State Machine (`SignWithThresholdContext`) pairing.
    pub fn consume_bundle(
        &mut self,
    ) -> Option<(
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    )> {
        let pub_bundle = self.available_public.pop_front()?;
        let mut node_shares = BTreeMap::new();
        for (&id, queue) in &mut self.replica_shares {
            let sh = queue.pop_front().expect("replica stash synchronized");
            assert_eq!(sh.bundle_id, pub_bundle.bundle_id);
            node_shares.insert(id, sh);
        }
        Some((pub_bundle, node_shares))
    }
}
