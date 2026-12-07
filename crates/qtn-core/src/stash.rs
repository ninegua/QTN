//! `PqPreSignatureStash` & Parallel Nonce Bundles (`PreSignatureBundle`) — v0.3.0 Hardened.
//!
//! Critical security fixes over v0.2.1:
//! 1. **Never reveal raw `w = A * y (mod q)`**: Exposing full `w` allows instant 1-signature master
//!    key recovery via `A * z - w = c * (A * s_1) (mod q)` and NTT Gaussian elimination on the
//!    injective `6 x 5` matrix `A`. Only `w_1 = HighBits(w)` exits the offline MPC truncation helper
//!    (`mpc_extract_w1_only`), and `w` is immediately zeroized inside the boundary.
//! 2. **Exact FIPS 204 uniform masking `y` (`MpcUniformDealerSum`)**: Replaces the insecure v0.2.1
//!    `BoundedDealerSum` (Irwin-Hall sum where `f` colluding dealers narrowed `y_honest` to `1/5` of
//!    `GAMMA1`, leaking linear inequalities even on accepted signatures). `f + 1` dealers contribute
//!    uniform elements summed modulo `2 * GAMMA1` and lifted to `[-(GAMMA1 - 1), GAMMA1]`.
//! 3. **Full-rank `K = 6` blinding shares (`y_blinds: Vec<[Poly; K]>`)**: Eliminates left-kernel
//!    leakage on `y_commitments`.
//! 4. **Zeroization on drop** for secret nonce shares.

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::ring::{
    high_bits_vec, mat_vec_mul, mat_vec_mul_k, mod_q, w1_encode, Poly, GAMMA1, K, L, Q, W1_BYTES,
};
use crate::shamir::{share_poly_vec, NodeId};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroize;

/// Selects how masking polynomials `y^{(b)}` are sampled inside the offline Nonce MPC ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceSamplingMode {
    /// `>= f + 1` independent dealers each contribute uniform values in `0..(2 * GAMMA1)`,
    /// summed modulo `2 * GAMMA1` inside offline MPC and centered to `[-(GAMMA1 - 1), GAMMA1]`.
    /// Yields the EXACT FIPS 204 uniform distribution as long as at least 1 dealer is honest.
    MpcUniformDealerSum { num_dealers: usize },
    /// Single-dealer ideal uniform baseline (for local unit-test benchmarking only).
    UniformFipsBaseline,
}

/// Public reference to a pre-computed bundle of `B` parallel lattice commitments.
/// Contains ONLY `w_1 = HighBits(A * y)` — raw `w = A * y` is strictly prohibited from exiting MPC!
#[derive(Clone)]
pub struct PreSignatureBundlePublic {
    pub bundle_id: u64,
    pub bundle_width: usize,
    pub slots_w1_encoded: Vec<[u8; W1_BYTES]>,
    pub slots_w1_polys: Vec<[Poly; K]>,
    /// Perfectly-hiding full-rank `6 x 6` commitments `C_{y, i}^{(b)} = A * y_i^{(b)} + B * y_blind_i^{(b)}`.
    pub y_commitments: Vec<BTreeMap<NodeId, [Poly; K]>>,
}

/// Secret nonce share held locally by replica `node_id` for one `PreSignatureBundle`.
#[derive(Clone)]
pub struct ReplicaNonceBundleShare {
    pub bundle_id: u64,
    pub y_shares: Vec<[Poly; L]>,
    pub y_blinds: Vec<[Poly; K]>,
}

impl Drop for ReplicaNonceBundleShare {
    fn drop(&mut self) {
        for slot in &mut self.y_shares {
            for p in slot {
                p.zeroize();
            }
        }
        for slot in &mut self.y_blinds {
            for p in slot {
                p.zeroize();
            }
        }
    }
}

/// Ideal-functionality MPC truncation boundary: computes `w_1 = HighBits(A * y)` and wipes raw `w`.
/// In a multi-host deployment, this MUST be executed via oblivious MPC rounding (e.g., garbled
/// circuits or replicated-secret-sharing bit-decomposition), NEVER by opening raw `w = A * y`!
fn mpc_extract_w1_only(
    transcript: &PqKeyTranscript,
    y_master: &[Poly; L],
) -> ([u8; W1_BYTES], [Poly; K]) {
    let mut w_secret = mat_vec_mul(&transcript.a_hat, y_master);
    let w1_polys = high_bits_vec(&w_secret);
    let w1_bytes = w1_encode(&w1_polys);
    for p in &mut w_secret {
        p.zeroize();
    }
    (w1_bytes, w1_polys)
}

/// Replicated state stash of pre-signature nonce bundles.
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

    pub fn next_bundle_id(&self) -> u64 {
        self.next_bundle_id
    }

    pub fn set_next_bundle_id(&mut self, next_id: u64) {
        self.next_bundle_id = self.next_bundle_id.max(next_id);
    }

    /// Generates a single `(PreSignatureBundlePublic, per-node secret shares)` pair with an
    /// explicit monotonically increasing `bundle_id` — enables automatic pool replenishment
    /// without ever holding replica secret signing shares inside the coordinator/gateway!
    pub fn generate_bundle_with_id<R: Rng>(
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> (
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    ) {
        let mut tmp = Self::new(transcript.num_parties);
        tmp.next_bundle_id = bundle_id;
        let empty = BTreeMap::new();
        tmp.replenish_bundle(transcript, &empty, bundle_width, mode, rng);
        tmp.consume_bundle().expect("freshly generated bundle")
    }

    /// Generates one `PreSignatureBundle` of width `bundle_width` in parallel across slots using `rayon`.
    /// Only `w_1^{(b)} = HighBits(A * y^{(b)})` leaves the offline MPC boundary; raw `y` and `w` are wiped.
    pub fn replenish_bundle<R: Rng>(
        &mut self,
        transcript: &PqKeyTranscript,
        _replicas: &BTreeMap<NodeId, ReplicaState>,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) {
        let bundle_id = self.next_bundle_id;
        self.next_bundle_id += 1;

        let min_dealers = (transcript.num_parties - transcript.threshold) + 1;
        let slot_seeds: Vec<[u8; 32]> = (0..bundle_width)
            .map(|_| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            })
            .collect();

        let slot_outputs: Vec<(
            [u8; W1_BYTES],
            [Poly; K],
            BTreeMap<NodeId, [Poly; L]>,
            BTreeMap<NodeId, [Poly; K]>,
            BTreeMap<NodeId, [Poly; K]>,
        )> = slot_seeds
            .into_par_iter()
            .map(|mut seed| {
                let mut slot_rng = ChaCha20Rng::from_seed(seed);
                seed.zeroize();

                let range_size = (2 * GAMMA1) as u32; // exact size of [-(GAMMA1 - 1), GAMMA1]
                let mut y_master = [Poly::ZERO; L];
                let mut b_master = [Poly::ZERO; K];

                match mode {
                    NonceSamplingMode::MpcUniformDealerSum { num_dealers } => {
                        let kd = num_dealers.max(min_dealers).max(2);
                        let mut y_acc = [[0u32; 256]; L];
                        for _ in 0..kd {
                            for j in 0..L {
                                for c in &mut y_acc[j] {
                                    let contrib = slot_rng.random_range(0..range_size);
                                    *c = (*c + contrib) % range_size;
                                }
                            }
                            for k_idx in 0..K {
                                let b_d =
                                    Poly(core::array::from_fn(|_| slot_rng.random_range(0..Q)));
                                b_master[k_idx] = b_master[k_idx].add(&b_d);
                            }
                        }
                        for j in 0..L {
                            y_master[j] = Poly(core::array::from_fn(|n| {
                                let centered = (y_acc[j][n] as i64) - ((GAMMA1 - 1) as i64);
                                mod_q(centered)
                            }));
                            y_acc[j].zeroize();
                        }
                    }
                    NonceSamplingMode::UniformFipsBaseline => {
                        y_master = core::array::from_fn(|_| {
                            Poly(core::array::from_fn(|_| {
                                mod_q(slot_rng.random_range(-(GAMMA1 - 1)..=GAMMA1) as i64)
                            }))
                        });
                        b_master = core::array::from_fn(|_| {
                            Poly(core::array::from_fn(|_| slot_rng.random_range(0..Q)))
                        });
                    }
                }

                // Extract ONLY `w_1 = HighBits(A * y)` inside MPC; wipe raw `w` immediately.
                let (w1_bytes, w1_polys) = mpc_extract_w1_only(transcript, &y_master);

                let y_shares_map = share_poly_vec(
                    &y_master,
                    transcript.threshold,
                    transcript.num_parties,
                    &mut slot_rng,
                );
                let y_blinds_map = share_poly_vec(
                    &b_master,
                    transcript.threshold,
                    transcript.num_parties,
                    &mut slot_rng,
                );

                for p in &mut y_master {
                    p.zeroize();
                }
                for p in &mut b_master {
                    p.zeroize();
                }

                // Perfectly-hiding full-rank `6 x 6` commitments `C_{y, i}^{(b)} = A * y_i + B * b_i`.
                let mut y_comm_slot = BTreeMap::new();
                for id in 1..=(transcript.num_parties as u32) {
                    let c_a = mat_vec_mul(&transcript.a_hat, &y_shares_map[&id]);
                    let c_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &y_blinds_map[&id]);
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
        let mut per_node_b: BTreeMap<NodeId, Vec<[Poly; K]>> = (1..=transcript.num_parties as u32)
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

    /// Pops one matched `PreSignatureBundle` for post-finality signing.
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
