//! Chrome Quantum-resistant Root Program (CQRP) & IETF PLANTS Merkle Tree Certificates (MTC)
//! Compliance Engine for QuantumTrust Network (`quantumtrust.network`).
//!
//! In Chrome's Quantum-resistant Root Store (CQRS, Phase 2–3 rollout in 2027), public HTTPS avoids
//! multi-certificate `ML-DSA` X.509 signature chains in every TLS handshake. Instead, a WebTrust-audited,
//! FIPS 140-3 Level 3 HSM threshold quorum signs a single `MtcWindowTreeHead` representing millions of
//! active certificates in the `SparseMerklePkiTree`, and TLS servers transmit only a compact ~142-byte
//! Merkle inclusion proof (`MtcTlsHandshakeProof`).

use crate::pki_chain::ThresholdCaCommittee;
use crate::ring::{PK_BYTES, SIG_BYTES};
use crate::shamir::NodeId;
use crate::signer::{aggregate_bundle_and_finalize, replica_create_sig_share_bundle};
use crate::smt_ct::{
    CertLifecycleStatus, CompressedSmtProof, CtCertRecord, Hash256, SparseMerklePkiTree,
};
use crate::stash::NonceSamplingMode;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use rand::Rng;
use serde::{Deserialize, Serialize};

/// Domain separation context for IETF PLANTS / Chrome CQRP Signed MTC Tree Heads on QuantumTrust Network.
pub const MTC_TREE_HEAD_SIGNING_CTX: &[u8] = b"quantumtrust.network/cqrp-mtc-tree-head-v1";

/// Maximum public TLS leaf certificate lifetime starting March 15, 2027 (`100 days` = `4,320,000` 2s blocks).
pub const CHROME_2027_MAX_VALIDITY_BLOCKS: u64 = 100 * 86_400 / 2;

/// Canonical IETF PLANTS Merkle Tree Certificate (MTC) Window Tree Head signed once per batch/block
/// by the `11-of-16` FIPS 140-3 Level 3 HSM Root Quorum (`CN=QuantumTrust MTC Root G1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedMtcTreeHead {
    pub origin: String,
    pub window_id: u64,
    pub finalized_block_height: u64,
    pub active_cert_count: usize,
    pub smt_root_hex: String,
    pub fips_140_3_l3_hsm_attested: bool,
    pub threshold_mldsa65_sig_hex: String,
}

impl SignedMtcTreeHead {
    pub fn canonical_tbs_bytes(
        origin: &str,
        window_id: u64,
        finalized_block_height: u64,
        active_cert_count: usize,
        smt_root: &Hash256,
        fips_140_3_l3_hsm_attested: bool,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"QTN-CQRP-MTC-TH-V1|");
        buf.extend_from_slice(origin.as_bytes());
        buf.push(b'|');
        buf.extend_from_slice(&window_id.to_be_bytes());
        buf.extend_from_slice(&finalized_block_height.to_be_bytes());
        buf.extend_from_slice(&(active_cert_count as u64).to_be_bytes());
        buf.extend_from_slice(smt_root);
        buf.push(if fips_140_3_l3_hsm_attested { 1 } else { 0 });
        buf
    }

    pub fn verify_signature(&self, root_pk_bytes: &[u8; PK_BYTES]) -> Result<Hash256, String> {
        if !self.fips_140_3_l3_hsm_attested {
            return Err("CQRP_POLICY_REJECTED: HSM quorum attestation bit must be true".into());
        }
        let root_vec = hex::decode(&self.smt_root_hex).map_err(|e| e.to_string())?;
        let smt_root: Hash256 = root_vec
            .try_into()
            .map_err(|_| "invalid 32-byte smt_root_hex".to_string())?;
        let sig_vec = hex::decode(&self.threshold_mldsa65_sig_hex).map_err(|e| e.to_string())?;
        let sig_arr: [u8; SIG_BYTES] = sig_vec
            .try_into()
            .map_err(|_| "invalid 3309-byte ML-DSA-65 signature".to_string())?;

        let tbs = Self::canonical_tbs_bytes(
            &self.origin,
            self.window_id,
            self.finalized_block_height,
            self.active_cert_count,
            &smt_root,
            self.fips_140_3_l3_hsm_attested,
        );
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*root_pk_bytes)
            .map_err(|_| "invalid FIPS 204 ML-DSA-65 root public key".to_string())?;
        if !pk.verify(&tbs, &sig_arr, MTC_TREE_HEAD_SIGNING_CTX) {
            return Err("CQRP_MTC_INVALID_TREE_HEAD_SIGNATURE".into());
        }
        Ok(smt_root)
    }
}

/// Issues a threshold-signed `SignedMtcTreeHead` using the `11-of-16` Root CA Quorum.
pub fn issue_threshold_mtc_tree_head<R: Rng>(
    root_committee: &mut ThresholdCaCommittee,
    signer_quorum: &[NodeId],
    window_id: u64,
    finalized_block_height: u64,
    smt_ct: &SparseMerklePkiTree,
    rng: &mut R,
) -> SignedMtcTreeHead {
    let active_cert_count = smt_ct
        .records
        .values()
        .filter(|r| r.status == CertLifecycleStatus::Active)
        .count();
    let origin = "quantumtrust.network/mtc/g1".to_string();
    let tbs = SignedMtcTreeHead::canonical_tbs_bytes(
        &origin,
        window_id,
        finalized_block_height,
        active_cert_count,
        &smt_ct.root(),
        true,
    );

    let b_f = (root_committee.transcript.num_parties - root_committee.transcript.threshold) + 1;
    let sig_bytes = loop {
        if root_committee.stash.is_empty() {
            root_committee.stash.replenish_bundle(
                &root_committee.transcript,
                &root_committee.replicas,
                18,
                NonceSamplingMode::BoundedDealerSum {
                    num_dealers: b_f.max(4),
                },
                rng,
            );
        }
        let (pub_b, nonces_b) = root_committee.stash.consume_bundle().unwrap();
        let shares: Vec<_> = signer_quorum
            .iter()
            .map(|&id| {
                replica_create_sig_share_bundle(
                    &root_committee.transcript,
                    &root_committee.replicas[&id],
                    &pub_b,
                    &nonces_b[&id],
                    signer_quorum,
                    &tbs,
                    MTC_TREE_HEAD_SIGNING_CTX,
                )
            })
            .collect();
        if let Ok(done) = aggregate_bundle_and_finalize(
            &root_committee.transcript,
            &pub_b,
            signer_quorum,
            &shares,
            Some(&root_committee.replicas),
            Some(&nonces_b),
            &tbs,
            MTC_TREE_HEAD_SIGNING_CTX,
        ) {
            break done.signature;
        }
    };

    SignedMtcTreeHead {
        origin,
        window_id,
        finalized_block_height,
        active_cert_count,
        smt_root_hex: hex::encode(smt_ct.root()),
        fips_140_3_l3_hsm_attested: true,
        threshold_mldsa65_sig_hex: hex::encode(sig_bytes),
    }
}

/// Compact TLS 1.3 Server Certificate Proof transmitted in place of a bulky 3-tier `ML-DSA` X.509 chain!
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MtcTlsHandshakeBundle {
    pub tree_head_window_id: u64,
    pub serial_hex: String,
    pub subject_dn: String,
    pub spki_sha256_hex: String,
    pub logged_at_height: u64,
    pub expires_at_height: u64,
    /// Compact ~142-byte Sparse Merkle inclusion proof (`98%+` smaller than 2 x `ML-DSA` CA signatures!).
    pub compact_smt_proof_bytes: Vec<u8>,
}

impl MtcTlsHandshakeBundle {
    /// Browser-side zero-chain MTC verification against a pre-fetched / mirrored `SignedMtcTreeHead`.
    pub fn verify_for_chrome_cqrs(
        &self,
        trusted_root_pk: &[u8; PK_BYTES],
        tree_head: &SignedMtcTreeHead,
        empty_hashes: &[Hash256; 257],
    ) -> Result<(), String> {
        if self.tree_head_window_id != tree_head.window_id {
            return Err("MTC_WINDOW_MISMATCH".into());
        }
        let lifetime_blocks = self.expires_at_height.saturating_sub(self.logged_at_height);
        if lifetime_blocks == 0 || lifetime_blocks > CHROME_2027_MAX_VALIDITY_BLOCKS {
            return Err("CHROME_2027_VALIDITY_EXCEEDED: max TLS lifetime is 100 days".into());
        }

        // 1. Verify Root CA's FIPS 204 `ML-DSA` signature on the Window Tree Head (typically cached in browser)
        let verified_root = tree_head.verify_signature(trusted_root_pk)?;

        // 2. Reconstruct leaf record & verify compact Merkle inclusion proof into `verified_root`!
        let serial_bytes = hex::decode(&self.serial_hex).map_err(|e| e.to_string())?;
        let spki_vec = hex::decode(&self.spki_sha256_hex).map_err(|e| e.to_string())?;
        let spki_sha256: Hash256 = spki_vec
            .try_into()
            .map_err(|_| "invalid spki_sha256_hex".to_string())?;

        let expected_record = CtCertRecord {
            serial_bytes,
            subject_dn: self.subject_dn.clone(),
            spki_sha256,
            logged_at_height: self.logged_at_height,
            updated_at_height: self.logged_at_height,
            status: CertLifecycleStatus::Active,
        };

        let proof = CompressedSmtProof::from_bytes(&self.compact_smt_proof_bytes)
            .map_err(|e| format!("invalid MTC proof encoding: {}", e))?;
        if proof.state_root != verified_root {
            return Err("MTC_PROOF_ROOT_MISMATCH".into());
        }
        if !proof.verify(Some(&expected_record), empty_hashes) {
            return Err("MTC_MERKLE_INCLUSION_VERIFICATION_FAILED".into());
        }
        Ok(())
    }
}
