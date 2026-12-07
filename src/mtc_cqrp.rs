//! Chrome Quantum-resistant Root Program (CQRP) & IETF PLANTS Merkle Tree Certificates (MTC)
//! Research Prototype Engine for QuantumTrust Network (`quantumtrust.network`) — v0.3.0 Hardened.
//!
//! ## Security & Spec Alignment Fixes (v0.3.0)
//! 1. **Unforgeable `<= 100-day` Validity Enforcement**: `expires_at_height` is now committed inside
//!    `CtCertRecord::leaf_hash()`, AND `verify_for_chrome_cqrs` enforces **BOTH**
//!    `1 <= expires_at_height - logged_at_height <= CHROME_2027_MAX_VALIDITY_BLOCKS` **AND**
//!    `tree_head.finalized_block_height <= expires_at_height` (rejecting expired certificates!).
//! 2. **Origin & Key Binding**: Checks `tree_head.origin == expected_origin` and
//!    `proof.key == cert_smt_key(issuer_ski, serial_bytes)`.
//! 3. **Independent Mirror / FIPS 140-3 L3 HSM `t-of-n` Cosignatures (`IndependentMirrorCosignature`)**:
//!    Supports Chrome CQRP's mandatory independent third-party mirror cosigning and allows Root A
//!    (public WebPKI compliance track) to operate immediately on off-the-shelf FIPS 140-3 L3 HSMs
//!    using standard `ML-DSA-65` without waiting for custom threshold HSM firmware.
//! 4. **Honest HSM Attestation Reporting**: Defaults `hsm_attestation_mode` to
//!    `"software-prototype-unattested"` (`fips_140_3_l3_hsm_attested = false`) unless hardware
//!    attestation is explicitly supplied.
//!
//! > **IETF PLANTS Wire Format Note**: Production Chrome CQRP submission requires replacing this
//! > Sparse Merkle `QTCT` / JSON prototype format with the exact IETF PLANTS append-only dense
//! > Merkle tree landmark format and TLS `TrustAnchorIdentifier` wire encoding.

use crate::pki_chain::ThresholdCaCommittee;
use crate::ring::{PK_BYTES, SIG_BYTES};
use crate::shamir::NodeId;
use crate::signer::{aggregate_bundle_and_finalize, replica_create_sig_share_bundle};
use crate::smt_ct::{
    cert_smt_key, CertLifecycleStatus, CompressedSmtProof, CtCertRecord, Hash256,
    SparseMerklePkiTree,
};
use crate::stash::NonceSamplingMode;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use rand::Rng;
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::{BTreeMap, BTreeSet};

pub const MTC_CANONICAL_ORIGIN: &str = "quantumtrust.network/mtc/g1";
pub const MTC_TREE_HEAD_SIGNING_CTX: &[u8] = b"quantumtrust.network/cqrp-mtc-tree-head-v3";
pub const MTC_COSIGN_CTX: &[u8] = b"quantumtrust.network/cqrp-mtc-mirror-cosig-v3";

/// Maximum public TLS leaf certificate lifetime starting March 15, 2027 (`100 days` = `4,320,000` 2s blocks).
pub const CHROME_2027_MAX_VALIDITY_BLOCKS: u64 = 100 * 86_400 / 2;
/// Standard 90-day leaf validity (`3,888,000` 2s blocks).
pub const DEFAULT_LEAF_VALIDITY_BLOCKS: u64 = 90 * 86_400 / 2;
/// Chrome CQRP short-lived 7-day leaf validity (`302,400` 2s blocks).
pub const CHROME_CQRP_SHORTLIVED_BLOCKS: u64 = 7 * 86_400 / 2;
/// Short-lived CQRP / IETF PLANTS recommended profile (`7 days` = `302,400` 2s blocks).
pub const CQRP_SHORT_LIVED_VALIDITY_BLOCKS: u64 = 7 * 86_400 / 2;

/// Independent third-party Transparency Log Mirror or FIPS 140-3 L3 HSM cosignature over a tree head.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct IndependentMirrorCosignature {
    #[cbor(key = 1)]
    pub witness_id: String,
    #[cbor(key = 2)]
    pub signature_hex: String,
}

/// MTC Window Tree Head signed by the `11-of-16` Root Committee and optionally co-signed by
/// independent transparency log mirrors / off-the-shelf FIPS 140-3 L3 HSM witnesses (`t-of-n`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedMtcTreeHead {
    #[cbor(key = 1)]
    pub origin: String,
    #[cbor(key = 2)]
    pub window_id: u64,
    #[cbor(key = 3)]
    pub finalized_block_height: u64,
    #[cbor(key = 4)]
    pub active_cert_count: usize,
    #[cbor(key = 5)]
    pub smt_root_hex: String,
    /// `false` in local software prototype runs; only `true` when backed by verified HSM quotes.
    #[cbor(key = 6)]
    pub fips_140_3_l3_hsm_attested: bool,
    #[cbor(key = 7)]
    pub hsm_attestation_mode: String,
    #[cbor(key = 8)]
    pub threshold_mldsa65_sig_hex: String,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirror_cosignatures: Vec<IndependentMirrorCosignature>,
}

impl SignedMtcTreeHead {
    pub fn canonical_tbs_bytes(
        origin: &str,
        window_id: u64,
        finalized_block_height: u64,
        active_cert_count: usize,
        smt_root: &Hash256,
        fips_140_3_l3_hsm_attested: bool,
        hsm_attestation_mode: &str,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(b"QTN-CQRP-MTC-TH-V3|");
        buf.extend_from_slice(&(origin.len() as u32).to_be_bytes());
        buf.extend_from_slice(origin.as_bytes());
        buf.extend_from_slice(&window_id.to_be_bytes());
        buf.extend_from_slice(&finalized_block_height.to_be_bytes());
        buf.extend_from_slice(&(active_cert_count as u64).to_be_bytes());
        buf.extend_from_slice(smt_root);
        buf.push(if fips_140_3_l3_hsm_attested { 1 } else { 0 });
        buf.extend_from_slice(&(hsm_attestation_mode.len() as u32).to_be_bytes());
        buf.extend_from_slice(hsm_attestation_mode.as_bytes());
        buf
    }

    /// Encodes the tree head in compact deterministic RFC 8949 canonical CBOR (`cbor2`)
    /// using integer keys and raw binary `bstr` root/signature fields.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, String> {
        let repr = crate::stable_codec::SignedMtcTreeHeadRepr::try_from_domain(self)?;
        cbor2::to_canonical_vec(&repr).map_err(|e| e.to_string())
    }

    /// Decodes a `SignedMtcTreeHead` from compact RFC 8949 CBOR bytes.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, String> {
        let repr: crate::stable_codec::SignedMtcTreeHeadRepr =
            cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
        Ok(repr.into_domain())
    }

    pub fn tbs_bytes(&self) -> Result<(Hash256, Vec<u8>), String> {
        let root_vec = hex::decode(&self.smt_root_hex).map_err(|e| e.to_string())?;
        let smt_root: Hash256 = root_vec
            .try_into()
            .map_err(|_| "invalid 32-byte smt_root_hex".to_string())?;
        let tbs = Self::canonical_tbs_bytes(
            &self.origin,
            self.window_id,
            self.finalized_block_height,
            self.active_cert_count,
            &smt_root,
            self.fips_140_3_l3_hsm_attested,
            &self.hsm_attestation_mode,
        );
        Ok((smt_root, tbs))
    }

    /// Appends an independent standard FIPS 204 `ML-DSA-65` cosignature (HSM / Mirror Witness).
    pub fn add_mirror_cosignature(
        &mut self,
        witness_id: &str,
        witness_sk: &ml_dsa_65::PrivateKey,
    ) -> Result<(), String> {
        let (_, tbs) = self.tbs_bytes()?;
        let sig = witness_sk
            .try_sign(&tbs, MTC_COSIGN_CTX)
            .map_err(|_| "mirror cosignature signing failed".to_string())?;
        self.mirror_cosignatures.push(IndependentMirrorCosignature {
            witness_id: witness_id.to_string(),
            signature_hex: hex::encode(sig),
        });
        Ok(())
    }

    pub fn verify_signature(
        &self,
        root_pk_bytes: &[u8; PK_BYTES],
        expected_origin: &str,
        require_hsm_attestation: bool,
    ) -> Result<Hash256, String> {
        if self.origin != expected_origin {
            return Err(format!(
                "CQRP_ORIGIN_MISMATCH: expected '{}', got '{}'",
                expected_origin, self.origin
            ));
        }
        if require_hsm_attestation && !self.fips_140_3_l3_hsm_attested {
            return Err("CQRP_POLICY_REJECTED: HSM quorum attestation required".into());
        }
        let (smt_root, tbs) = self.tbs_bytes()?;
        let sig_vec = hex::decode(&self.threshold_mldsa65_sig_hex).map_err(|e| e.to_string())?;
        let sig_arr: [u8; SIG_BYTES] = sig_vec
            .try_into()
            .map_err(|_| "invalid 3309-byte ML-DSA-65 signature".to_string())?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*root_pk_bytes)
            .map_err(|_| "invalid FIPS 204 ML-DSA-65 root public key".to_string())?;
        if !pk.verify(&tbs, &sig_arr, MTC_TREE_HEAD_SIGNING_CTX) {
            return Err("CQRP_MTC_INVALID_TREE_HEAD_SIGNATURE".into());
        }
        Ok(smt_root)
    }

    /// Verifies that at least `min_required` distinct trusted independent witnesses co-signed this head.
    pub fn verify_mirror_cosignatures(
        &self,
        trusted_witness_pks: &BTreeMap<String, [u8; PK_BYTES]>,
        min_required: usize,
    ) -> Result<usize, String> {
        let (_, tbs) = self.tbs_bytes()?;
        let mut verified = BTreeSet::new();
        for cosig in &self.mirror_cosignatures {
            let Some(pk_bytes) = trusted_witness_pks.get(&cosig.witness_id) else {
                continue;
            };
            let Ok(sig_vec) = hex::decode(&cosig.signature_hex) else {
                continue;
            };
            let Ok(sig_arr): Result<[u8; SIG_BYTES], _> = sig_vec.try_into() else {
                continue;
            };
            let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes) else {
                continue;
            };
            if pk.verify(&tbs, &sig_arr, MTC_COSIGN_CTX) {
                verified.insert(cosig.witness_id.clone());
            }
        }
        if verified.len() < min_required {
            return Err(format!(
                "CQRP_INSUFFICIENT_COSIGNATURES: verified {}/{} independent mirrors",
                verified.len(),
                min_required
            ));
        }
        Ok(verified.len())
    }
}

/// Issues a threshold-signed `SignedMtcTreeHead` using the `11-of-16` Root CA Quorum.
/// Marks `fips_140_3_l3_hsm_attested = false` honestly in local software prototype mode.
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
    let origin = MTC_CANONICAL_ORIGIN.to_string();
    let hsm_mode = "software-prototype-unattested".to_string();
    let tbs = SignedMtcTreeHead::canonical_tbs_bytes(
        &origin,
        window_id,
        finalized_block_height,
        active_cert_count,
        &smt_ct.root(),
        false,
        &hsm_mode,
    );

    let min_dealers = (root_committee.transcript.num_parties - root_committee.transcript.threshold) + 1;
    let sig_bytes = loop {
        if root_committee.stash.is_empty() {
            root_committee.stash.replenish_bundle(
                &root_committee.transcript,
                &root_committee.replicas,
                18,
                NonceSamplingMode::MpcUniformDealerSum {
                    num_dealers: min_dealers,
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
            None,
            Some(&root_committee.replicas),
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
        fips_140_3_l3_hsm_attested: false,
        hsm_attestation_mode: hsm_mode,
        threshold_mldsa65_sig_hex: hex::encode(sig_bytes),
        mirror_cosignatures: Vec::new(),
    }
}

/// TLS 1.3 Server Certificate Inclusion Bundle verified against a cached `SignedMtcTreeHead`.
/// Proof size is `110 B` header + `32 B * non_empty_siblings` (`~748 B` at 1M active certs).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcTlsHandshakeBundle {
    #[cbor(key = 1)]
    pub tree_head_window_id: u64,
    #[cbor(key = 2)]
    pub issuer_ski_hex: String,
    #[cbor(key = 3)]
    pub serial_hex: String,
    #[cbor(key = 4)]
    pub subject_dn: String,
    #[cbor(key = 5)]
    pub spki_sha256_hex: String,
    #[cbor(key = 6)]
    pub logged_at_height: u64,
    #[cbor(key = 7)]
    pub updated_at_height: u64,
    #[cbor(key = 8)]
    pub expires_at_height: u64,
    #[cbor(key = 9)]
    pub compact_smt_proof_bytes: ByteBuf,
}

impl MtcTlsHandshakeBundle {
    /// Encodes this handshake inclusion bundle as compact deterministic RFC 8949 canonical CBOR (`cbor2`)
    /// using integer keys and raw binary `bstr` fields.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, String> {
        let repr = crate::stable_codec::MtcTlsHandshakeBundleRepr::try_from_domain(self)?;
        cbor2::to_canonical_vec(&repr).map_err(|e| format!("CBOR encode MTC bundle: {}", e))
    }

    /// Decodes an `MtcTlsHandshakeBundle` from compact RFC 8949 CBOR (`cbor2`).
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, String> {
        let repr: crate::stable_codec::MtcTlsHandshakeBundleRepr =
            cbor2::from_slice(bytes).map_err(|e| format!("CBOR decode MTC bundle: {}", e))?;
        Ok(repr.into_domain())
    }

    /// Browser-side MTC verification against a cached `SignedMtcTreeHead`.
    /// Enforces origin, root signature, unforgeable Merkle-committed expiry, <= 100-day cap,
    /// active (non-expired) block height, and exact `cert_smt_key(issuer_ski, serial)` match.
    pub fn verify_for_chrome_cqrs(
        &self,
        trusted_root_pk: &[u8; PK_BYTES],
        tree_head: &SignedMtcTreeHead,
        empty_hashes: &[Hash256; 257],
    ) -> Result<(), String> {
        if self.tree_head_window_id != tree_head.window_id {
            return Err("MTC_WINDOW_MISMATCH".into());
        }
        if self.expires_at_height <= self.logged_at_height {
            return Err("CHROME_2027_INVALID_VALIDITY_RANGE".into());
        }
        let lifetime_blocks = self.expires_at_height - self.logged_at_height;
        if lifetime_blocks > CHROME_2027_MAX_VALIDITY_BLOCKS {
            return Err("CHROME_2027_VALIDITY_EXCEEDED: max TLS lifetime is 100 days".into());
        }
        if tree_head.finalized_block_height > self.expires_at_height {
            return Err(format!(
                "MTC_CERTIFICATE_EXPIRED: head height {} > expires_at_height {}",
                tree_head.finalized_block_height, self.expires_at_height
            ));
        }

        // 1. Verify Root CA's ML-DSA-65 signature & canonical origin
        let verified_root =
            tree_head.verify_signature(trusted_root_pk, MTC_CANONICAL_ORIGIN, false)?;

        // 2. Decode issuer SKI, serial, SPKI hash and verify key derivation
        let ski_vec = hex::decode(&self.issuer_ski_hex).map_err(|e| e.to_string())?;
        let issuer_ski: [u8; 20] = ski_vec
            .try_into()
            .map_err(|_| "invalid 20-byte issuer_ski_hex".to_string())?;
        let serial_bytes = hex::decode(&self.serial_hex).map_err(|e| e.to_string())?;
        let spki_vec = hex::decode(&self.spki_sha256_hex).map_err(|e| e.to_string())?;
        let spki_sha256: Hash256 = spki_vec
            .try_into()
            .map_err(|_| "invalid spki_sha256_hex".to_string())?;

        let expected_key = cert_smt_key(&issuer_ski, &serial_bytes);
        let expected_record = CtCertRecord {
            serial_bytes: ByteBuf::from(serial_bytes),
            subject_dn: self.subject_dn.clone(),
            spki_sha256: ByteArray::new(spki_sha256),
            logged_at_height: self.logged_at_height,
            updated_at_height: self.updated_at_height,
            expires_at_height: self.expires_at_height,
            status: CertLifecycleStatus::Active,
        };

        let proof = CompressedSmtProof::from_bytes(&self.compact_smt_proof_bytes)
            .map_err(|e| format!("invalid MTC proof encoding: {}", e))?;
        if proof.key != expected_key {
            return Err("MTC_PROOF_KEY_MISMATCH".into());
        }
        if proof.state_root != verified_root {
            return Err("MTC_PROOF_ROOT_MISMATCH".into());
        }
        if !proof.verify(Some(&expected_record), empty_hashes) {
            return Err("MTC_MERKLE_INCLUSION_VERIFICATION_FAILED".into());
        }
        Ok(())
    }
}
