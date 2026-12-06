//! End-to-End QuantumTrust Network PKI Blockchain State Machine:
//! Connects Decentralized ACME (`dACME`) BFT Quorum Validation + 256-Bit Sparse Merkle CT Tree
//! + Threshold `ML-DSA-65` (`11-of-16` Root CA & `9-of-13` Intermediate CA) with `ctx = b""` per RFC 9881.

use crate::dkg::{run_distributed_keygen, PqKeyTranscript, ReplicaState};
use crate::ring::{PK_BYTES, SIG_BYTES};
use crate::shamir::NodeId;
use crate::signer::{aggregate_bundle_and_finalize, replica_create_sig_share_bundle};
use crate::smt_ct::{
    cert_smt_key, CertLifecycleStatus, CompressedSmtProof, CtCertRecord, Hash256,
    SparseMerklePkiTree,
};
use crate::stash::{NonceSamplingMode, PqPreSignatureStash};
use crate::x509::{
    assemble_x509_certificate_der, assemble_x509_crl_der, build_tbs_certificate_der,
    build_tbs_crl_der, compute_ski_20, encode_spki_ml_dsa_65, CertProfile, DistinguishedName,
    RevokedEntry, TbsCertParams,
};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Multi-replica `dACME` domain validation attestation (modeled on `dfinity/ic` HTTPS Outcalls consensus).
#[derive(Clone, Debug)]
pub struct DAcmeReplicaAttestation {
    pub validator_id: NodeId,
    pub domain: String,
    pub caa_authorized: bool,
    pub challenge_verified: bool,
    pub spki_sha256: Hash256,
}

#[derive(Clone, Debug)]
pub struct PkiBlockHeader {
    pub height: u64,
    pub smt_ct_state_root: Hash256,
    pub active_certs: usize,
    pub revoked_certs: usize,
}

#[derive(Clone, Debug)]
pub struct IssuedPkiCertificate {
    pub serial_be: Vec<u8>,
    pub subject_dn: String,
    pub cert_der: Vec<u8>,
    pub smt_key: Hash256,
    pub smt_proof: CompressedSmtProof,
    pub winning_bundle_slot: usize,
}

pub struct ThresholdCaCommittee {
    pub name: String,
    pub transcript: PqKeyTranscript,
    pub replicas: BTreeMap<NodeId, ReplicaState>,
    pub stash: PqPreSignatureStash,
    pub dn: DistinguishedName,
    pub ski: [u8; 20],
}

impl ThresholdCaCommittee {
    pub fn bootstrap<R: Rng>(
        name: &str,
        threshold: usize,
        num_parties: usize,
        dn: DistinguishedName,
        rng: &mut R,
    ) -> Self {
        let (transcript, replicas) = run_distributed_keygen(name, threshold, num_parties, rng);
        let ski = compute_ski_20(&transcript.pk_bytes);
        let stash = PqPreSignatureStash::new(num_parties);
        Self {
            name: name.to_string(),
            transcript,
            replicas,
            stash,
            dn,
            ski,
        }
    }

    /// Executes a threshold `ML-DSA-65` signature over `tbs_der` with RFC 9881 mandatory `ctx = b""`!
    pub fn threshold_sign_x509_tbs<R: Rng>(
        &mut self,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        rng: &mut R,
    ) -> ([u8; SIG_BYTES], usize) {
        let b_f = (self.transcript.num_parties - self.transcript.threshold) + 1;
        loop {
            if self.stash.is_empty() {
                self.stash.replenish_bundle(
                    &self.transcript,
                    &self.replicas,
                    18,
                    NonceSamplingMode::BoundedDealerSum {
                        num_dealers: b_f.max(4),
                    },
                    rng,
                );
            }
            let (pub_b, nonces_b) = self.stash.consume_bundle().unwrap();
            let shares: Vec<_> = signer_set
                .iter()
                .map(|&id| {
                    replica_create_sig_share_bundle(
                        &self.transcript,
                        &self.replicas[&id],
                        &pub_b,
                        &nonces_b[&id],
                        signer_set,
                        tbs_der,
                        b"", // RFC 9881 Section 3: X.509 ML-DSA context MUST be empty octet string!
                    )
                })
                .collect();

            if let Ok(done) = aggregate_bundle_and_finalize(
                &self.transcript,
                &pub_b,
                signer_set,
                &shares,
                Some(&self.replicas),
                Some(&nonces_b),
                tbs_der,
                b"",
            ) {
                return (done.signature, done.winning_slot);
            }
        }
    }
}

pub struct QuantumTrustPkiBlockchain {
    pub height: u64,
    pub smt_ct: SparseMerklePkiTree,
    pub blocks: Vec<PkiBlockHeader>,
    pub root_ca: ThresholdCaCommittee,
    pub ica_apac: ThresholdCaCommittee,
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
}

impl QuantumTrustPkiBlockchain {
    /// Genesis ceremony:
    /// - Block #1: `11-of-16` Threshold Root CA self-signs Root X.509v3 Certificate & logs in Sparse Merkle CT.
    /// - Block #2: `11-of-16` Threshold Root CA signs `9-of-13` APAC Intermediate CA X.509v3 Certificate & logs in CT.
    pub fn genesis<R: Rng>(rng: &mut R) -> Self {
        let mut smt_ct = SparseMerklePkiTree::new();
        let mut blocks = Vec::new();

        let root_dn = DistinguishedName {
            country: "SG".to_string(),
            organization: "QuantumTrust Authority".to_string(),
            common_name: "QuantumTrust Root G1".to_string(),
        };
        let ica_dn = DistinguishedName {
            country: "SG".to_string(),
            organization: "QuantumTrust Authority".to_string(),
            common_name: "QuantumTrust Issuing CA G1".to_string(),
        };

        let mut root_ca = ThresholdCaCommittee::bootstrap("root-ca-g1", 11, 16, root_dn, rng);
        let ica_apac = ThresholdCaCommittee::bootstrap("ica-apac-g1", 9, 13, ica_dn, rng);

        // --- Block #1: Root CA Genesis Certificate ---
        let root_serial = vec![0x01, 0x00, 0x00, 0x01];
        let root_spki_hash: Hash256 = Sha256::digest(encode_spki_ml_dsa_65(&root_ca.transcript.pk_bytes)).into();
        let root_smt_key = cert_smt_key(&root_ca.ski, &root_serial);
        let root_rec = CtCertRecord {
            serial_bytes: root_serial.clone(),
            subject_dn: root_ca.dn.display_dn(),
            spki_sha256: root_spki_hash,
            logged_at_height: 1,
            updated_at_height: 1,
            status: CertLifecycleStatus::Active,
        };
        let root_state_1 = smt_ct.upsert_record(root_smt_key, root_rec, 1);
        let root_proof = smt_ct.generate_proof(&root_smt_key);
        blocks.push(PkiBlockHeader {
            height: 1,
            smt_ct_state_root: root_state_1,
            active_certs: 1,
            revoked_certs: 0,
        });

        let root_tbs = build_tbs_certificate_der(&TbsCertParams {
            serial_be: root_serial,
            issuer: root_ca.dn.clone(),
            subject: root_ca.dn.clone(),
            not_before_utc: "261201000000Z".to_string(),
            not_after_utc: "361201000000Z".to_string(),
            subject_pk: root_ca.transcript.pk_bytes,
            issuer_ski: root_ca.ski,
            profile: CertProfile::RootCa { path_len: 1 },
            dns_sans: vec![],
            email_sans: vec![],
            smt_ct_proof_bytes: Some(root_proof.to_bytes()),
        });
        let root_quorum: Vec<NodeId> = (1..=11).collect();
        let (root_sig, _) = root_ca.threshold_sign_x509_tbs(&root_quorum, &root_tbs, rng);
        let root_cert_der = assemble_x509_certificate_der(&root_tbs, &root_sig);

        // --- Block #2: Root CA Threshold-Signs Intermediate CA Certificate ---
        let ica_serial = vec![0x01, 0x00, 0x01, 0x01];
        let ica_spki_hash: Hash256 = Sha256::digest(encode_spki_ml_dsa_65(&ica_apac.transcript.pk_bytes)).into();
        let ica_smt_key = cert_smt_key(&root_ca.ski, &ica_serial);
        let ica_rec = CtCertRecord {
            serial_bytes: ica_serial.clone(),
            subject_dn: ica_apac.dn.display_dn(),
            spki_sha256: ica_spki_hash,
            logged_at_height: 2,
            updated_at_height: 2,
            status: CertLifecycleStatus::Active,
        };
        let root_state_2 = smt_ct.upsert_record(ica_smt_key, ica_rec, 2);
        let ica_proof = smt_ct.generate_proof(&ica_smt_key);
        blocks.push(PkiBlockHeader {
            height: 2,
            smt_ct_state_root: root_state_2,
            active_certs: 2,
            revoked_certs: 0,
        });

        let ica_tbs = build_tbs_certificate_der(&TbsCertParams {
            serial_be: ica_serial,
            issuer: root_ca.dn.clone(),
            subject: ica_apac.dn.clone(),
            not_before_utc: "261201000000Z".to_string(),
            not_after_utc: "311201000000Z".to_string(),
            subject_pk: ica_apac.transcript.pk_bytes,
            issuer_ski: root_ca.ski,
            profile: CertProfile::IntermediateCa { path_len: 0 },
            dns_sans: vec![],
            email_sans: vec![],
            smt_ct_proof_bytes: Some(ica_proof.to_bytes()),
        });
        let (ica_sig, _) = root_ca.threshold_sign_x509_tbs(&root_quorum, &ica_tbs, rng);
        let ica_cert_der = assemble_x509_certificate_der(&ica_tbs, &ica_sig);

        Self {
            height: 2,
            smt_ct,
            blocks,
            root_ca,
            ica_apac,
            root_cert_der,
            ica_cert_der,
        }
    }

    /// Issues an End-Entity X.509v3 `ML-DSA-65` Certificate ONLY if a `>= 9-of-13` BFT quorum of
    /// `dACME` domain/CAA attestations matches the applicant's SPKI digest!
    #[allow(clippy::too_many_arguments)]
    pub fn issue_end_entity_cert<R: Rng>(
        &mut self,
        serial_be: Vec<u8>,
        subject_dn: DistinguishedName,
        subject_pk: [u8; PK_BYTES],
        dns_sans: Vec<String>,
        email_sans: Vec<String>,
        dacme_attestations: &[DAcmeReplicaAttestation],
        rng: &mut R,
    ) -> Result<IssuedPkiCertificate, &'static str> {
        let spki_der = encode_spki_ml_dsa_65(&subject_pk);
        let spki_sha256: Hash256 = Sha256::digest(&spki_der).into();

        // 1. Verify BFT `dACME` quorum (`>= 9` distinct validators verified CAA + HTTP-01/DNS-01 for primary domain)
        let primary_domain = dns_sans.first().ok_or("at least 1 DNS SAN required")?;
        let valid_validators: std::collections::BTreeSet<NodeId> = dacme_attestations
            .iter()
            .filter(|att| {
                att.domain == *primary_domain
                    && att.caa_authorized
                    && att.challenge_verified
                    && att.spki_sha256 == spki_sha256
            })
            .map(|att| att.validator_id)
            .collect();

        if valid_validators.len() < self.ica_apac.transcript.threshold {
            return Err("insufficient dACME BFT validator attestations to unlock threshold signing");
        }

        // 2. Commit Precertificate Record to Sparse Merkle CT State Tree at height `h + 1`
        self.height += 1;
        let smt_key = cert_smt_key(&self.ica_apac.ski, &serial_be);
        let rec = CtCertRecord {
            serial_bytes: serial_be.clone(),
            subject_dn: subject_dn.display_dn(),
            spki_sha256,
            logged_at_height: self.height,
            updated_at_height: self.height,
            status: CertLifecycleStatus::Active,
        };
        let state_root = self.smt_ct.upsert_record(smt_key, rec, self.height);
        let smt_proof = self.smt_ct.generate_proof(&smt_key);

        let active = self
            .smt_ct
            .records
            .values()
            .filter(|r| r.status == CertLifecycleStatus::Active)
            .count();
        let revoked = self.smt_ct.records.len() - active;
        self.blocks.push(PkiBlockHeader {
            height: self.height,
            smt_ct_state_root: state_root,
            active_certs: active,
            revoked_certs: revoked,
        });

        // 3. Build Final X.509v3 TBSCertificate embedding the Sparse Merkle CT Inclusion Proof
        let tbs_der = build_tbs_certificate_der(&TbsCertParams {
            serial_be: serial_be.clone(),
            issuer: self.ica_apac.dn.clone(),
            subject: subject_dn.clone(),
            not_before_utc: "261205000000Z".to_string(),
            not_after_utc: "271205000000Z".to_string(),
            subject_pk,
            issuer_ski: self.ica_apac.ski,
            profile: CertProfile::EndEntityTlsAndEmail,
            dns_sans,
            email_sans,
            smt_ct_proof_bytes: Some(smt_proof.to_bytes()),
        });

        // 4. Execute Single-Round `9-of-13` Threshold `ML-DSA-65` Signature (`ctx = b""`)
        let signer_set: Vec<NodeId> = valid_validators
            .into_iter()
            .take(self.ica_apac.transcript.threshold)
            .collect();
        let (sig, winning_slot) = self
            .ica_apac
            .threshold_sign_x509_tbs(&signer_set, &tbs_der, rng);
        let cert_der = assemble_x509_certificate_der(&tbs_der, &sig);

        Ok(IssuedPkiCertificate {
            serial_be,
            subject_dn: subject_dn.display_dn(),
            cert_der,
            smt_key,
            smt_proof,
            winning_bundle_slot: winning_slot,
        })
    }

    /// Revokes a certificate on-chain in the Sparse Merkle State Tree AND threshold-signs an
    /// RFC 5280 + RFC 9881 X.509v2 `ML-DSA-65` CRL for legacy verifiers!
    pub fn revoke_and_issue_crl<R: Rng>(
        &mut self,
        serial_be: &[u8],
        reason_code: u8,
        revocation_utc: &str,
        rng: &mut R,
    ) -> Result<(CompressedSmtProof, Vec<u8>), &'static str> {
        self.height += 1;
        let smt_key = cert_smt_key(&self.ica_apac.ski, serial_be);
        let state_root = self
            .smt_ct
            .revoke_certificate(&smt_key, reason_code, self.height)?;
        let rev_proof = self.smt_ct.generate_proof(&smt_key);

        let active = self
            .smt_ct
            .records
            .values()
            .filter(|r| r.status == CertLifecycleStatus::Active)
            .count();
        let revoked_count = self.smt_ct.records.len() - active;
        self.blocks.push(PkiBlockHeader {
            height: self.height,
            smt_ct_state_root: state_root,
            active_certs: active,
            revoked_certs: revoked_count,
        });

        let mut revoked_entries = Vec::new();
        for rec in self.smt_ct.records.values() {
            if let CertLifecycleStatus::Revoked { reason_code: rc } = rec.status {
                revoked_entries.push(RevokedEntry {
                    serial_be: rec.serial_bytes.clone(),
                    revocation_utc: revocation_utc.to_string(),
                    reason_code: rc,
                });
            }
        }

        let tbs_crl = build_tbs_crl_der(
            &self.ica_apac.dn,
            &self.ica_apac.ski,
            revocation_utc,
            "261213000000Z",
            self.height,
            &revoked_entries,
        );
        let signer_set: Vec<NodeId> = (1..=self.ica_apac.transcript.threshold as u32).collect();
        let (crl_sig, _) = self
            .ica_apac
            .threshold_sign_x509_tbs(&signer_set, &tbs_crl, rng);
        let crl_der = assemble_x509_crl_der(&tbs_crl, &crl_sig);

        Ok((rev_proof, crl_der))
    }
}
