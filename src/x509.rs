//! Pure-Rust Deterministic ASN.1 DER / PEM X.509v3 Certificate & X.509v2 CRL Encoder
//! Strictly compliant with IETF RFC 5280 and IETF RFC 9881 (`id-ml-dsa-65` OID `2.16.840.1.101.3.4.3.18`,
//! `AlgorithmIdentifier.parameters` MUST BE ABSENT, raw 1,952-byte SPKI BIT STRING, `ctx = b""`).

use crate::ring::{PK_BYTES, SIG_BYTES};
use sha2::{Digest, Sha256};

/// NIST CSOR OID for pure `id-ml-dsa-65`: `2.16.840.1.101.3.4.3.18` (RFC 9881)
pub const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

// Standard X.500 AttributeType OIDs
pub const OID_COUNTRY_NAME: &[u8] = &[0x55, 0x04, 0x06]; // 2.5.4.6
pub const OID_ORG_NAME: &[u8] = &[0x55, 0x04, 0x0A]; // 2.5.4.10
pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3

// Standard RFC 5280 X.509v3 Extension OIDs
pub const OID_EXT_SKI: &[u8] = &[0x55, 0x1D, 0x0E]; // 2.5.29.14 SubjectKeyIdentifier
pub const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15 KeyUsage
pub const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17 SubjectAltName
pub const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19 BasicConstraints
pub const OID_EXT_CRL_REASON: &[u8] = &[0x55, 0x1D, 0x15]; // 2.5.29.21 CRLReason
pub const OID_EXT_AKI: &[u8] = &[0x55, 0x1D, 0x23]; // 2.5.29.35 AuthorityKeyIdentifier
pub const OID_EXT_EKU: &[u8] = &[0x55, 0x1D, 0x25]; // 2.5.29.37 ExtendedKeyUsage

// Standard EKU Purpose OIDs
pub const OID_KP_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub const OID_KP_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
pub const OID_KP_EMAIL_PROTECTION: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04];

/// Private Enterprise OID `1.3.6.1.4.1.56555.1.1` carrying the QuantumTrust Network Blockchain
/// Compressed Sparse Merkle CT Inclusion Proof inside issued X.509v3 certificates.
pub const OID_EXT_QTN_SMT_PROOF: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xB9, 0x6B, 0x01, 0x01];

pub fn der_encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    }
}

pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    der_encode_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

pub fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x30, &body)
}

pub fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x31, &body)
}

pub fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

pub fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xFF } else { 0x00 }])
}

pub fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

pub fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

pub fn der_printable_string(s: &str) -> Vec<u8> {
    der_tlv(0x13, s.as_bytes())
}

pub fn der_utc_time(yy_mm_dd_hh_mm_ss_z: &str) -> Vec<u8> {
    der_tlv(0x17, yy_mm_dd_hh_mm_ss_z.as_bytes())
}

pub fn der_generalized_time(yyyy_mm_dd_hh_mm_ss_z: &str) -> Vec<u8> {
    der_tlv(0x18, yyyy_mm_dd_hh_mm_ss_z.as_bytes())
}

/// Encodes a non-negative integer in minimal big-endian signed two's-complement DER form.
pub fn der_uint_bytes(be_bytes: &[u8]) -> Vec<u8> {
    let first_nonzero = be_bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(be_bytes.len());
    let trimmed = if first_nonzero == be_bytes.len() {
        &[0u8][..]
    } else {
        &be_bytes[first_nonzero..]
    };
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

pub fn der_uint_u64(val: u64) -> Vec<u8> {
    der_uint_bytes(&val.to_be_bytes())
}

pub fn der_bit_string(raw_bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + raw_bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(raw_bytes);
    der_tlv(0x03, &body)
}

/// RFC 9881 Section 2: `AlgorithmIdentifier` for `id-ml-dsa-65` MUST omit `parameters`.
/// Exact hex: `30 0B 06 09 60 86 48 01 65 03 04 03 12`.
pub fn alg_id_ml_dsa_65() -> Vec<u8> {
    der_seq(&[der_oid(OID_ML_DSA_65)])
}

/// RFC 9881 Section 4: `SubjectPublicKeyInfo` carrying raw 1,952-byte `ML-DSA-65` public key (`1,974 B` total).
pub fn encode_spki_ml_dsa_65(pk_bytes: &[u8; PK_BYTES]) -> Vec<u8> {
    der_seq(&[alg_id_ml_dsa_65(), der_bit_string(pk_bytes, 0)])
}

/// Computes RFC 7093 Method 1 Subject Key Identifier: leftmost 160 bits (20 bytes) of SHA-256(subjectPublicKey).
pub fn compute_ski_20(pk_bytes: &[u8; PK_BYTES]) -> [u8; 20] {
    let digest = Sha256::digest(pk_bytes);
    digest[..20].try_into().unwrap()
}

#[derive(Clone, Debug)]
pub struct DistinguishedName {
    pub country: String,
    pub organization: String,
    pub common_name: String,
}

impl DistinguishedName {
    pub fn to_der(&self) -> Vec<u8> {
        let c_rdn = der_set(&[der_seq(&[
            der_oid(OID_COUNTRY_NAME),
            der_printable_string(&self.country),
        ])]);
        let o_rdn = der_set(&[der_seq(&[
            der_oid(OID_ORG_NAME),
            der_utf8_string(&self.organization),
        ])]);
        let cn_rdn = der_set(&[der_seq(&[
            der_oid(OID_COMMON_NAME),
            der_utf8_string(&self.common_name),
        ])]);
        der_seq(&[c_rdn, o_rdn, cn_rdn])
    }

    pub fn display_dn(&self) -> String {
        format!(
            "C={}, O={}, CN={}",
            self.country, self.organization, self.common_name
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub enum CertProfile {
    RootCa { path_len: u8 },
    IntermediateCa { path_len: u8 },
    EndEntityTlsAndEmail,
}

#[derive(Clone, Debug)]
pub struct TbsCertParams {
    pub serial_be: Vec<u8>,
    pub issuer: DistinguishedName,
    pub subject: DistinguishedName,
    /// UTCTime `"261206000000Z"` for years < 2050 per RFC 5280 Section 4.1.2.5.1!
    pub not_before_utc: String,
    pub not_after_utc: String,
    pub subject_pk: [u8; PK_BYTES],
    pub issuer_ski: [u8; 20],
    pub profile: CertProfile,
    pub dns_sans: Vec<String>,
    pub email_sans: Vec<String>,
    pub smt_ct_proof_bytes: Option<Vec<u8>>,
}

fn encode_x509_ext(oid: &[u8], critical: bool, extn_value_der: &[u8]) -> Vec<u8> {
    if critical {
        der_seq(&[
            der_oid(oid),
            der_bool(true),
            der_octet_string(extn_value_der),
        ])
    } else {
        der_seq(&[der_oid(oid), der_octet_string(extn_value_der)])
    }
}

/// Encodes KeyUsage BIT STRING per RFC 5280 Section 4.2.1.3:
/// bit 0 (0x80) = digitalSignature, bit 5 (0x04) = keyCertSign, bit 6 (0x02) = cRLSign.
fn encode_key_usage_ca() -> Vec<u8> {
    // Bits 5 & 6 set => byte `0x06`, trailing unused bits = 1
    der_bit_string(&[0x06], 1)
}

fn encode_key_usage_leaf() -> Vec<u8> {
    // Bit 0 (digitalSignature) set => byte `0x80`, trailing unused bits = 7
    der_bit_string(&[0x80], 7)
}

/// Builds deterministic ASN.1 DER `TBSCertificate` ready for threshold `ML-DSA-65` signing (`ctx = b""`).
pub fn build_tbs_certificate_der(params: &TbsCertParams) -> Vec<u8> {
    // version [0] EXPLICIT INTEGER v3(2)
    let version = der_tlv(0xA0, &der_uint_u64(2));
    let serial = der_uint_bytes(&params.serial_be);
    let sig_alg = alg_id_ml_dsa_65();
    let issuer = params.issuer.to_der();
    let validity = der_seq(&[
        der_utc_time(&params.not_before_utc),
        der_utc_time(&params.not_after_utc),
    ]);
    let subject = params.subject.to_der();
    let spki = encode_spki_ml_dsa_65(&params.subject_pk);

    let subject_ski = compute_ski_20(&params.subject_pk);
    let mut exts = Vec::new();

    // 1. BasicConstraints (critical)
    let bc_val = match params.profile {
        CertProfile::RootCa { path_len } | CertProfile::IntermediateCa { path_len } => {
            der_seq(&[der_bool(true), der_uint_u64(path_len as u64)])
        }
        CertProfile::EndEntityTlsAndEmail => der_seq(&[]), // cA defaults to FALSE in DER!
    };
    exts.push(encode_x509_ext(OID_EXT_BASIC_CONSTRAINTS, true, &bc_val));

    // 2. KeyUsage (critical)
    let ku_val = match params.profile {
        CertProfile::RootCa { .. } | CertProfile::IntermediateCa { .. } => encode_key_usage_ca(),
        CertProfile::EndEntityTlsAndEmail => encode_key_usage_leaf(),
    };
    exts.push(encode_x509_ext(OID_EXT_KEY_USAGE, true, &ku_val));

    // 3. SubjectKeyIdentifier (non-critical)
    exts.push(encode_x509_ext(
        OID_EXT_SKI,
        false,
        &der_octet_string(&subject_ski),
    ));

    // 4. AuthorityKeyIdentifier (non-critical: SEQUENCE { [0] IMPLICIT KeyIdentifier })
    let aki_key_id = der_tlv(0x80, &params.issuer_ski);
    exts.push(encode_x509_ext(
        OID_EXT_AKI,
        false,
        &der_seq(&[aki_key_id]),
    ));

    // 5. Leaf-specific EKU & SubjectAltName
    if matches!(params.profile, CertProfile::EndEntityTlsAndEmail) {
        let eku_val = der_seq(&[
            der_oid(OID_KP_SERVER_AUTH),
            der_oid(OID_KP_CLIENT_AUTH),
            der_oid(OID_KP_EMAIL_PROTECTION),
        ]);
        exts.push(encode_x509_ext(OID_EXT_EKU, false, &eku_val));

        let mut general_names = Vec::new();
        for dns in &params.dns_sans {
            // dNSName [2] IMPLICIT IA5String
            general_names.push(der_tlv(0x82, dns.as_bytes()));
        }
        for email in &params.email_sans {
            // rfc822Name [1] IMPLICIT IA5String
            general_names.push(der_tlv(0x81, email.as_bytes()));
        }
        if !general_names.is_empty() {
            exts.push(encode_x509_ext(
                OID_EXT_SAN,
                false,
                &der_seq(&general_names),
            ));
        }
    }

    // 6. Embedded QuantumTrust Network Blockchain Sparse Merkle CT Inclusion Proof (`1.3.6.1.4.1.56555.1.1`)
    if let Some(ref proof_bytes) = params.smt_ct_proof_bytes {
        exts.push(encode_x509_ext(
            OID_EXT_QTN_SMT_PROOF,
            false,
            &der_octet_string(proof_bytes),
        ));
    }

    // extensions [3] EXPLICIT Extensions
    let exts_wrapper = der_tlv(0xA3, &der_seq(&exts));

    der_seq(&[
        version,
        serial,
        sig_alg,
        issuer,
        validity,
        subject,
        spki,
        exts_wrapper,
    ])
}

/// Wraps `TBSCertificate` DER + 3,309-byte threshold `ML-DSA-65` signature into final X.509v3 `Certificate` DER.
pub fn assemble_x509_certificate_der(tbs_der: &[u8], signature: &[u8; SIG_BYTES]) -> Vec<u8> {
    der_seq(&[
        tbs_der.to_vec(),
        alg_id_ml_dsa_65(),
        der_bit_string(signature, 0),
    ])
}

#[derive(Clone, Debug)]
pub struct RevokedEntry {
    pub serial_be: Vec<u8>,
    pub revocation_utc: String,
    pub reason_code: u8,
}

/// Builds RFC 5280 X.509v2 `TBSCertList` DER for threshold `ML-DSA-65` CRL signing.
pub fn build_tbs_crl_der(
    issuer: &DistinguishedName,
    issuer_ski: &[u8; 20],
    this_update_utc: &str,
    next_update_utc: &str,
    crl_number: u64,
    revoked: &[RevokedEntry],
) -> Vec<u8> {
    let version = der_uint_u64(1); // v2(1)
    let sig_alg = alg_id_ml_dsa_65();
    let issuer_der = issuer.to_der();
    let this_upd = der_utc_time(this_update_utc);
    let next_upd = der_utc_time(next_update_utc);

    let mut revoked_seqs = Vec::with_capacity(revoked.len());
    for entry in revoked {
        // CRLReason ENUMERATED (tag 0x0A)
        let reason_enum = der_tlv(0x0A, &[entry.reason_code]);
        let entry_exts = der_seq(&[encode_x509_ext(OID_EXT_CRL_REASON, false, &reason_enum)]);
        revoked_seqs.push(der_seq(&[
            der_uint_bytes(&entry.serial_be),
            der_utc_time(&entry.revocation_utc),
            entry_exts,
        ]));
    }

    // CRL Extensions [0] EXPLICIT: AuthorityKeyIdentifier + CRLNumber (2.5.29.20)
    let aki_ext = encode_x509_ext(
        OID_EXT_AKI,
        false,
        &der_seq(&[der_tlv(0x80, issuer_ski)]),
    );
    let crl_num_ext = encode_x509_ext(&[0x55, 0x1D, 0x14], false, &der_uint_u64(crl_number));
    let crl_exts = der_tlv(0xA0, &der_seq(&[aki_ext, crl_num_ext]));

    let mut items = vec![version, sig_alg, issuer_der, this_upd, next_upd];
    if !revoked_seqs.is_empty() {
        items.push(der_seq(&revoked_seqs));
    }
    items.push(crl_exts);
    der_seq(&items)
}

pub fn assemble_x509_crl_der(tbs_crl_der: &[u8], signature: &[u8; SIG_BYTES]) -> Vec<u8> {
    der_seq(&[
        tbs_crl_der.to_vec(),
        alg_id_ml_dsa_65(),
        der_bit_string(signature, 0),
    ])
}

/// RFC 7468 PEM encoder (64-char base64 lines, zero external crate needed).
pub fn to_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity((der.len() + 2) / 3 * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 63) as usize] as char);
        b64.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            b64.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            b64.push('=');
        }
        if chunk.len() > 2 {
            b64.push(TABLE[(n & 63) as usize] as char);
        } else {
            b64.push('=');
        }
    }

    let mut pem = String::new();
    pem.push_str(&format!("-----BEGIN {}-----\n", label));
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(core::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {}-----\n", label));
    pem
}
