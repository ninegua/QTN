#!/usr/bin/env python3
"""
Independent External Verification Suite using OpenSSL 4.1+ (via PyCA cryptography 50.0+)
Verifies RFC 9881 ML-DSA-65 OIDs, ASN.1 parameter absence, pure serverAuth EKU isolation,
CA/B BR §7.1 >= 64-bit serial entropy, <= 100-day leaf validity (Chrome March 2027 cap),
full RFC 5280 TLS Server X.509v3 Chain Path Validation, X.509v2 CRL Verification,
and Embedded QuantumTrust Network Sparse Merkle CT Extension extraction.
"""
import datetime
import os
import struct

import cryptography
from cryptography import x509
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import PolicyBuilder, Store

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERTS_OUT_DIR = os.path.join(REPO_ROOT, "certs_out")
OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
OID_QTN_SMT_EXT = x509.ObjectIdentifier("1.3.6.1.4.1.56555.1.1")


def main():
    print("==========================================================================================")
    print(f" Independent External X.509v3 + CRL Validator (v0.5.0) | cryptography {cryptography.__version__}")
    print(f" Underlying Crypto Backend                             | {backend.openssl_version_text()}")
    print("==========================================================================================\n")

    root = x509.load_pem_x509_certificate(open(os.path.join(CERTS_OUT_DIR, "root_ca.pem"), "rb").read())
    ica = x509.load_pem_x509_certificate(open(os.path.join(CERTS_OUT_DIR, "ica_apac.pem"), "rb").read())
    leaf_active = x509.load_pem_x509_certificate(open(os.path.join(CERTS_OUT_DIR, "leaf_dmsg.pem"), "rb").read())
    leaf_revoked = x509.load_pem_x509_certificate(open(os.path.join(CERTS_OUT_DIR, "leaf_revoked.pem"), "rb").read())
    crl = x509.load_pem_x509_crl(open(os.path.join(CERTS_OUT_DIR, "ica_apac.crl.pem"), "rb").read())

    # 1. Verify RFC 9881 AlgorithmIdentifier OID & Mandatory Absent Parameters
    for label, cert in [("Root CA", root), ("APAC ICA", ica), ("Leaf (mail.dmsg.net)", leaf_active)]:
        assert cert.signature_algorithm_oid.dotted_string == OID_ML_DSA_65, f"{label} bad OID"
        assert cert.signature_algorithm_parameters is None, f"{label} RFC 9881 parameters MUST be absent"
        assert cert.serial_number.bit_length() >= 64, f"{label} serial < 64 bits (CA/B BR §7.1)"
        pk_type = type(cert.public_key()).__name__
        print(
            f"[RFC 9881 Check] {label:<22} | OID={cert.signature_algorithm_oid.dotted_string} "
            f"| params=ABSENT | serialBits={cert.serial_number.bit_length()} | KeyType={pk_type}"
        )

    # 1b. Verify Chrome Root Program EKU Isolation (pure id-kp-serverAuth), <= 100-day lifetime, AIA & CDP
    eku = list(leaf_active.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    assert eku == [ExtendedKeyUsageOID.SERVER_AUTH], f"Expected pure serverAuth EKU, got {eku}"
    lifetime = leaf_active.not_valid_after_utc - leaf_active.not_valid_before_utc
    # Inclusive validity period (CA/B BR §1.6.1): notAfter - notBefore + 1 s.
    assert lifetime.total_seconds() + 1 <= 100 * 86_400, f"Leaf validity {lifetime.days}d exceeds Chrome 2027 100-day cap"
    cdp = leaf_active.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    cdp_uris = [gn.value for dp in cdp for gn in dp.full_name]
    aia = leaf_active.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    aia_uris = [ad.access_location.value for ad in aia]
    assert len(cdp_uris) >= 1 and len(aia_uris) >= 1, "Missing CDP/AIA extensions on leaf cert"
    print(f"[Chrome Policy]  Leaf EKU=pure serverAuth | Validity={lifetime.days} days (<= 100d OK)")
    print(f"[RFC 5280 Exts]  CDP={cdp_uris[0]} | AIA={aia_uris[0]}")

    # 2. Direct Cryptographic Signature Checks via OpenSSL 4.1+
    root.verify_directly_issued_by(root)
    ica.verify_directly_issued_by(root)
    leaf_active.verify_directly_issued_by(ica)
    leaf_revoked.verify_directly_issued_by(ica)
    print("\n[OpenSSL 4.1+ Signature Checks]   Root->Root, Root->ICA, ICA->Leafs : ALL PASSED")

    # 3. Full RFC 5280 TLS Server Certificate Chain Path Validation against REAL current UTC clock!
    validation_time = datetime.datetime.now(datetime.timezone.utc)
    store = Store([root])
    for dns_target in ["mail.dmsg.net", "pki.quantumtrust.network"]:
        verifier = (
            PolicyBuilder()
            .store(store)
            .time(validation_time)
            .build_server_verifier(x509.DNSName(dns_target))
        )
        chain = verifier.verify(leaf_active, [ica])
        chain_cns = " -> ".join(
            c.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value for c in chain
        )
        print(f"[RFC 5280 TLS Path Validation]    DNS={dns_target:<24} | Verified Chain: {chain_cns}")

    # 4. Extract & Inspect Embedded Sparse Merkle CT Proof Extension
    smt_ext = leaf_active.extensions.get_extension_for_oid(OID_QTN_SMT_EXT)
    der_inner = smt_ext.value.value
    assert der_inner[0] == 0x04, "Expected ASN.1 OCTET STRING inside extension value"
    if der_inner[1] < 0x80:
        raw_proof = der_inner[2:]
    elif der_inner[1] == 0x81:
        raw_proof = der_inner[3:]
    elif der_inner[1] == 0x82:
        raw_proof = der_inner[4:]
    else:
        raise AssertionError("Unexpected ASN.1 length form")
    assert raw_proof[:4] == b"QTCT", "Invalid QTCT magic"
    blk_height = struct.unpack(">Q", raw_proof[4:12])[0]
    state_root_hex = raw_proof[12:44].hex()
    smt_key_hex = raw_proof[44:76].hex()
    sib_count = struct.unpack(">H", raw_proof[108:110])[0]
    print(
        f"\n[Embedded X.509 SMT-CT Proof]     OID={OID_QTN_SMT_EXT.dotted_string} | Block=#{blk_height} "
        f"| NonEmptySiblings={sib_count} ({len(raw_proof)} B demo; ~748 B @ 1M certs)"
    )
    print(f"  Committed State Root : {state_root_hex}")
    print(f"  Certificate Leaf Key : {smt_key_hex}")

    # 5. Verify Threshold-Signed X.509v2 CRL & Revocation Status Lookup
    assert crl.signature_algorithm_oid.dotted_string == OID_ML_DSA_65
    assert crl.is_signature_valid(ica.public_key()), "OpenSSL CRL ML-DSA-65 signature check failed!"
    rev_entry_check = crl.get_revoked_certificate_by_serial_number(leaf_revoked.serial_number)
    active_entry_check = crl.get_revoked_certificate_by_serial_number(leaf_active.serial_number)
    assert rev_entry_check is not None, "Revoked cert serial missing from CRL!"
    assert active_entry_check is None, "Active cert falsely listed in CRL!"
    reason = rev_entry_check.extensions.get_extension_for_class(x509.CRLReason).value.reason
    print(
        f"\n[OpenSSL 4.1+ X.509v2 CRL]        Signature=VALID | `edge-old.dmsg.net` "
        f"REVOKED ({reason.name}) | `mail.dmsg.net` ACTIVE"
    )
    print("==========================================================================================")
    print(" ALL INDEPENDENT OPENSSL + RFC 9881 + RFC 5280 + CHROME POLICY CHECKS SUCCEEDED!")
    print("==========================================================================================")


if __name__ == "__main__":
    main()
