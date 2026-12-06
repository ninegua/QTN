#!/usr/bin/env python3
"""
End-to-End Live Networked RFC 8555 ACME v2 + 13-Node Authenticated CBOR/COSE P2P Test Suite (v0.3.0)
Includes positive issuance/revocation checks plus negative security regression tests:
- Unauthenticated /pki/vetkd/derive & /pki/iccsa/register rejected (400/403)
- Replay-Nonce anti-replay defense (badNonce)
- SSRF arbitrary http01Port override rejected (403)
- Rogue CSR DNS SAN & unverified email SAN injection rejected (403)
- Cross-account order/cert read & cross-account revocation rejected (403)
- Forged self-signed certificate revocation rejected (403)
"""
import base64
import datetime
import hashlib
import http.server
import json
import os
import socketserver
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import PolicyBuilder, Store

ACME_PORT = 18880
HTTP01_PORT = 18881
BASE_URL = f"http://127.0.0.1:{ACME_PORT}"
UA = "QuantumTrust-ACME-E2E/0.3.0"

CHALLENGE_STORE = {}


class ChallengeHttpHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        prefix = "/.well-known/acme-challenge/"
        if self.path.startswith(prefix):
            tok = self.path[len(prefix):]
            if tok in CHALLENGE_STORE:
                body = CHALLENGE_STORE[tok].encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        pass


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def extract_raw_mldsa65_pk(pk: mldsa.MLDSA65PublicKey) -> bytes:
    spki = pk.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert len(spki) == 1974 and spki[:22] == bytes.fromhex(
        "308207b2300b0609608648016503040312038207a100"
    )
    return spki[22:]


def make_pq_jwk(pk: mldsa.MLDSA65PublicKey) -> dict:
    return {
        "alg": "ML-DSA-65",
        "kty": "AKP",
        "pub": b64u(extract_raw_mldsa65_pk(pk)),
    }


def jwk_thumbprint(jwk: dict) -> str:
    canonical = json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return b64u(hashlib.sha256(canonical).digest())


def http_req(method: str, url: str, body: bytes = None, content_type: str = None):
    headers = {"User-Agent": UA}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def sign_jws(
    sk: mldsa.MLDSA65PrivateKey,
    url: str,
    nonce: str,
    payload_obj,
    kid: str = None,
    jwk: dict = None,
) -> bytes:
    prot = {"alg": "ML-DSA-65", "nonce": nonce, "url": url}
    if kid:
        prot["kid"] = kid
    else:
        prot["jwk"] = jwk
    prot_b64 = b64u(json.dumps(prot, separators=(",", ":")).encode("utf-8"))
    pay_b64 = "" if payload_obj is None else b64u(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{prot_b64}.{pay_b64}".encode("ascii")
    sig = sk.sign(signing_input)
    return json.dumps(
        {"protected": prot_b64, "payload": pay_b64, "signature": b64u(sig)}
    ).encode("utf-8")


def build_mldsa65_csr_der(
    sk: mldsa.MLDSA65PrivateKey,
    cn: str,
    dns_list: list[str],
    emails: list[str] = None,
) -> bytes:
    sans = [x509.DNSName(d) for d in dns_list]
    if emails:
        sans.extend(x509.RFC822Name(e) for e in emails)
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "SG"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "dMsg Cloud Production"),
                    x509.NameAttribute(NameOID.COMMON_NAME, cn),
                ]
            )
        )
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
    )
    return builder.sign(sk, None).public_bytes(serialization.Encoding.DER)


def get_header_ci(headers: dict, key: str) -> str:
    for k, v in headers.items():
        if k.lower() == key.lower():
            return v
    return None


def main():
    print("==========================================================================================")
    print(" Live E2E Test v0.3.0: RFC 8555 ACME v2 <-> 13-Node COSE_Sign1 CBOR P2P Cluster")
    print(f" Client Crypto Engine: {backend.openssl_version_text()}")
    print("==========================================================================================\n")

    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(("127.0.0.1", HTTP01_PORT), ChallengeHttpHandler)
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()

    server_proc = subprocess.Popen(
        ["./target/release/qtn-core", "--serve", str(ACME_PORT), str(HTTP01_PORT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        directory = None
        for _ in range(80):
            try:
                st, _, body = http_req("GET", f"{BASE_URL}/acme/directory")
                if st == 200:
                    directory = json.loads(body)
                    break
            except Exception:
                time.sleep(0.2)
        assert directory is not None, "ACME server failed to start in time"
        assert "renewalInfo" in directory, "RFC 9773 ARI endpoint missing"
        assert directory["meta"]["caaIdentities"] == ["quantumtrust.network"]
        print(f"[1. ACME Directory + ARI]        version={directory['meta']['version']}")

        # 1b. MTC Signed Tree Head + honest unattested mode + 2 mirror cosignatures
        st_mtc, _, mtc_raw = http_req("GET", directory["meta"]["cqrpMtcTreeHead"])
        assert st_mtc == 200
        mtc_obj = json.loads(mtc_raw)
        sth = mtc_obj["signedTreeHead"]
        assert sth["origin"] == "quantumtrust.network/mtc/g1"
        assert sth["fips_140_3_l3_hsm_attested"] is False
        assert len(sth["mirror_cosignatures"]) == 2
        print(
            f"[1b. CQRP MTC Tree Head]         origin={sth['origin']} | cosigs=2 | "
            f"hsmMode={sth['hsm_attestation_mode']}"
        )

        # 2. P2P Cluster Health + COSE_Sign1 RPC Auth status
        _, _, st_body = http_req("GET", f"{BASE_URL}/pki/status")
        st_init = json.loads(st_body)
        assert st_init["gatewayHoldsSecretShares"] is False
        assert st_init["p2pRpcAuthEnforced"] is True
        assert len(st_init["p2pReplicaNodes"]) == 13
        print(
            f"[2. P2P Cluster Health]          13/13 CBOR/COSE Daemons Online | "
            f"rpcAuth=True | PreSigBundles={st_init['remainingPreSignatureBundles']}"
        )

        # 2b. Negative security check: unauthenticated /pki/vetkd/derive & /pki/iccsa/register blocked!
        uc1, _, _ = http_req("POST", f"{BASE_URL}/pki/vetkd/derive", b"{}", "application/json")
        uc2, _, _ = http_req("POST", f"{BASE_URL}/pki/iccsa/register", b"{}", "application/json")
        assert uc1 == 400 and uc2 == 400, f"Expected 400 malformed JWS, got {uc1}, {uc2}"
        print("[2b. Unauth Endpoint Defense]    /pki/vetkd/derive & /pki/iccsa/register require JWS (OK)")

        # 3. Register primary ACME account + secondary attacker account
        st_n, hdr_n, _ = http_req("HEAD", directory["newNonce"])
        assert st_n == 200
        nonce = get_header_ci(hdr_n, "Replay-Nonce")

        acct_sk = mldsa.MLDSA65PrivateKey.generate()
        acct_jwk = make_pq_jwk(acct_sk.public_key())
        acct_thumb = jwk_thumbprint(acct_jwk)
        used_nonce = nonce

        code, hdrs, body = http_req(
            "POST",
            directory["newAccount"],
            sign_jws(
                acct_sk,
                directory["newAccount"],
                nonce,
                {"termsOfServiceAgreed": True, "contact": ["mailto:secops@dmsg.net"]},
                jwk=acct_jwk,
            ),
            "application/jose+json",
        )
        assert code == 201, f"Expected 201, got {code}: {body}"
        acct_kid = get_header_ci(hdrs, "Location")
        nonce = get_header_ci(hdrs, "Replay-Nonce")

        att_sk = mldsa.MLDSA65PrivateKey.generate()
        att_jwk = make_pq_jwk(att_sk.public_key())
        code, hdrs, _ = http_req(
            "POST",
            directory["newAccount"],
            sign_jws(att_sk, directory["newAccount"], nonce, {"termsOfServiceAgreed": True}, jwk=att_jwk),
            "application/jose+json",
        )
        assert code == 201
        att_kid = get_header_ci(hdrs, "Location")
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        print(f"[3. PQ ACME Accounts Created]    kid={acct_kid}")

        # 4. Anti-replay nonce check
        r_code, _, r_body = http_req(
            "POST",
            directory["newOrder"],
            sign_jws(acct_sk, directory["newOrder"], used_nonce, {"identifiers": [{"type": "dns", "value": "mail.dmsg.net"}]}, kid=acct_kid),
            "application/jose+json",
        )
        assert r_code == 400 and json.loads(r_body)["type"] == "urn:ietf:params:acme:error:badNonce"
        print("[4. Anti-Replay Nonce Defense]   Replayed nonce blocked -> 400 badNonce")

        # 5. Create Multi-SAN Order
        domains = ["mail.dmsg.net", "smtp.dmsg.net"]
        code, hdrs, body = http_req(
            "POST",
            directory["newOrder"],
            sign_jws(acct_sk, directory["newOrder"], nonce, {"identifiers": [{"type": "dns", "value": d} for d in domains]}, kid=acct_kid),
            "application/jose+json",
        )
        assert code == 201
        order_url = get_header_ci(hdrs, "Location")
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        order_obj = json.loads(body)

        # 5b. Negative: attacker cannot read victim's order!
        x_code, x_hdrs, _ = http_req(
            "POST",
            order_url,
            sign_jws(att_sk, order_url, nonce, None, kid=att_kid),
            "application/jose+json",
        )
        assert x_code == 403
        nonce = get_header_ci(x_hdrs, "Replay-Nonce")
        print("[5. Cross-Account Order Guard]   Attacker read blocked -> 403 unauthorized")

        # 6. Complete HTTP-01 + verify SSRF arbitrary port override is rejected!
        for idx, authz_url in enumerate(order_obj["authorizations"]):
            code, hdrs, body = http_req(
                "POST", authz_url, sign_jws(acct_sk, authz_url, nonce, None, kid=acct_kid), "application/jose+json"
            )
            assert code == 200
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            az = json.loads(body)
            dom = az["identifier"]["value"]
            chall = az["challenges"][0]
            tok = chall["token"]
            CHALLENGE_STORE[tok] = f"{tok}.{acct_thumb}"

            if idx == 0:
                ssrf_code, ssrf_hdrs, _ = http_req(
                    "POST",
                    chall["url"],
                    sign_jws(acct_sk, chall["url"], nonce, {"http01Port": 22}, kid=acct_kid),
                    "application/jose+json",
                )
                assert ssrf_code == 403
                nonce = get_header_ci(ssrf_hdrs, "Replay-Nonce")
                print("[6a. SSRF Port Guard]            Arbitrary http01Port=22 blocked -> 403")

            code, hdrs, body = http_req(
                "POST",
                chall["url"],
                sign_jws(acct_sk, chall["url"], nonce, {"http01Port": HTTP01_PORT}, kid=acct_kid),
                "application/jose+json",
            )
            assert code == 200, f"Challenge failed: {body}"
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            ch_res = json.loads(body)
            print(f"[6b. 13-Node dACME HTTP-01 OK]   domain={dom:<14} | verified by {len(ch_res['validatedByNodes'])}/13 nodes")

        # 7. Negative: Rogue DNS SAN & unverified email SAN injection rejected!
        rogue_sk = mldsa.MLDSA65PrivateKey.generate()
        for label, bad_csr in [
            ("DNS SAN", build_mldsa65_csr_der(rogue_sk, "mail.dmsg.net", ["mail.dmsg.net", "evil.org"])),
            ("Email SAN", build_mldsa65_csr_der(rogue_sk, "mail.dmsg.net", domains, emails=["ceo@google.com"])),
        ]:
            b_code, b_hdrs, b_body = http_req(
                "POST",
                order_obj["finalize"],
                sign_jws(acct_sk, order_obj["finalize"], nonce, {"csr": b64u(bad_csr)}, kid=acct_kid),
                "application/jose+json",
            )
            assert b_code == 403 and json.loads(b_body)["type"] == "urn:ietf:params:acme:error:badCSR"
            nonce = get_header_ci(b_hdrs, "Replay-Nonce")
            print(f"[7. Rogue CSR {label:<9} Guard]  Blocked -> 403 badCSR")

        # 8. Legitimate Finalize
        tls_sk = mldsa.MLDSA65PrivateKey.generate()
        tls_csr_der = build_mldsa65_csr_der(tls_sk, "mail.dmsg.net", domains)
        t0 = time.perf_counter()
        code, hdrs, body = http_req(
            "POST",
            order_obj["finalize"],
            sign_jws(acct_sk, order_obj["finalize"], nonce, {"csr": b64u(tls_csr_der)}, kid=acct_kid),
            "application/jose+json",
        )
        fin_ms = (time.perf_counter() - t0) * 1000.0
        assert code == 200, f"Finalize failed: {body}"
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        cert_url = json.loads(body)["certificate"]
        print(f"[8. P2P Threshold Finalize OK]   Completed in {fin_ms:.1f} ms over CBOR/COSE TCP")

        # 9. Download & verify 3-cert chain, pure serverAuth EKU, >= 64-bit random serial, stripped O
        code, hdrs, pem_chain_bytes = http_req(
            "POST", cert_url, sign_jws(acct_sk, cert_url, nonce, None, kid=acct_kid), "application/jose+json"
        )
        assert code == 200
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        os.makedirs("certs_out", exist_ok=True)
        open("certs_out/acme_issued_fullchain.pem", "wb").write(pem_chain_bytes)

        leaf_cert, ica_cert, root_cert = x509.load_pem_x509_certificates(pem_chain_bytes)
        assert leaf_cert.serial_number.bit_length() >= 64
        assert list(leaf_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [
            ExtendedKeyUsageOID.SERVER_AUTH
        ]
        assert leaf_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME) == []
        assert extract_raw_mldsa65_pk(leaf_cert.public_key()) == extract_raw_mldsa65_pk(tls_sk.public_key())

        val_time = datetime.datetime(2026, 12, 6, 12, 0, 0, tzinfo=datetime.timezone.utc)
        store = Store([root_cert])
        for d in domains:
            v = PolicyBuilder().store(store).time(val_time).build_server_verifier(x509.DNSName(d))
            assert len(v.verify(leaf_cert, [ica_cert])) == 3

        smt_ext = leaf_cert.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.4.1.56555.1.1"))
        der_inner = smt_ext.value.value
        raw_qtct = der_inner[3:] if der_inner[1] == 0x81 else der_inner[2:]
        assert raw_qtct[:4] == b"QTCT"
        ct_blk = struct.unpack(">Q", raw_qtct[4:12])[0]
        print(f"[9. OpenSSL 4.1+ Chain Valid]    3-cert chain | pure serverAuth | {leaf_cert.serial_number.bit_length()}-bit serial | SMT #{ct_blk}")

        # 10a. Negative: cross-account `kid` revocation MUST be blocked (403)!
        leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
        rc1, rh1, _ = http_req(
            "POST",
            directory["revokeCert"],
            sign_jws(att_sk, directory["revokeCert"], nonce, {"certificate": b64u(leaf_der), "reason": 1}, kid=att_kid),
            "application/jose+json",
        )
        assert rc1 == 403
        nonce = get_header_ci(rh1, "Replay-Nonce")
        print("[10a. Cross-Acct Revoke Guard]   Attacker kid revoke blocked -> 403 unauthorized")

        # 10b. Negative: forged self-signed cert with victim serial MUST be blocked (403)!
        forged_cert = (
            x509.CertificateBuilder()
            .subject_name(leaf_cert.subject)
            .issuer_name(ica_cert.subject)
            .public_key(att_sk.public_key())
            .serial_number(leaf_cert.serial_number)
            .not_valid_before(val_time)
            .not_valid_after(val_time + datetime.timedelta(days=30))
            .sign(att_sk, None)
            .public_bytes(serialization.Encoding.DER)
        )
        rc2, rh2, _ = http_req(
            "POST",
            directory["revokeCert"],
            sign_jws(att_sk, directory["revokeCert"], nonce, {"certificate": b64u(forged_cert), "reason": 1}, jwk=att_jwk),
            "application/jose+json",
        )
        assert rc2 == 403
        nonce = get_header_ci(rh2, "Replay-Nonce")
        print("[10b. Forged-Cert Revoke Guard]  Self-signed fake cert blocked -> 403 unauthorized")

        # 10c. Legitimate certificate-key-signed revocation
        leaf_jwk = make_pq_jwk(tls_sk.public_key())
        code, _, body = http_req(
            "POST",
            directory["revokeCert"],
            sign_jws(tls_sk, directory["revokeCert"], nonce, {"certificate": b64u(leaf_der), "reason": 4}, jwk=leaf_jwk),
            "application/jose+json",
        )
        assert code == 200, f"Revocation failed: {code} {body}"

        _, _, crl_pem = http_req("GET", f"{BASE_URL}/pki/crl.pem")
        open("certs_out/acme_live.crl.pem", "wb").write(crl_pem)
        crl = x509.load_pem_x509_crl(crl_pem)
        assert crl.is_signature_valid(ica_cert.public_key())
        assert crl.get_revoked_certificate_by_serial_number(leaf_cert.serial_number) is not None
        print("[10c. Live ACME Revocation OK]   Valid cert-key revoke + OpenSSL CRL=VALID")

        print("\n==========================================================================================")
        print(" ALL v0.3.0 LIVE ACME v2 + COSE/CBOR P2P + SECURITY REGRESSION CHECKS PASSED!")
        print("==========================================================================================")

    finally:
        httpd.shutdown()
        server_proc.terminate()
        try:
            server_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server_proc.kill()


if __name__ == "__main__":
    main()
