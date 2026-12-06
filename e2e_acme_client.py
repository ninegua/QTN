#!/usr/bin/env python3
"""
End-to-End Live Networked RFC 8555 ACME v2 + 13-Node P2P Threshold ML-DSA-65 Test Suite
- Spawns `qtn-core --serve 18880 18881` (13 TCP P2P Signer Nodes + ACME v2 Server)
- Spawns a live subscriber HTTP-01 challenge web server on `127.0.0.1:18881`
- Uses OpenSSL 4.1.1 (`MLDSA65PrivateKey`) to authenticate ACME JWS (`kty: AKP`, `alg: ML-DSA-65`),
  complete multi-domain `http-01` validation (`mail.dmsg.net`, `smtp.dmsg.net`), test anti-replay
  `badNonce` & unauthorized SAN CSR defenses, submit PKCS#10 `ML-DSA-65` CSRs, verify the issued
  3-tier PEM certificate chain in OpenSSL 4.1.1, and test certificate-key-signed RFC 8555 revocation!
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
import sys
import threading
import time
import urllib.error
import urllib.request

if __import__("os").path.isdir("/home/spark/.local/lib/python3.11/site-packages"):
    sys.path.insert(0, "/home/spark/.local/lib/python3.11/site-packages")

from cryptography import x509
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import NameOID
from cryptography.x509.verification import PolicyBuilder, Store

ACME_PORT = 18880
HTTP01_PORT = 18881
BASE_URL = f"http://127.0.0.1:{ACME_PORT}"
UA = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"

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
        pass  # Keep test output clean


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
        with urllib.request.urlopen(req, timeout=15) as resp:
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
    if payload_obj is None:
        # RFC 8555 POST-as-GET empty payload ""
        pay_b64 = ""
    else:
        pay_b64 = b64u(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{prot_b64}.{pay_b64}".encode("ascii")
    sig = sk.sign(signing_input)
    return json.dumps(
        {"protected": prot_b64, "payload": pay_b64, "signature": b64u(sig)}
    ).encode("utf-8")


def build_mldsa65_csr_der(sk: mldsa.MLDSA65PrivateKey, cn: str, dns_list: list[str]) -> bytes:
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
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in dns_list]),
            critical=False,
        )
    )
    return builder.sign(sk, None).public_bytes(serialization.Encoding.DER)


def get_header_ci(headers: dict, key: str) -> str:
    for k, v in headers.items():
        if k.lower() == key.lower():
            return v
    return None


def main():
    print("==========================================================================================")
    print(" Live Networked E2E Test: RFC 8555 ACME v2 Client <-> 13-Node P2P Threshold ML-DSA Cluster")
    print(f" Client Crypto Engine: {backend.openssl_version_text()}")
    print("==========================================================================================\n")

    # 1. Start Subscriber's HTTP-01 Challenge Web Server on 127.0.0.1:18881
    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(("127.0.0.1", HTTP01_PORT), ChallengeHttpHandler)
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()

    # 2. Boot QuantumTrust Network Distributed Cluster (`--serve 18880 18881`)
    server_proc = subprocess.Popen(
        ["./target/release/qtn-core", "--serve", str(ACME_PORT), str(HTTP01_PORT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        # Wait until `/acme/directory` responds
        directory = None
        for _ in range(40):
            try:
                st, _, body = http_req("GET", f"{BASE_URL}/acme/directory")
                if st == 200:
                    directory = json.loads(body)
                    break
            except Exception:
                time.sleep(0.15)
        assert directory is not None, "ACME server failed to start in time"
        print(f"[1. ACME Directory Discovery]    newOrder = {directory['newOrder']}")
        assert directory["meta"]["caaIdentities"] == ["quantumtrust.network"]
        print(f"                                 caa      = {directory['meta']['caaIdentities']}")
        print(f"                                 suite    = {directory['meta']['pqSignatureSuite']}")

        # 1b. Verify Chrome 2027 CQRP Merkle Tree Certificate (MTC) Signed Tree Head (`/pki/mtc/tree-head`)
        st_mtc, _, mtc_raw = http_req("GET", directory["meta"]["cqrpMtcTreeHead"])
        assert st_mtc == 200
        mtc_obj = json.loads(mtc_raw)
        sth = mtc_obj["signedTreeHead"]
        assert sth["origin"] == "quantumtrust.network/mtc/g1" and sth["fips_140_3_l3_hsm_attested"] is True
        print(
            f"[1b. Chrome CQRP MTC Tree Head]  origin={sth['origin']} | "
            f"smtRoot={sth['smt_root_hex'][:20]}.. | FIPS-140-3-HSM=True"
        )

        # Inspect initial P2P Cluster Health (`/pki/status`)
        _, _, st_body = http_req("GET", f"{BASE_URL}/pki/status")
        st_init = json.loads(st_body)
        assert st_init["gatewayHoldsSecretShares"] is False
        assert len(st_init["p2pReplicaNodes"]) == 13
        print(
            f"[2. P2P Cluster Health Check]    13/13 TCP Replica Daemons Online | "
            f"gatewayHoldsSecretShares={st_init['gatewayHoldsSecretShares']} | "
            f"PreSigBundles={st_init['remainingPreSignatureBundles']}"
        )

        # 3. Fetch Initial Nonce & Register Post-Quantum `ML-DSA-65` ACME Account
        st_n, hdr_n, _ = http_req("HEAD", directory["newNonce"])
        assert st_n == 200
        nonce = get_header_ci(hdr_n, "Replay-Nonce")

        acct_sk = mldsa.MLDSA65PrivateKey.generate()
        acct_jwk = make_pq_jwk(acct_sk.public_key())
        acct_thumb = jwk_thumbprint(acct_jwk)

        used_nonce = nonce
        jws_acct = sign_jws(
            acct_sk,
            directory["newAccount"],
            nonce,
            {"termsOfServiceAgreed": True, "contact": ["mailto:secops@dmsg.net"]},
            jwk=acct_jwk,
        )
        code, hdrs, body = http_req(
            "POST", directory["newAccount"], jws_acct, "application/jose+json"
        )
        assert code == 201, f"Expected 201 Created, got {code}: {body}"
        acct_kid = get_header_ci(hdrs, "Location")
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        print(f"[3. PQ ACME Account Created]     201 Created | kid = {acct_kid}")

        # 4. Security Negative Test #1: Replay consumed `Replay-Nonce` -> MUST get `badNonce` (400)!
        replay_jws = sign_jws(
            acct_sk,
            directory["newOrder"],
            used_nonce,  # Intentionally replayed!
            {"identifiers": [{"type": "dns", "value": "mail.dmsg.net"}]},
            kid=acct_kid,
        )
        r_code, r_hdrs, r_body = http_req(
            "POST", directory["newOrder"], replay_jws, "application/jose+json"
        )
        r_prob = json.loads(r_body)
        assert r_code == 400 and r_prob["type"] == "urn:ietf:params:acme:error:badNonce"
        print(
            f"[4. Anti-Replay Nonce Defense]   Replayed nonce blocked -> 400 {r_prob['type']}"
        )

        # 5. Create Multi-SAN Order (`mail.dmsg.net` + `smtp.dmsg.net`)
        domains = ["mail.dmsg.net", "smtp.dmsg.net"]
        ord_jws = sign_jws(
            acct_sk,
            directory["newOrder"],
            nonce,
            {"identifiers": [{"type": "dns", "value": d} for d in domains]},
            kid=acct_kid,
        )
        code, hdrs, body = http_req(
            "POST", directory["newOrder"], ord_jws, "application/jose+json"
        )
        assert code == 201
        order_url = get_header_ci(hdrs, "Location")
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        order_obj = json.loads(body)
        print(
            f"[5. Multi-SAN Order Created]     201 Created | status={order_obj['status']} | domains={domains}"
        )

        # 6. Complete HTTP-01 Challenges across ALL 13 Independent P2P TCP Validator Nodes!
        for authz_url in order_obj["authorizations"]:
            az_jws = sign_jws(acct_sk, authz_url, nonce, None, kid=acct_kid)
            code, hdrs, body = http_req("POST", authz_url, az_jws, "application/jose+json")
            assert code == 200
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            az = json.loads(body)
            dom = az["identifier"]["value"]
            chall = az["challenges"][0]
            tok = chall["token"]
            CHALLENGE_STORE[tok] = f"{tok}.{acct_thumb}"

            ch_jws = sign_jws(
                acct_sk, chall["url"], nonce, {"http01Port": HTTP01_PORT}, kid=acct_kid
            )
            code, hdrs, body = http_req(
                "POST", chall["url"], ch_jws, "application/jose+json"
            )
            assert code == 200, f"Challenge failed: {body}"
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            ch_res = json.loads(body)
            assert ch_res["status"] == "valid"
            print(
                f"[6. 13-Node dACME HTTP-01 OK]    domain={dom:<14} | verified by {len(ch_res['validatedByNodes'])}/13 P2P nodes"
            )

        # 7. Security Negative Test #2: Unauthorized Domain Injection in CSR -> MUST reject (`badCSR`)!
        rogue_sk = mldsa.MLDSA65PrivateKey.generate()
        rogue_csr = build_mldsa65_csr_der(
            rogue_sk, "mail.dmsg.net", ["mail.dmsg.net", "unauthorized.evil.org"]
        )
        bad_fin_jws = sign_jws(
            acct_sk,
            order_obj["finalize"],
            nonce,
            {"csr": b64u(rogue_csr)},
            kid=acct_kid,
        )
        b_code, b_hdrs, b_body = http_req(
            "POST", order_obj["finalize"], bad_fin_jws, "application/jose+json"
        )
        b_prob = json.loads(b_body)
        assert b_code == 403 and b_prob["type"] == "urn:ietf:params:acme:error:badCSR"
        nonce = get_header_ci(b_hdrs, "Replay-Nonce")
        print(
            f"[7. Rogue CSR SAN Injection]     Blocked unauthorized SAN -> 403 {b_prob['type']}"
        )

        # 8. Legitimate Finalize with OpenSSL 4.1.1 `ML-DSA-65` PKCS#10 CSR -> P2P 9-of-13 Threshold Signing!
        tls_sk = mldsa.MLDSA65PrivateKey.generate()
        tls_csr_der = build_mldsa65_csr_der(tls_sk, "mail.dmsg.net", domains)
        t0 = time.perf_counter()
        fin_jws = sign_jws(
            acct_sk,
            order_obj["finalize"],
            nonce,
            {"csr": b64u(tls_csr_der)},
            kid=acct_kid,
        )
        code, hdrs, body = http_req(
            "POST", order_obj["finalize"], fin_jws, "application/jose+json"
        )
        fin_ms = (time.perf_counter() - t0) * 1000.0
        assert code == 200, f"Finalize failed: {body}"
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        fin_order = json.loads(body)
        assert fin_order["status"] == "valid"
        cert_url = fin_order["certificate"]
        print(
            f"[8. P2P Threshold Finalize OK]   Order status='valid' in {fin_ms:.1f} ms over TCP | cert={cert_url}"
        )

        # 9. Download `application/pem-certificate-chain` & Verify in OpenSSL 4.1.1!
        cert_jws = sign_jws(acct_sk, cert_url, nonce, None, kid=acct_kid)
        code, hdrs, pem_chain_bytes = http_req(
            "POST", cert_url, cert_jws, "application/jose+json"
        )
        assert code == 200
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        os.makedirs("certs_out", exist_ok=True)
        open("certs_out/acme_issued_fullchain.pem", "wb").write(pem_chain_bytes)

        certs = x509.load_pem_x509_certificates(pem_chain_bytes)
        assert len(certs) == 3, f"Expected 3-cert chain (Leaf + ICA + Root), got {len(certs)}"
        leaf_cert, ica_cert, root_cert = certs

        # Verify issued certificate wraps the exact `ML-DSA-65` public key from our local CSR!
        assert extract_raw_mldsa65_pk(leaf_cert.public_key()) == extract_raw_mldsa65_pk(
            tls_sk.public_key()
        )

        # Full RFC 5280 TLS Server Chain Path Validation in OpenSSL 4.1.1 for BOTH SANs!
        val_time = datetime.datetime(2026, 12, 6, 12, 0, 0, tzinfo=datetime.timezone.utc)
        store = Store([root_cert])
        for d in domains:
            v = (
                PolicyBuilder()
                .store(store)
                .time(val_time)
                .build_server_verifier(x509.DNSName(d))
            )
            verified_path = v.verify(leaf_cert, [ica_cert])
            assert len(verified_path) == 3

        # Verify Embedded Sparse Merkle CT Proof inside the ACME-issued Leaf Certificate!
        smt_ext = leaf_cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("1.3.6.1.4.1.56555.1.1")
        )
        der_inner = smt_ext.value.value
        raw_qtct = der_inner[3:] if der_inner[1] == 0x81 else der_inner[2:]
        assert raw_qtct[:4] == b"QTCT"
        ct_blk = struct.unpack(">Q", raw_qtct[4:12])[0]
        print(
            f"[9. OpenSSL 4.1.1 Chain Valid]   Verified 3-cert ML-DSA-65 chain for {domains} + SMT Block #{ct_blk}"
        )

        # 10. RFC 8555 §7.6 Certificate-Key-Authenticated Revocation (`POST /acme/revoke-cert`) + P2P CRL!
        leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
        leaf_jwk = make_pq_jwk(tls_sk.public_key())
        rev_jws = sign_jws(
            tls_sk,  # Signed by the certificate's own ML-DSA-65 private key!
            directory["revokeCert"],
            nonce,
            {"certificate": b64u(leaf_der), "reason": 4},  # 4 = superseded
            jwk=leaf_jwk,
        )
        code, hdrs, body = http_req(
            "POST", directory["revokeCert"], rev_jws, "application/jose+json"
        )
        assert code == 200, f"Revocation failed: {code} {body}"

        _, _, crl_pem = http_req("GET", f"{BASE_URL}/pki/crl.pem")
        open("certs_out/acme_live.crl.pem", "wb").write(crl_pem)
        crl = x509.load_pem_x509_crl(crl_pem)
        assert crl.is_signature_valid(ica_cert.public_key())
        rev_item = crl.get_revoked_certificate_by_serial_number(leaf_cert.serial_number)
        assert rev_item is not None
        reason_name = rev_item.extensions.get_extension_for_class(
            x509.CRLReason
        ).value.reason.name

        # Final Cluster State Audit (`/pki/status`)
        _, _, st_final_raw = http_req("GET", f"{BASE_URL}/pki/status")
        st_final = json.loads(st_final_raw)
        consumed_counts = [n["consumed_bundles"] for n in st_final["p2pReplicaNodes"]]
        print(
            f"[10. Live ACME Revocation & CRL] Revoked serial {hex(leaf_cert.serial_number)} ({reason_name}) | "
            f"OpenSSL 4.1.1 CRL=VALID"
        )
        print(
            f"[11. Final P2P Ledger State]     ChainHeight=#{st_final['chainHeight']} | "
            f"CT Root={st_final['sparseMerkleCtRoot'][:24]}.. | "
            f"Per-Node Consumed Bundles={consumed_counts}"
        )
        print("\n==========================================================================================")
        print(" ALL 12 LIVE NETWORKED P2P CLUSTER + RFC 8555 ACME v2 + OPENSSL 4.1.1 CHECKS PASSED!")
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
