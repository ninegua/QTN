//! `qtn-cli` (`v0.4.0`) — Zero-Dependency User & Developer CLI for QuantumTrust Network.
//!
//! Supports:
//! - Post-quantum `ML-DSA-65` (`COSE -49`, RFC 9964) & classical `ES256` (`COSE -7`, P-256) keygen
//! - Devnet faucet funding & account inspection (balances, proportional `Quota` energy, `COSE_Key`)
//! - Signed `COSE_Sign1` on-chain transactions via **CBOR (`application/cbor`, `cbor2`)** or JSON:
//!   `transfer`, `bond`, `unbond`, `claim`, `delegate`, `undelegate`, `add-key`, `revoke-key`,
//!   `register-account`, `set-guardian`, `sponsor-burn`
//! - Track B **`PQ-ICCSA`** register / rotate / get / revoke (JWS authenticated)
//! - Track B **`PQ-vetKD`** encrypt (ZK-proof) & JWS-authenticated threshold derive + decrypt
//! - Rolling **MTC** tree head & handshake bundle fetch (JSON or canonical CBOR)
//! - Offline cryptographic **`verify cert`** (RFC 9881 `ML-DSA-65`) and **`verify mtc`** (root sig +
//!   independent mirror cosignatures + committed expiry + `CompressedSmtProof`)

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use p256::ecdsa::signature::Signer as P256Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use qtn_core::acme_server::{AcmeJwk, IccsaRegisterRequest, IccsaRevokeRequest, VetKdDeriveHttpRequest};
use qtn_core::chain_kernel::{
    derive_account_id, sign_passkey_tx_for_chain, AccountId, CosePasskeyAlg, PasskeyCredential,
    SystemPrimitivePayload, DEFAULT_CHAIN_ID, MICRO_QTN,
};
use qtn_core::csr::{parse_x509_cert_serial_and_pk, verify_and_extract_x509_cert_serial_and_pk};
use qtn_core::mtc_cqrp::{MtcTlsHandshakeBundle, SignedMtcTreeHead};
use qtn_core::pq_vetkd::{
    client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
    AggregatedEncryptedVetKdShare, PqVetKdCiphertext, PqVetKdMasterPublicKey,
};
use qtn_core::ring::{os_seeded_rng, PK_BYTES};
use qtn_core::smt_ct::compute_empty_hashes;
use qtn_core::x509::from_pem;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

const DEFAULT_URL: &str = "http://127.0.0.1:18880";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KeyFile {
    version: u32,
    cred_id: String,
    alg: String, // "ML-DSA-65" | "ES256"
    account_id_hex: String,
    public_key_hex: String,
    secret_key_hex: String,
    cose_key_cbor_hex: String,
    jwk: AcmeJwk,
    #[serde(default)]
    acme_kid: Option<String>,
}

impl KeyFile {
    fn load(path: &str) -> Result<Self, String> {
        let data = fs::read_to_string(path).map_err(|e| format!("read key file {}: {}", path, e))?;
        serde_json::from_str(&data).map_err(|e| format!("parse key file {}: {}", path, e))
    }

    fn save(&self, path: &str) -> Result<(), String> {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let body = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        fs::write(path, &body).map_err(|e| format!("write {}: {}", path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn account_id(&self) -> Result<AccountId, String> {
        parse_hex_32(&self.account_id_hex)
    }

    fn cose_alg(&self) -> Result<CosePasskeyAlg, String> {
        match self.alg.as_str() {
            "ML-DSA-65" => Ok(CosePasskeyAlg::MlDsa65PostQuantum),
            "ES256" => Ok(CosePasskeyAlg::Es256Classical),
            other => Err(format!("unsupported key alg '{}'", other)),
        }
    }

    fn to_credential(&self) -> Result<PasskeyCredential, String> {
        Ok(PasskeyCredential {
            cred_id: self.cred_id.clone(),
            alg: self.cose_alg()?,
            public_key_bytes: hex::decode(&self.public_key_hex).map_err(|e| e.to_string())?,
        })
    }

    fn sign_jws_bytes(&self, signing_input: &[u8]) -> Result<Vec<u8>, String> {
        let sk_raw = hex::decode(&self.secret_key_hex).map_err(|e| e.to_string())?;
        match self.alg.as_str() {
            "ML-DSA-65" => {
                let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 secret key length")?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|_| "malformed ML-DSA-65 secret key")?;
                Ok(sk
                    .try_sign(signing_input, b"")
                    .map_err(|_| "ML-DSA-65 JWS sign failed")?
                    .to_vec())
            }
            "ES256" => {
                let sk = P256SigningKey::from_slice(&sk_raw)
                    .map_err(|_| "malformed NIST P-256 secret key")?;
                let sig: P256Signature = sk.sign(signing_input);
                Ok(sig.to_bytes().to_vec())
            }
            other => Err(format!("unsupported alg '{}'", other)),
        }
    }

    fn sign_passkey_tx_payload(
        &self,
        chain_id: &str,
        nonce: u64,
        payload: SystemPrimitivePayload,
    ) -> Result<qtn_core::chain_kernel::SignedPasskeyTx, String> {
        let sender = self.account_id()?;
        let sk_raw = hex::decode(&self.secret_key_hex).map_err(|e| e.to_string())?;
        let tx = match self.alg.as_str() {
            "ML-DSA-65" => {
                let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 secret key length")?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|_| "malformed ML-DSA-65 secret key")?;
                sign_passkey_tx_for_chain(
                    chain_id,
                    sender,
                    &self.cred_id,
                    nonce,
                    payload,
                    Some(&sk),
                    None,
                )
            }
            "ES256" => {
                let sk = P256SigningKey::from_slice(&sk_raw)
                    .map_err(|_| "malformed NIST P-256 secret key")?;
                sign_passkey_tx_for_chain(
                    chain_id,
                    sender,
                    &self.cred_id,
                    nonce,
                    payload,
                    None,
                    Some(&sk),
                )
            }
            other => return Err(format!("unsupported alg '{}'", other)),
        };
        Ok(tx)
    }
}

struct HttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn parse_http_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("qtn-cli built-in client supports http:// URLs (for HTTPS, terminate TLS locally or use curl)")?;
    match rest.split_once('/') {
        Some((host, path)) => Ok((host.to_string(), format!("/{}", path))),
        None => Ok((rest.to_string(), "/".to_string())),
    }
}

fn http_request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: &[u8],
) -> Result<HttpResp, String> {
    let (host_port, path) = parse_http_url(url)?;
    let addr = if host_port.contains(':') {
        host_port.clone()
    } else {
        format!("{}:80", host_port)
    };
    let mut stream = TcpStream::connect(&addr)
        .map_err(|e| format!("connect {} failed: {}", addr, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: qtn-cli/0.4.0\r\nConnection: close\r\n",
        method, path, host_port
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {}\r\n", ct));
    }
    if let Some(ac) = accept {
        req.push_str(&format!("Accept: {}\r\n", ac));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| e.to_string())?;
    }
    stream.flush().map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let head_str = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = head_str.lines();
    let status_line = lines.next().ok_or("empty HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad HTTP status line: {}", status_line))?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    Ok(HttpResp {
        status,
        headers,
        body: raw[sep + 4..].to_vec(),
    })
}

fn fetch_acme_nonce(base_url: &str) -> Result<String, String> {
    let r = http_request("HEAD", &format!("{}/acme/new-nonce", base_url), None, None, &[])?;
    r.headers
        .get("replay-nonce")
        .cloned()
        .ok_or("server omitted Replay-Nonce header".into())
}

fn make_jws(
    key: &KeyFile,
    url: &str,
    nonce: &str,
    use_jwk: bool,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let prot = if use_jwk {
        json!({
            "alg": key.alg,
            "nonce": nonce,
            "url": url,
            "jwk": key.jwk,
        })
    } else {
        let kid = key
            .acme_kid
            .as_deref()
            .ok_or("key file has no acme_kid yet")?;
        json!({
            "alg": key.alg,
            "nonce": nonce,
            "url": url,
            "kid": kid,
        })
    };
    let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
    let pay_b64 = if payload.is_empty() {
        String::new()
    } else {
        URL_SAFE_NO_PAD.encode(payload)
    };
    let signing_input = format!("{}.{}", prot_b64, pay_b64);
    let sig = key.sign_jws_bytes(signing_input.as_bytes())?;
    let body = json!({
        "protected": prot_b64,
        "payload": pay_b64,
        "signature": URL_SAFE_NO_PAD.encode(sig),
    });
    Ok(serde_json::to_vec(&body).unwrap())
}

fn ensure_acme_account(key_path: &str, key: &mut KeyFile, base_url: &str) -> Result<String, String> {
    if let Some(ref kid) = key.acme_kid {
        if kid.starts_with(base_url) {
            return Ok(kid.clone());
        }
    }
    let nonce = fetch_acme_nonce(base_url)?;
    let url = format!("{}/acme/new-account", base_url);
    let payload = serde_json::to_vec(&json!({ "termsOfServiceAgreed": true })).unwrap();
    let jws = make_jws(key, &url, &nonce, true, &payload)?;
    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
    if r.status != 200 && r.status != 201 {
        return Err(format!(
            "new-account failed ({}): {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        ));
    }
    let kid = r
        .headers
        .get("location")
        .cloned()
        .ok_or("new-account missing Location header")?;
    key.acme_kid = Some(kid.clone());
    key.save(key_path)?;
    Ok(kid)
}

fn parse_hex_32(s: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|_| format!("invalid hex '{}'", s))?;
    raw.try_into()
        .map_err(|_| "expected 32-byte (64 hex char) value".into())
}

fn parse_qtn_to_uqtn(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if let Some((whole_s, frac_s)) = trimmed.split_once('.') {
        let whole: u64 = if whole_s.is_empty() {
            0
        } else {
            whole_s.parse().map_err(|_| format!("bad QTN amount '{}'", s))?
        };
        if frac_s.len() > 6 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("QTN supports at most 6 decimal places: '{}'", s));
        }
        let padded = format!("{:0<6}", frac_s);
        let frac: u64 = padded.parse().unwrap();
        whole
            .checked_mul(MICRO_QTN)
            .and_then(|v| v.checked_add(frac))
            .ok_or("QTN amount overflow".into())
    } else {
        let whole: u64 = trimmed.parse().map_err(|_| format!("bad QTN amount '{}'", s))?;
        whole.checked_mul(MICRO_QTN).ok_or("QTN amount overflow".into())
    }
}

fn get_opt(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn fetch_next_nonce(base_url: &str, account_hex: &str) -> Result<(String, u64), String> {
    let st_r = http_request("GET", &format!("{}/chain/status", base_url), None, None, &[])?;
    let st_v: Value = serde_json::from_slice(&st_r.body).map_err(|e| e.to_string())?;
    let chain_id = st_v["chainId"]
        .as_str()
        .unwrap_or(DEFAULT_CHAIN_ID)
        .to_string();

    let ac_r = http_request(
        "GET",
        &format!("{}/chain/account/{}", base_url, account_hex),
        None,
        None,
        &[],
    )?;
    if ac_r.status != 200 {
        return Err(format!(
            "account {} not found on chain (fund first via `qtn-cli faucet`): {}",
            account_hex,
            String::from_utf8_lossy(&ac_r.body)
        ));
    }
    let ac_v: Value = serde_json::from_slice(&ac_r.body).map_err(|e| e.to_string())?;
    let cur_nonce = ac_v["txNonce"].as_u64().unwrap_or(0);
    Ok((chain_id, cur_nonce + 1))
}

fn submit_tx(
    base_url: &str,
    key: &KeyFile,
    payload: SystemPrimitivePayload,
    use_cbor: bool,
) -> Result<(), String> {
    let (chain_id, nonce) = fetch_next_nonce(base_url, &key.account_id_hex)?;
    let tx = key.sign_passkey_tx_payload(&chain_id, nonce, payload)?;
    let url = format!("{}/chain/tx", base_url);
    let resp = if use_cbor {
        let cbor = cbor2::to_canonical_vec(&tx).map_err(|e| e.to_string())?;
        http_request("POST", &url, Some("application/cbor"), Some("application/json"), &cbor)?
    } else {
        let json_bytes = serde_json::to_vec(&tx).map_err(|e| e.to_string())?;
        http_request("POST", &url, Some("application/json"), Some("application/json"), &json_bytes)?
    };
    println!("{}", String::from_utf8_lossy(&resp.body));
    if resp.status != 200 {
        return Err(format!("transaction rejected (HTTP {})", resp.status));
    }
    Ok(())
}

fn print_help() {
    println!(
        r#"qtn-cli v0.4.0 — QuantumTrust Network User & Developer CLI

GLOBAL FLAGS:
  --url <URL>     Node HTTP base URL (default: http://127.0.0.1:18880)

COMMANDS:
  keygen --alg mldsa65|es256 --out <key.json> [--cred-id <id>]
      Generate a FIPS 204 ML-DSA-65 (COSE -49, RFC 9964) or NIST P-256 ES256 (COSE -7) Passkey.

  status
      Print live PoS-BFT chain status, supply/burn totals, reward pools, and P2P cluster health.

  faucet --key <key.json> [--liquid 100] [--bond 20] [--pq-lock]
      Register or fund a Passkey account on a local devnet node.

  account (--key <key.json> | --id <64-hex>)
      Inspect balances, proportional Quota energy, nonce, pq_lock, delegations, and COSE_Key CBOR.

  blocks [--from 0] [--limit 20]
      List finalized PoS-BFT block summaries.

  audit-smt
      Dump the Sparse Merkle CT transparency tree & revocation history.

  tx <SUBCOMMAND> --key <key.json> [--cbor]
      Sign & submit a COSE_Sign1 transaction (use --cbor for compact RFC 8949 binary CBOR):
        transfer         --to <64-hex> --amount <QTN>
        bond             --amount <QTN>
        unbond           --amount <QTN>
        claim
        delegate         --validator <64-hex> --amount <QTN>
        undelegate       --validator <64-hex> --amount <QTN>
        add-key          --new-key <new.json> [--enable-pq-lock]
        revoke-key       --cred-id <id>
        set-guardian     --guardian <64-hex | none>
        register-account --new-key <new.json> [--bond <QTN>] [--liquid <QTN>] [--pq-lock]
        sponsor-burn     --ref <label> --amount <QTN>

  iccsa <register|rotate|get|revoke>
      register --key <key.json> --uri <uri> --spki-hash <64-hex>
      rotate   --key <key.json> --uri <uri> --spki-hash <64-hex>
      get      --uri <uri>
      revoke   --key <key.json> --uri <uri> [--reason 0]

  mtc <tree-head|bundle>
      tree-head [--cbor] [--out <file>]
      bundle    --serial <hex> [--cbor] [--out <file>]

  vetkd <encrypt|derive>
      encrypt --key <key.json> --suffix <id> --message <text> --out <ct.json>
      derive  --key <key.json> --ct <ct.json>

  verify <cert|mtc>
      cert --cert <leaf.pem|der> --issuer <ica.pem|der>
      mtc  --tree-head <th.json|cbor> --bundle <b.json|cbor> [--root-pk-hex <hex>] [--min-cosigs 2]"#
    );
}

fn load_cert_der(path: &str) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {}", path, e))?;
    if raw.starts_with(b"-----BEGIN ") {
        let s = String::from_utf8(raw).map_err(|_| "invalid UTF-8 PEM")?;
        Ok(from_pem(&s)?.1)
    } else {
        Ok(raw)
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_help();
        return Ok(());
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("qtn-cli {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let base_url = get_opt(&args, "--url")
        .unwrap_or_else(|| DEFAULT_URL.to_string())
        .trim_end_matches('/')
        .to_string();

    match args[0].as_str() {
        "keygen" => {
            let alg_in = get_opt(&args, "--alg").unwrap_or_else(|| "mldsa65".to_string());
            let out = get_opt(&args, "--out").ok_or("keygen requires --out <key.json>")?;
            let mut rng = os_seeded_rng();
            let kf = match alg_in.to_lowercase().as_str() {
                "mldsa65" | "ml-dsa-65" | "-49" => {
                    let mut xi = [0u8; 32];
                    rng.fill(&mut xi);
                    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
                    let pk_b = pk.into_bytes();
                    let cred_id = get_opt(&args, "--cred-id").unwrap_or_else(|| "pq-key-1".into());
                    let cred = PasskeyCredential {
                        cred_id: cred_id.clone(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk_b.to_vec(),
                    };
                    let acct_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b);
                    KeyFile {
                        version: 4,
                        cred_id,
                        alg: "ML-DSA-65".into(),
                        account_id_hex: hex::encode(acct_id),
                        public_key_hex: hex::encode(pk_b),
                        secret_key_hex: hex::encode(sk.into_bytes()),
                        cose_key_cbor_hex: hex::encode(cred.to_cose_key_cbor()?),
                        jwk: AcmeJwk::from_mldsa65_pk(&pk_b),
                        acme_kid: None,
                    }
                }
                "es256" | "p256" | "-7" => {
                    let sk = loop {
                        let mut b = [0u8; 32];
                        rng.fill(&mut b);
                        if let Ok(k) = P256SigningKey::from_slice(&b) {
                            break k;
                        }
                    };
                    let pk_sec1 = sk.verifying_key().to_sec1_bytes().to_vec();
                    let cred_id = get_opt(&args, "--cred-id").unwrap_or_else(|| "es256-key-1".into());
                    let cred = PasskeyCredential {
                        cred_id: cred_id.clone(),
                        alg: CosePasskeyAlg::Es256Classical,
                        public_key_bytes: pk_sec1.clone(),
                    };
                    let acct_id = derive_account_id(CosePasskeyAlg::Es256Classical, &pk_sec1);
                    KeyFile {
                        version: 4,
                        cred_id,
                        alg: "ES256".into(),
                        account_id_hex: hex::encode(acct_id),
                        public_key_hex: hex::encode(&pk_sec1),
                        secret_key_hex: hex::encode(sk.to_bytes()),
                        cose_key_cbor_hex: hex::encode(cred.to_cose_key_cbor()?),
                        jwk: AcmeJwk::from_p256_sec1(&pk_sec1)?,
                        acme_kid: None,
                    }
                }
                other => return Err(format!("unsupported --alg '{}' (use mldsa65 or es256)", other)),
            };
            kf.save(&out)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "savedTo": out,
                    "alg": kf.alg,
                    "credId": kf.cred_id,
                    "accountIdHex": kf.account_id_hex,
                    "jwkThumbprint": kf.jwk.rfc7638_thumbprint(),
                    "coseKeyCborBytes": kf.cose_key_cbor_hex.len() / 2,
                }))
                .unwrap()
            );
        }
        "status" => {
            let cs = http_request("GET", &format!("{}/chain/status", base_url), None, None, &[])?;
            let ps = http_request("GET", &format!("{}/pki/status", base_url), None, None, &[])?;
            let cv: Value = serde_json::from_slice(&cs.body).unwrap_or(json!({}));
            let pv: Value = serde_json::from_slice(&ps.body).unwrap_or(json!({}));
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "chain": cv,
                    "p2pOnlineNodes": pv["onlineP2pNodes"],
                    "activeCertificates": pv["activeCertificates"],
                    "revokedCertificates": pv["revokedCertificates"],
                    "autoReplenishEnabled": pv["autoReplenishEnabled"],
                }))
                .unwrap()
            );
        }
        "faucet" => {
            let key_path = get_opt(&args, "--key").ok_or("faucet requires --key <key.json>")?;
            let kf = KeyFile::load(&key_path)?;
            let liquid = parse_qtn_to_uqtn(&get_opt(&args, "--liquid").unwrap_or_else(|| "100".into()))?;
            let bond = parse_qtn_to_uqtn(&get_opt(&args, "--bond").unwrap_or_else(|| "20".into()))?;
            let pq_lock = has_flag(&args, "--pq-lock");
            let body = serde_json::to_vec(&json!({
                "account_id_hex": kf.account_id_hex,
                "cred_id": kf.cred_id,
                "alg": kf.alg,
                "public_key_hex": kf.public_key_hex,
                "pq_lock": pq_lock,
                "add_bond_uqtn": bond,
                "add_liquid_uqtn": liquid,
            }))
            .unwrap();
            let r = http_request(
                "POST",
                &format!("{}/chain/faucet", base_url),
                Some("application/json"),
                None,
                &body,
            )?;
            println!("{}", String::from_utf8_lossy(&r.body));
            if r.status != 200 {
                return Err(format!("faucet error HTTP {}", r.status));
            }
        }
        "account" => {
            let id_hex = if let Some(kp) = get_opt(&args, "--key") {
                KeyFile::load(&kp)?.account_id_hex
            } else if let Some(id) = get_opt(&args, "--id") {
                id
            } else {
                return Err("account requires --key <key.json> or --id <64-hex>".into());
            };
            let r = http_request(
                "GET",
                &format!("{}/chain/account/{}", base_url, id_hex),
                None,
                None,
                &[],
            )?;
            println!("{}", String::from_utf8_lossy(&r.body));
            if r.status != 200 {
                return Err(format!("account lookup failed HTTP {}", r.status));
            }
        }
        "blocks" => {
            let from = get_opt(&args, "--from").unwrap_or_else(|| "0".into());
            let limit = get_opt(&args, "--limit").unwrap_or_else(|| "20".into());
            let r = http_request(
                "GET",
                &format!("{}/chain/blocks?from={}&limit={}", base_url, from, limit),
                None,
                None,
                &[],
            )?;
            println!("{}", String::from_utf8_lossy(&r.body));
        }
        "audit-smt" => {
            let r = http_request("GET", &format!("{}/chain/audit/smt", base_url), None, None, &[])?;
            println!("{}", String::from_utf8_lossy(&r.body));
        }
        "tx" => {
            let sub = args.get(1).ok_or("tx requires a subcommand (see --help)")?;
            let kp = get_opt(&args, "--key").ok_or("tx requires --key <key.json>")?;
            let kf = KeyFile::load(&kp)?;
            let use_cbor = has_flag(&args, "--cbor");
            let payload = match sub.as_str() {
                "transfer" => SystemPrimitivePayload::TransferQtn {
                    to: parse_hex_32(&get_opt(&args, "--to").ok_or("transfer requires --to")?)?,
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("transfer requires --amount")?,
                    )?,
                },
                "bond" => SystemPrimitivePayload::BondStake {
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("bond requires --amount")?,
                    )?,
                },
                "unbond" => SystemPrimitivePayload::InitiateUnbond {
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("unbond requires --amount")?,
                    )?,
                },
                "claim" => SystemPrimitivePayload::ClaimUnbonded,
                "delegate" => SystemPrimitivePayload::DelegateStake {
                    validator_account: parse_hex_32(
                        &get_opt(&args, "--validator").ok_or("delegate requires --validator")?,
                    )?,
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("delegate requires --amount")?,
                    )?,
                },
                "undelegate" => SystemPrimitivePayload::UndelegateStake {
                    validator_account: parse_hex_32(
                        &get_opt(&args, "--validator").ok_or("undelegate requires --validator")?,
                    )?,
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("undelegate requires --amount")?,
                    )?,
                },
                "add-key" => {
                    let nk = KeyFile::load(
                        &get_opt(&args, "--new-key").ok_or("add-key requires --new-key")?,
                    )?;
                    SystemPrimitivePayload::RotateOrAddPasskey {
                        new_cred: nk.to_credential()?,
                        enable_pq_lock: has_flag(&args, "--enable-pq-lock"),
                    }
                }
                "revoke-key" => SystemPrimitivePayload::RevokePasskey {
                    cred_id: get_opt(&args, "--cred-id").ok_or("revoke-key requires --cred-id")?,
                },
                "set-guardian" => {
                    let g = get_opt(&args, "--guardian").ok_or("set-guardian requires --guardian")?;
                    let guardian_account = if g == "none" {
                        None
                    } else {
                        Some(parse_hex_32(&g)?)
                    };
                    SystemPrimitivePayload::SetGuardianRecovery { guardian_account }
                }
                "register-account" => {
                    let nk = KeyFile::load(
                        &get_opt(&args, "--new-key")
                            .ok_or("register-account requires --new-key")?,
                    )?;
                    let bond = parse_qtn_to_uqtn(&get_opt(&args, "--bond").unwrap_or_else(|| "0".into()))?;
                    let liq = parse_qtn_to_uqtn(&get_opt(&args, "--liquid").unwrap_or_else(|| "0".into()))?;
                    SystemPrimitivePayload::RegisterAccount {
                        new_account_id: nk.account_id()?,
                        initial_cred: nk.to_credential()?,
                        pq_lock: has_flag(&args, "--pq-lock"),
                        initial_bond_uqtn: bond,
                        initial_liquid_uqtn: liq,
                    }
                }
                "sponsor-burn" => SystemPrimitivePayload::SponsorEabFeeBurn {
                    sponsor_ref: get_opt(&args, "--ref").ok_or("sponsor-burn requires --ref")?,
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("sponsor-burn requires --amount")?,
                    )?,
                },
                other => return Err(format!("unknown tx subcommand '{}'", other)),
            };
            submit_tx(&base_url, &kf, payload, use_cbor)?;
        }
        "iccsa" => {
            let sub = args.get(1).ok_or("iccsa requires register|rotate|get|revoke")?;
            match sub.as_str() {
                "register" | "rotate" => {
                    let kp = get_opt(&args, "--key").ok_or("requires --key")?;
                    let mut kf = KeyFile::load(&kp)?;
                    ensure_acme_account(&kp, &mut kf, &base_url)?;
                    let uri = get_opt(&args, "--uri").ok_or("requires --uri")?;
                    let spki_hash = get_opt(&args, "--spki-hash").ok_or("requires --spki-hash")?;
                    let url = format!("{}/pki/iccsa/{}", base_url, sub);
                    let nonce = fetch_acme_nonce(&base_url)?;
                    let pay = serde_json::to_vec(&IccsaRegisterRequest {
                        identity_uri: uri,
                        spki_sha256_hex: spki_hash,
                    })
                    .unwrap();
                    let jws = make_jws(&kf, &url, &nonce, false, &pay)?;
                    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
                    println!("{}", String::from_utf8_lossy(&r.body));
                    if r.status != 200 {
                        return Err(format!("iccsa {} failed HTTP {}", sub, r.status));
                    }
                }
                "get" => {
                    let uri = get_opt(&args, "--uri").ok_or("requires --uri")?;
                    let url = format!("{}/pki/iccsa/credential/{}", base_url, hex::encode(uri.as_bytes()));
                    let r = http_request("GET", &url, None, None, &[])?;
                    println!("{}", String::from_utf8_lossy(&r.body));
                    if r.status != 200 {
                        return Err(format!("iccsa get failed HTTP {}", r.status));
                    }
                }
                "revoke" => {
                    let kp = get_opt(&args, "--key").ok_or("requires --key")?;
                    let mut kf = KeyFile::load(&kp)?;
                    ensure_acme_account(&kp, &mut kf, &base_url)?;
                    let uri = get_opt(&args, "--uri").ok_or("requires --uri")?;
                    let reason: u8 = get_opt(&args, "--reason")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let url = format!("{}/pki/iccsa/revoke", base_url);
                    let nonce = fetch_acme_nonce(&base_url)?;
                    let pay = serde_json::to_vec(&IccsaRevokeRequest {
                        identity_uri: uri,
                        reason_code: reason,
                    })
                    .unwrap();
                    let jws = make_jws(&kf, &url, &nonce, false, &pay)?;
                    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
                    println!("{}", String::from_utf8_lossy(&r.body));
                    if r.status != 200 {
                        return Err(format!("iccsa revoke failed HTTP {}", r.status));
                    }
                }
                other => return Err(format!("unknown iccsa subcommand '{}'", other)),
            }
        }
        "mtc" => {
            let sub = args.get(1).ok_or("mtc requires tree-head|bundle")?;
            let use_cbor = has_flag(&args, "--cbor");
            let suffix = if use_cbor { "?format=cbor" } else { "" };
            let url = match sub.as_str() {
                "tree-head" => format!("{}/pki/mtc/tree-head{}", base_url, suffix),
                "bundle" => {
                    let serial = get_opt(&args, "--serial").ok_or("bundle requires --serial <hex>")?;
                    format!("{}/pki/mtc/bundle/{}{}", base_url, serial, suffix)
                }
                other => return Err(format!("unknown mtc subcommand '{}'", other)),
            };
            let accept = if use_cbor { Some("application/cbor") } else { None };
            let r = http_request("GET", &url, None, accept, &[])?;
            if r.status != 200 {
                return Err(format!("mtc {} failed HTTP {}", sub, r.status));
            }
            if let Some(out) = get_opt(&args, "--out") {
                fs::write(&out, &r.body).map_err(|e| e.to_string())?;
                println!("Saved {} bytes to {}", r.body.len(), out);
            } else if use_cbor {
                println!("{}", hex::encode(&r.body));
            } else {
                println!("{}", String::from_utf8_lossy(&r.body));
            }
        }
        "vetkd" => {
            let sub = args.get(1).ok_or("vetkd requires encrypt|derive")?;
            let kp = get_opt(&args, "--key").ok_or("vetkd requires --key <key.json>")?;
            let mut kf = KeyFile::load(&kp)?;
            let kid = ensure_acme_account(&kp, &mut kf, &base_url)?;
            let acct_id = kid
                .rsplit('/')
                .next()
                .ok_or("malformed acme_kid")?
                .to_string();
            let mpk_r = http_request("GET", &format!("{}/pki/vetkd/mpk", base_url), None, None, &[])?;
            let mpk: PqVetKdMasterPublicKey =
                serde_json::from_slice(&mpk_r.body).map_err(|e| e.to_string())?;

            match sub.as_str() {
                "encrypt" => {
                    let suffix = get_opt(&args, "--suffix").ok_or("encrypt requires --suffix <id>")?;
                    let msg = get_opt(&args, "--message").ok_or("encrypt requires --message <text>")?;
                    let out = get_opt(&args, "--out").ok_or("encrypt requires --out <ct.json>")?;
                    let scope = "sys:vetkd::acme-gateway";
                    let identity = format!("{}:{}", acct_id, suffix);
                    let mut rng = os_seeded_rng();
                    let ct = pq_vetkd_encrypt(&mpk, scope, &identity, msg.as_bytes(), &mut rng);
                    let envelope = json!({
                        "identitySuffix": suffix,
                        "enforcedScope": scope,
                        "enforcedIdentity": identity,
                        "compactWireBytes": ct.compact_wire_bytes(),
                        "ciphertext": ct,
                    });
                    fs::write(&out, serde_json::to_vec(&envelope).unwrap())
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Encrypted {} bytes (ZK-proof bound to {} / {}, packed {} B) -> {}",
                        msg.len(),
                        scope,
                        identity,
                        ct.compact_wire_bytes(),
                        out
                    );
                }
                "derive" => {
                    let ct_path = get_opt(&args, "--ct").ok_or("derive requires --ct <ct.json>")?;
                    let env_v: Value = serde_json::from_slice(
                        &fs::read(&ct_path).map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                    let suffix = env_v["identitySuffix"]
                        .as_str()
                        .ok_or("missing identitySuffix")?
                        .to_string();
                    let ct: PqVetKdCiphertext =
                        serde_json::from_value(env_v["ciphertext"].clone())
                            .map_err(|e| e.to_string())?;
                    let mut rng = os_seeded_rng();
                    let (tpk, tsk) = generate_transport_keypair(&mut rng);
                    let url = format!("{}/pki/vetkd/derive", base_url);
                    let nonce = fetch_acme_nonce(&base_url)?;
                    let pay = serde_json::to_vec(&VetKdDeriveHttpRequest {
                        identity_suffix: suffix,
                        ciphertext: ct.clone(),
                        transport_public_key: tpk,
                    })
                    .unwrap();
                    let jws = make_jws(&kf, &url, &nonce, false, &pay)?;
                    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
                    if r.status != 200 {
                        return Err(format!(
                            "vetkd derive failed HTTP {}: {}",
                            r.status,
                            String::from_utf8_lossy(&r.body)
                        ));
                    }
                    let agg: AggregatedEncryptedVetKdShare =
                        serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
                    let pt = client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "decrypted",
                            "plaintextUtf8": String::from_utf8_lossy(&pt),
                            "plaintextHex": hex::encode(&pt),
                            "aggSharePackedBytes": agg.compact_wire_bytes(),
                        }))
                        .unwrap()
                    );
                }
                other => return Err(format!("unknown vetkd subcommand '{}'", other)),
            }
        }
        "verify" => {
            let sub = args.get(1).ok_or("verify requires cert|mtc")?;
            match sub.as_str() {
                "cert" => {
                    let cert_p = get_opt(&args, "--cert").ok_or("verify cert requires --cert")?;
                    let issuer_p = get_opt(&args, "--issuer").ok_or("verify cert requires --issuer")?;
                    let cert_der = load_cert_der(&cert_p)?;
                    let issuer_der = load_cert_der(&issuer_p)?;
                    let (_, issuer_pk) = parse_x509_cert_serial_and_pk(&issuer_der)?;
                    let (serial_be, subj_pk) =
                        verify_and_extract_x509_cert_serial_and_pk(&cert_der, &issuer_pk)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "VALID",
                            "signatureAlgorithm": "ML-DSA-65 (RFC 9881, 2.16.840.1.101.3.4.3.18)",
                            "serialHex": hex::encode(&serial_be),
                            "serialBytes": serial_be.len(),
                            "subjectPublicKeyBytes": subj_pk.len(),
                        }))
                        .unwrap()
                    );
                }
                "mtc" => {
                    let th_p = get_opt(&args, "--tree-head").ok_or("verify mtc requires --tree-head")?;
                    let b_p = get_opt(&args, "--bundle").ok_or("verify mtc requires --bundle")?;
                    let min_cosigs: usize = get_opt(&args, "--min-cosigs")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(2);
                    let th_raw = fs::read(&th_p).map_err(|e| e.to_string())?;
                    let (th, root_pk_from_file, witnesses) = if th_p.ends_with(".cbor") {
                        (SignedMtcTreeHead::from_cbor_bytes(&th_raw)?, None, BTreeMap::new())
                    } else {
                        let v: Value =
                            serde_json::from_slice(&th_raw).map_err(|e| e.to_string())?;
                        let sth: SignedMtcTreeHead = if v.get("signedTreeHead").is_some() {
                            serde_json::from_value(v["signedTreeHead"].clone())
                                .map_err(|e| e.to_string())?
                        } else {
                            serde_json::from_value(v.clone()).map_err(|e| e.to_string())?
                        };
                        let rpk = v["rootPublicKeyHex"].as_str().map(String::from);
                        let mut wm = BTreeMap::new();
                        if let Some(obj) = v["mirrorWitnessPublicKeysHex"].as_object() {
                            for (k, val) in obj {
                                if let Some(hs) = val.as_str() {
                                    let b = hex::decode(hs).map_err(|e| e.to_string())?;
                                    let arr: [u8; PK_BYTES] = b
                                        .try_into()
                                        .map_err(|_| "bad witness PK length")?;
                                    wm.insert(k.clone(), arr);
                                }
                            }
                        }
                        (sth, rpk, wm)
                    };
                    let root_pk_hex = get_opt(&args, "--root-pk-hex")
                        .or(root_pk_from_file)
                        .ok_or("provide --root-pk-hex <hex> (or pass JSON containing rootPublicKeyHex)")?;
                    let root_pk: [u8; PK_BYTES] = hex::decode(&root_pk_hex)
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "root PK must be 1952 bytes")?;
                    let b_raw = fs::read(&b_p).map_err(|e| e.to_string())?;
                    let bundle = if b_p.ends_with(".cbor") {
                        MtcTlsHandshakeBundle::from_cbor_bytes(&b_raw)?
                    } else {
                        serde_json::from_slice(&b_raw).map_err(|e| e.to_string())?
                    };
                    let empty_hashes = compute_empty_hashes();
                    bundle.verify_for_chrome_cqrs(&root_pk, &th, &empty_hashes)?;
                    let verified_cosigs = if !witnesses.is_empty() {
                        th.verify_mirror_cosignatures(&witnesses, min_cosigs)?
                    } else {
                        0
                    };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "VALID",
                            "origin": th.origin,
                            "windowId": th.window_id,
                            "finalizedBlockHeight": th.finalized_block_height,
                            "serialHex": bundle.serial_hex,
                            "subjectDn": bundle.subject_dn,
                            "expiresAtHeight": bundle.expires_at_height,
                            "proofBytes": bundle.compact_smt_proof_bytes.len(),
                            "verifiedMirrorCosignatures": verified_cosigs,
                            "hsmAttestationMode": th.hsm_attestation_mode,
                        }))
                        .unwrap()
                    );
                }
                other => return Err(format!("unknown verify subcommand '{}'", other)),
            }
        }
        other => return Err(format!("unknown command '{}' (run `qtn-cli --help`)", other)),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
