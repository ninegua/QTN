//! QuantumTrust Network v1.0.0 Unified Dual-Plane Gateway & RFC 8555 ACME v2 Server:
//! - Plane 1 (Fast Consensus Plane): `43-of-64` Two-Round Rejection-Free Lattice Threshold Signatures
//!   over every Sparse Merkle State Root + Zero-MPC `PQ-ICCSA` Identity Credentials!
//! - Plane 2 (Standard CA Plane): `9-of-13` P2P TCP `ML-DSA-65` Parallel Nonce Bundle X.509v3/CRL Signing!
//! - Plane 3 (Secret Recovery Plane): `9-of-13` P2P TCP `PQ-vetKD` Homomorphic Transport-Blinded Key Derivation!

use crate::csr::{parse_and_verify_mldsa65_csr, parse_x509_cert_serial_and_pk};
use crate::dkg::PqKeyTranscript;
use crate::fast_plane::{ConsensusBlockSignature, FastConsensusPlane, PqIccsaCredential};
use crate::mtc_cqrp::{issue_threshold_mtc_tree_head, SignedMtcTreeHead};
use crate::p2p_node::{
    call_p2p_rpc, spawn_replica_tcp_daemon, NetworkedP2pCluster, P2pRpcRequest,
    SignedNodeAcmeAttestation, WireNonceShare,
};
use crate::pki_chain::{PkiBlockHeader, QuantumTrustPkiBlockchain};
use crate::pq_vetkd::{
    run_pq_vetkd_dkg, PqTransportPublicKey, PqVetKdMasterPublicKey, WirePoly32,
};
use crate::ring::{PK_BYTES, SIG_BYTES};
use crate::shamir::{NodeId, PairwisePrfBook};
use crate::signer::aggregate_bundle_and_finalize;
use crate::smt_ct::{
    cert_smt_key, CertLifecycleStatus, CtCertRecord, Hash256, SparseMerklePkiTree,
};
use crate::stash::{NonceSamplingMode, PreSignatureBundlePublic};
use crate::x509::{
    assemble_x509_certificate_der, assemble_x509_crl_der, build_tbs_certificate_der,
    build_tbs_crl_der, encode_spki_ml_dsa_65, to_pem, CertProfile, DistinguishedName,
    RevokedEntry, TbsCertParams,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqJwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "pub")]
    pub pub_b64: String,
}

impl PqJwk {
    pub fn decode_mldsa65_pk(&self) -> Result<[u8; PK_BYTES], String> {
        if self.kty != "AKP" || self.alg != "ML-DSA-65" {
            return Err("expected JWK with kty='AKP' and alg='ML-DSA-65'".into());
        }
        let raw = URL_SAFE_NO_PAD
            .decode(&self.pub_b64)
            .map_err(|_| "invalid base64url in JWK pub")?;
        raw.as_slice()
            .try_into()
            .map_err(|_| format!("expected {}B ML-DSA-65 public key in JWK", PK_BYTES))
    }

    pub fn rfc7638_thumbprint(&self) -> String {
        let canonical = format!(
            r#"{{"alg":"{}","kty":"{}","pub":"{}"}}"#,
            self.alg, self.kty, self.pub_b64
        );
        let digest = Sha256::digest(canonical.as_bytes());
        URL_SAFE_NO_PAD.encode(digest)
    }
}

#[derive(Clone, Debug, Deserialize)]
struct JwsFlattened {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Clone, Debug, Deserialize)]
struct JwsProtectedHeader {
    alg: String,
    nonce: String,
    url: String,
    #[serde(default)]
    jwk: Option<PqJwk>,
    #[serde(default)]
    kid: Option<String>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct AcmeAccount {
    pub account_id: String,
    pub jwk: PqJwk,
    pub pk_bytes: [u8; PK_BYTES],
    pub thumbprint: String,
    pub contacts: Vec<String>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct AcmeAuthz {
    pub authz_id: String,
    pub order_id: String,
    pub account_id: String,
    pub domain: String,
    pub status: String,
    pub chall_id: String,
    pub token: String,
    pub chall_status: String,
    pub attestations: Vec<SignedNodeAcmeAttestation>,
}

#[derive(Clone, Debug)]
pub struct AcmeOrder {
    pub order_id: String,
    pub account_id: String,
    pub domains: Vec<String>,
    pub status: String,
    pub authz_ids: Vec<String>,
    pub cert_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IccsaRegisterRequest {
    pub identity_uri: String,
    pub spki_sha256_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VetKdDeriveHttpRequest {
    pub canister_scope: String,
    pub identity: String,
    pub u_vec: Vec<WirePoly32>,
    pub transport_public_key: PqTransportPublicKey,
}

pub struct AcmeGatewayState {
    pub base_url: String,
    pub p2p_cluster: NetworkedP2pCluster,
    pub fast_consensus: FastConsensusPlane,
    pub block_consensus_sigs: BTreeMap<u64, ConsensusBlockSignature>,
    pub vetkd_mpk: PqVetKdMasterPublicKey,
    pub next_vetkd_session: u64,
    pub iccsa_uri_index: BTreeMap<String, Hash256>,
    pub ica_transcript: PqKeyTranscript,
    pub ica_dn: DistinguishedName,
    pub ica_ski: [u8; 20],
    pub root_pk_bytes: [u8; PK_BYTES],
    pub latest_mtc_tree_head: SignedMtcTreeHead,
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
    pub latest_crl_der: Vec<u8>,
    pub public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    pub smt_ct: SparseMerklePkiTree,
    pub blocks: Vec<PkiBlockHeader>,
    pub next_serial: u32,
    pub active_nonces: BTreeSet<String>,
    pub accounts: BTreeMap<String, AcmeAccount>,
    pub orders: BTreeMap<String, AcmeOrder>,
    pub authzs: BTreeMap<String, AcmeAuthz>,
    pub chall_to_authz: BTreeMap<String, String>,
    pub issued_certs_pem_chain: BTreeMap<String, String>,
    pub default_http01_port: u16,
    pub rng: ChaCha20Rng,
}

impl AcmeGatewayState {
    pub fn issue_nonce(&mut self) -> String {
        let mut raw = [0u8; 16];
        self.rng.fill(&mut raw);
        let n = URL_SAFE_NO_PAD.encode(raw);
        self.active_nonces.insert(n.clone());
        n
    }

    fn random_id(&mut self, prefix: &str) -> String {
        let mut raw = [0u8; 8];
        self.rng.fill(&mut raw);
        format!("{}-{}", prefix, hex::encode(raw))
    }

    /// Certifies `(height, state_root)` with the `43-of-64` Rejection-Free Fast Consensus Plane!
    pub fn certify_state_root_fast_plane(&mut self, height: u64, state_root: Hash256) -> ConsensusBlockSignature {
        let consensus_quorum: Vec<u32> = (1..=self.fast_consensus.pk.threshold as u32).collect();
        let r1 = self
            .fast_consensus
            .preprocess_round1(&consensus_quorum, &mut self.rng);
        let sig = self
            .fast_consensus
            .certify_block_root(r1, height, state_root);
        self.block_consensus_sigs.insert(height, sig.clone());
        sig
    }

    pub fn p2p_threshold_sign_tbs(
        &mut self,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        while let Some(pub_bundle) = self.public_bundle_queue.pop_front() {
            let shares = self
                .p2p_cluster
                .request_threshold_shares(&pub_bundle, signer_set, tbs_der)?;
            match aggregate_bundle_and_finalize(
                &self.ica_transcript,
                &pub_bundle,
                signer_set,
                &shares,
                None,
                None,
                tbs_der,
                b"",
            ) {
                Ok(done) => return Ok((done.signature, done.winning_slot)),
                Err(crate::signer::ThresholdSignError::AllSlotsRejected { .. }) => continue,
                Err(e) => return Err(format!("threshold aggregation error: {:?}", e)),
            }
        }
        Err("public PreSignatureBundle queue exhausted on gateway".into())
    }
}

pub fn start_networked_qtn_acme_cluster(
    bind_addr: &str,
    default_http01_port: u16,
) -> (SocketAddr, Arc<Mutex<AcmeGatewayState>>) {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_12_06_1920);
    let mut genesis_chain = QuantumTrustPkiBlockchain::genesis(&mut rng);

    // 0. Issue Genesis Chrome CQRP Merkle Tree Certificate (MTC) Signed Tree Head (`11-of-16` Root Quorum)
    let root_quorum: Vec<NodeId> = (1..=11).collect();
    let root_pk_bytes = genesis_chain.root_ca.transcript.pk_bytes;
    let latest_mtc_tree_head = issue_threshold_mtc_tree_head(
        &mut genesis_chain.root_ca,
        &root_quorum,
        1,
        genesis_chain.height,
        &genesis_chain.smt_ct,
        &mut rng,
    );

    // 1. Bootstrap Fast Consensus Plane (`43-of-64` Rejection-Free Validator Ring!)
    let fast_consensus = FastConsensusPlane::bootstrap(43, 64, &mut rng);

    // 2. Bootstrap `PQ-vetKD` (`9-of-13` Threshold MLWE IBE Key) using replica PRF books
    let prf_books: BTreeMap<NodeId, PairwisePrfBook> = genesis_chain
        .ica_apac
        .replicas
        .iter()
        .map(|(&id, rep)| (id, rep.prf_book.clone()))
        .collect();
    let (vetkd_mpk, mut vetkd_rep_shares) = run_pq_vetkd_dkg(9, 13, &prf_books, &mut rng);

    // 3. Pre-generate 16 one-time B=18 PreSignatureBundles
    for _ in 0..16 {
        genesis_chain.ica_apac.stash.replenish_bundle(
            &genesis_chain.ica_apac.transcript,
            &genesis_chain.ica_apac.replicas,
            18,
            NonceSamplingMode::BoundedDealerSum { num_dealers: 5 },
            &mut rng,
        );
    }

    // 4. Spawn 13 independent TCP Replica Daemons & move BOTH `ML-DSA-65` and `PQ-vetKD` shares out of Gateway!
    let mut node_addrs = BTreeMap::new();
    let mut node_auth_pks = BTreeMap::new();
    let ica_transcript = genesis_chain.ica_apac.transcript.clone();

    for id in 1..=(ica_transcript.num_parties as u32) {
        let rep_secret = genesis_chain.ica_apac.replicas.remove(&id).unwrap();
        let vet_secret = vetkd_rep_shares.remove(&id);
        let (sock, auth_pk) = spawn_replica_tcp_daemon(ica_transcript.clone(), rep_secret, vet_secret);
        node_addrs.insert(id, sock);
        node_auth_pks.insert(id, auth_pk);
    }
    assert!(
        genesis_chain.ica_apac.replicas.is_empty() && vetkd_rep_shares.is_empty(),
        "Gateway MUST hold zero ML-DSA and zero PQ-vetKD secret shares"
    );

    let mut public_bundle_queue = VecDeque::new();
    while let Some((pub_b, mut per_node_nonces)) = genesis_chain.ica_apac.stash.consume_bundle() {
        for (&id, &addr) in &node_addrs {
            let secret_nonce = per_node_nonces.remove(&id).unwrap();
            let resp = call_p2p_rpc(
                addr,
                &P2pRpcRequest::ProvisionNonceShare(WireNonceShare::from(&secret_nonce)),
            )
            .expect("provision nonce share over TCP");
            assert!(matches!(resp, crate::p2p_node::P2pRpcResponse::Ack));
        }
        public_bundle_queue.push_back(pub_b);
    }

    let p2p_cluster = NetworkedP2pCluster {
        node_addrs,
        node_auth_pks,
    };

    let http_listener = TcpListener::bind(bind_addr).expect("bind ACME HTTP listener");
    let local_http_addr = http_listener.local_addr().unwrap();
    let base_url = format!("http://{}", local_http_addr);

    let mut state = AcmeGatewayState {
        base_url,
        p2p_cluster,
        fast_consensus,
        block_consensus_sigs: BTreeMap::new(),
        vetkd_mpk,
        next_vetkd_session: 1,
        iccsa_uri_index: BTreeMap::new(),
        ica_transcript,
        ica_dn: genesis_chain.ica_apac.dn,
        ica_ski: genesis_chain.ica_apac.ski,
        root_pk_bytes,
        latest_mtc_tree_head,
        root_cert_der: genesis_chain.root_cert_der,
        ica_cert_der: genesis_chain.ica_cert_der,
        latest_crl_der: Vec::new(),
        public_bundle_queue,
        smt_ct: genesis_chain.smt_ct,
        blocks: genesis_chain.blocks,
        next_serial: 0x2000_0001,
        active_nonces: BTreeSet::new(),
        accounts: BTreeMap::new(),
        orders: BTreeMap::new(),
        authzs: BTreeMap::new(),
        chall_to_authz: BTreeMap::new(),
        issued_certs_pem_chain: BTreeMap::new(),
        default_http01_port,
        rng,
    };

    // Certify Genesis Blocks #1 & #2 with `43-of-64` Fast Consensus Plane!
    let genesis_snapshot: Vec<(u64, Hash256)> = state
        .blocks
        .iter()
        .map(|b| (b.height, b.smt_ct_state_root))
        .collect();
    for (h, r) in genesis_snapshot {
        state.certify_state_root_fast_plane(h, r);
    }

    let init_tbs_crl = build_tbs_crl_der(
        &state.ica_dn,
        &state.ica_ski,
        "261206000000Z",
        "261213000000Z",
        state.blocks.len() as u64,
        &[],
    );
    let init_quorum: Vec<NodeId> = (1..=9).collect();
    let (init_crl_sig, _) = state
        .p2p_threshold_sign_tbs(&init_quorum, &init_tbs_crl)
        .expect("initial P2P CRL signature");
    state.latest_crl_der = assemble_x509_crl_der(&init_tbs_crl, &init_crl_sig);

    let shared_state = Arc::new(Mutex::new(state));
    let server_state = Arc::clone(&shared_state);

    thread::spawn(move || {
        for stream in http_listener.incoming().flatten() {
            let st = Arc::clone(&server_state);
            thread::spawn(move || {
                handle_http_connection(stream, st);
            });
        }
    });

    (local_http_addr, shared_state)
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).ok()? == 0 {
        return None;
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_uppercase();
    let path = parts[1].to_string();

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some(HttpRequest { method, path, body })
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    status_text: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) {
    let mut hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        status,
        status_text,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{}: {}\r\n", k, v));
    }
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

enum VerifiedJwsCaller {
    NewOrJwk { jwk: PqJwk, pk_bytes: [u8; PK_BYTES] },
    ExistingAccount(AcmeAccount),
}

fn verify_acme_jws(
    state: &mut AcmeGatewayState,
    expected_path: &str,
    raw_body: &[u8],
    allow_jwk: bool,
) -> Result<(VerifiedJwsCaller, Vec<u8>), (u16, String, String)> {
    let jws: JwsFlattened = serde_json::from_slice(raw_body).map_err(|e| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            format!("invalid JWS JSON: {}", e),
        )
    })?;

    let prot_bytes = URL_SAFE_NO_PAD.decode(&jws.protected).map_err(|_| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            "bad protected b64url".into(),
        )
    })?;
    let hdr: JwsProtectedHeader = serde_json::from_slice(&prot_bytes).map_err(|e| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            format!("bad protected JSON: {}", e),
        )
    })?;

    if hdr.alg != "ML-DSA-65" {
        return Err((
            400,
            "urn:ietf:params:acme:error:badSignatureAlgorithm".into(),
            "only post-quantum alg 'ML-DSA-65' is accepted".into(),
        ));
    }

    let expected_url = format!("{}{}", state.base_url, expected_path);
    if hdr.url != expected_url {
        return Err((
            400,
            "urn:ietf:params:acme:error:unauthorized".into(),
            format!("JWS url mismatch: expected {}, got {}", expected_url, hdr.url),
        ));
    }

    if !state.active_nonces.remove(&hdr.nonce) {
        return Err((
            400,
            "urn:ietf:params:acme:error:badNonce".into(),
            "missing, expired, or replayed ACME Replay-Nonce".into(),
        ));
    }

    let (caller, pk_bytes) = match (hdr.jwk, hdr.kid) {
        (Some(jwk), None) if allow_jwk => {
            let pk = jwk.decode_mldsa65_pk().map_err(|e| {
                (400, "urn:ietf:params:acme:error:badPublicKey".into(), e)
            })?;
            (VerifiedJwsCaller::NewOrJwk { jwk, pk_bytes: pk }, pk)
        }
        (None, Some(kid)) => {
            let acct_id = kid.rsplit('/').next().unwrap_or("").to_string();
            let acct = state.accounts.get(&acct_id).cloned().ok_or_else(|| {
                (
                    400,
                    "urn:ietf:params:acme:error:accountDoesNotExist".into(),
                    format!("unknown account kid: {}", kid),
                )
            })?;
            let pk = acct.pk_bytes;
            (VerifiedJwsCaller::ExistingAccount(acct), pk)
        }
        _ => {
            return Err((
                400,
                "urn:ietf:params:acme:error:malformed".into(),
                "JWS must specify exactly one of jwk or kid".into(),
            ))
        }
    };

    let sig_vec = URL_SAFE_NO_PAD.decode(&jws.signature).map_err(|_| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            "bad JWS signature b64url".into(),
        )
    })?;
    let sig_arr: [u8; SIG_BYTES] = sig_vec.as_slice().try_into().map_err(|_| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            "invalid ML-DSA-65 JWS signature length".into(),
        )
    })?;

    let signing_input = format!("{}.{}", jws.protected, jws.payload);
    let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).map_err(|_| {
        (
            400,
            "urn:ietf:params:acme:error:badPublicKey".into(),
            "malformed ML-DSA-65 public key".into(),
        )
    })?;
    if !fips_pk.verify(signing_input.as_bytes(), &sig_arr, b"") {
        return Err((
            403,
            "urn:ietf:params:acme:error:unauthorized".into(),
            "ML-DSA-65 JWS signature verification failed".into(),
        ));
    }

    let payload_bytes = if jws.payload.is_empty() {
        Vec::new()
    } else {
        URL_SAFE_NO_PAD.decode(&jws.payload).map_err(|_| {
            (
                400,
                "urn:ietf:params:acme:error:malformed".into(),
                "bad JWS payload b64url".into(),
            )
        })?
    };

    Ok((caller, payload_bytes))
}

fn send_acme_problem(
    stream: &mut TcpStream,
    state: &mut AcmeGatewayState,
    status: u16,
    err_type: &str,
    detail: &str,
) {
    let fresh_nonce = state.issue_nonce();
    let body = serde_json::to_vec_pretty(&json!({
        "type": err_type,
        "detail": detail,
        "status": status,
    }))
    .unwrap();
    write_http_response(
        stream,
        status,
        "Error",
        "application/problem+json",
        &[("Replay-Nonce", fresh_nonce)],
        &body,
    );
}

fn format_order_json(base_url: &str, order: &AcmeOrder) -> Value {
    let identifiers: Vec<Value> = order
        .domains
        .iter()
        .map(|d| json!({ "type": "dns", "value": d }))
        .collect();
    let authz_urls: Vec<String> = order
        .authz_ids
        .iter()
        .map(|id| format!("{}/acme/authz/{}", base_url, id))
        .collect();
    let mut obj = json!({
        "status": order.status,
        "identifiers": identifiers,
        "authorizations": authz_urls,
        "finalize": format!("{}/acme/finalize/{}", base_url, order.order_id),
    });
    if let Some(ref cid) = order.cert_id {
        obj["certificate"] = json!(format!("{}/acme/cert/{}", base_url, cid));
    }
    obj
}

fn handle_http_connection(mut stream: TcpStream, shared_state: Arc<Mutex<AcmeGatewayState>>) {
    let Some(req) = read_http_request(&mut stream) else {
        return;
    };

    if req.method == "GET" && req.path == "/acme/directory" {
        let base_url = shared_state.lock().unwrap().base_url.clone();
        let dir = serde_json::to_vec_pretty(&json!({
            "newNonce": format!("{}/acme/new-nonce", base_url),
            "newAccount": format!("{}/acme/new-account", base_url),
            "newOrder": format!("{}/acme/new-order", base_url),
            "revokeCert": format!("{}/acme/revoke-cert", base_url),
            "meta": {
                "caaIdentities": ["quantumtrust.network"],
                "pqSignatureSuite": "FIPS-204 ML-DSA-65 (RFC 9881 OID 2.16.840.1.101.3.4.3.18)",
                "fastConsensusPlane": "43-of-64 Two-Round Rejection-Free Lattice Ring + PQ-ICCSA",
                "vetKdPlane": "9-of-13 Amber/BCHK+ Homomorphic Transport-Blinded PQ-vetKD",
                "cqrpMtcTreeHead": format!("{}/pki/mtc/tree-head", base_url),
            }
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &dir);
        return;
    }

    if req.path == "/acme/new-nonce" && (req.method == "HEAD" || req.method == "GET") {
        let nonce = shared_state.lock().unwrap().issue_nonce();
        let (code, msg) = if req.method == "HEAD" {
            (200, "OK")
        } else {
            (204, "No Content")
        };
        write_http_response(
            &mut stream,
            code,
            msg,
            "text/plain",
            &[("Replay-Nonce", nonce)],
            &[],
        );
        return;
    }

    if req.method == "GET" && req.path == "/pki/mtc/tree-head" {
        let st = shared_state.lock().unwrap();
        let body = serde_json::to_vec_pretty(&serde_json::json!({
            "rootPublicKeyHex": hex::encode(st.root_pk_bytes),
            "signedTreeHead": st.latest_mtc_tree_head,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path == "/pki/root.pem" {
        let pem = to_pem("CERTIFICATE", &shared_state.lock().unwrap().root_cert_der);
        write_http_response(&mut stream, 200, "OK", "application/x-pem-file", &[], pem.as_bytes());
        return;
    }

    if req.method == "GET" && req.path == "/pki/crl.pem" {
        let pem = to_pem("X509 CRL", &shared_state.lock().unwrap().latest_crl_der);
        write_http_response(&mut stream, 200, "OK", "application/pkix-crl", &[], pem.as_bytes());
        return;
    }

    if req.method == "GET" && req.path == "/pki/consensus-pk" {
        let body = serde_json::to_vec(&shared_state.lock().unwrap().fast_consensus.pk).unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path == "/pki/vetkd/mpk" {
        let body = serde_json::to_vec(&shared_state.lock().unwrap().vetkd_mpk).unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path.starts_with("/pki/iccsa/credential/") {
        let hex_uri = req.path.strip_prefix("/pki/iccsa/credential/").unwrap();
        let Ok(uri_bytes) = hex::decode(hex_uri) else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"bad hex uri");
            return;
        };
        let uri = String::from_utf8_lossy(&uri_bytes).to_string();
        let st = shared_state.lock().unwrap();
        let Some(&smt_key) = st.iccsa_uri_index.get(&uri) else {
            write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"identity not found");
            return;
        };
        let rec = &st.smt_ct.records[&smt_key];
        let proof = st.smt_ct.generate_proof(&smt_key);
        let blk_sig = st.block_consensus_sigs[&st.smt_ct.block_height].clone();
        let cred = PqIccsaCredential {
            identity_uri: rec.subject_dn.clone(),
            record_serial_hex: hex::encode(&rec.serial_bytes),
            spki_sha256_hex: hex::encode(rec.spki_sha256),
            logged_at_height: rec.logged_at_height,
            updated_at_height: rec.updated_at_height,
            is_active: rec.status == CertLifecycleStatus::Active,
            smt_proof_hex: hex::encode(proof.to_bytes()),
            block_consensus_sig: blk_sig,
        };
        let body = serde_json::to_vec(&cred).unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path == "/pki/status" {
        let (height, state_root, blocks_len, rem_bundles, consensus_certs, nodes) = {
            let st = shared_state.lock().unwrap();
            (
                st.smt_ct.block_height,
                hex::encode(st.smt_ct.root()),
                st.blocks.len(),
                st.public_bundle_queue.len(),
                st.block_consensus_sigs.len(),
                st.p2p_cluster.query_cluster_health(),
            )
        };
        let body = serde_json::to_vec_pretty(&json!({
            "chainHeight": height,
            "sparseMerkleCtRoot": state_root,
            "finalizedBlocks": blocks_len,
            "fastPlaneCertifiedBlocks": consensus_certs,
            "fastPlaneValidatorQuorum": "43-of-64 (0% rejection abort)",
            "gatewayHoldsSecretShares": false,
            "remainingPreSignatureBundles": rem_bundles,
            "p2pReplicaNodes": nodes,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method != "POST" {
        write_http_response(&mut stream, 405, "Method Not Allowed", "text/plain", &[], b"POST required");
        return;
    }

    // Fast-Plane Native Identity Registration (`POST /pki/iccsa/register`)
    if req.path == "/pki/iccsa/register" {
        let Ok(reg_req) = serde_json::from_slice::<IccsaRegisterRequest>(&req.body) else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"bad json");
            return;
        };
        let Ok(spki_vec) = hex::decode(&reg_req.spki_sha256_hex) else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"bad spki hex");
            return;
        };
        let Ok(spki_sha256) = spki_vec.as_slice().try_into() else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"need 32B spki hash");
            return;
        };

        let mut st = shared_state.lock().unwrap();
        let serial_u32 = st.next_serial;
        st.next_serial += 1;
        let serial_be = serial_u32.to_be_bytes().to_vec();
        let smt_key = cert_smt_key(&st.ica_ski, &serial_be);
        let new_height = st.smt_ct.block_height + 1;

        let rec = CtCertRecord {
            serial_bytes: serial_be.clone(),
            subject_dn: reg_req.identity_uri.clone(),
            spki_sha256,
            logged_at_height: new_height,
            updated_at_height: new_height,
            status: CertLifecycleStatus::Active,
        };
        let state_root = st.smt_ct.upsert_record(smt_key, rec, new_height);
        st.iccsa_uri_index.insert(reg_req.identity_uri.clone(), smt_key);
        let proof = st.smt_ct.generate_proof(&smt_key);

        let active_cnt = st
            .smt_ct
            .records
            .values()
            .filter(|r| r.status == CertLifecycleStatus::Active)
            .count();
        let rev_cnt = st.smt_ct.records.len() - active_cnt;
        st.blocks.push(PkiBlockHeader {
            height: new_height,
            smt_ct_state_root: state_root,
            active_certs: active_cnt,
            revoked_certs: rev_cnt,
        });

        // Certify new state root in 1 online round via `43-of-64` Fast Consensus Plane!
        let blk_sig = st.certify_state_root_fast_plane(new_height, state_root);
        let cred = PqIccsaCredential {
            identity_uri: reg_req.identity_uri,
            record_serial_hex: hex::encode(serial_be),
            spki_sha256_hex: hex::encode(spki_sha256),
            logged_at_height: new_height,
            updated_at_height: new_height,
            is_active: true,
            smt_proof_hex: hex::encode(proof.to_bytes()),
            block_consensus_sig: blk_sig,
        };
        let body = serde_json::to_vec(&cred).unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    // `PQ-vetKD` Live Networked 9-of-13 Threshold Key Derivation (`POST /pki/vetkd/derive`)
    if req.path == "/pki/vetkd/derive" {
        let Ok(vreq) = serde_json::from_slice::<VetKdDeriveHttpRequest>(&req.body) else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"bad vetkd json");
            return;
        };
        let session_id = {
            let mut st = shared_state.lock().unwrap();
            let sid = st.next_vetkd_session;
            st.next_vetkd_session += 1;
            sid
        };
        let signer_set: Vec<NodeId> = (1..=9).collect();
        let agg_res = {
            let st = shared_state.lock().unwrap();
            st.p2p_cluster.request_vetkd_aggregated_share(
                session_id,
                &vreq.canister_scope,
                &vreq.identity,
                &signer_set,
                &vreq.u_vec,
                &vreq.transport_public_key,
            )
        };
        match agg_res {
            Ok(agg) => {
                let body = serde_json::to_vec(&agg).unwrap();
                write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
            }
            Err(e) => {
                write_http_response(&mut stream, 500, "Internal Error", "text/plain", &[], e.as_bytes());
            }
        }
        return;
    }

    // Standard RFC 8555 ACME v2 Routes below:
    if req.path == "/acme/new-account" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, true) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::NewOrJwk { jwk, pk_bytes } = caller else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "new-account requires jwk",
            );
            return;
        };
        let req_json: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        let contacts: Vec<String> = req_json["contact"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let thumbprint = jwk.rfc7638_thumbprint();
        if let Some(existing) = st
            .accounts
            .values()
            .find(|a| a.thumbprint == thumbprint)
            .cloned()
        {
            let loc = format!("{}/acme/acct/{}", st.base_url, existing.account_id);
            let nonce = st.issue_nonce();
            let resp = serde_json::to_vec_pretty(&json!({
                "status": "valid",
                "contact": existing.contacts,
                "orders": format!("{}/acme/acct/{}/orders", st.base_url, existing.account_id),
            }))
            .unwrap();
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                &[("Replay-Nonce", nonce), ("Location", loc)],
                &resp,
            );
            return;
        }

        let acct_id = st.random_id("acct");
        let acct = AcmeAccount {
            account_id: acct_id.clone(),
            jwk,
            pk_bytes,
            thumbprint: thumbprint.clone(),
            contacts: contacts.clone(),
        };
        st.accounts.insert(acct_id.clone(), acct);
        let loc = format!("{}/acme/acct/{}", st.base_url, acct_id);
        let nonce = st.issue_nonce();
        let resp = serde_json::to_vec_pretty(&json!({
            "status": "valid",
            "contact": contacts,
            "jwkThumbprint": thumbprint,
        }))
        .unwrap();
        write_http_response(
            &mut stream,
            201,
            "Created",
            "application/json",
            &[("Replay-Nonce", nonce), ("Location", loc)],
            &resp,
        );
        return;
    }

    if req.path == "/acme/new-order" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        let domains: Vec<String> = body_val["identifiers"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter(|i| i["type"].as_str() == Some("dns"))
                    .filter_map(|i| i["value"].as_str().map(|s| s.to_lowercase()))
                    .collect()
            })
            .unwrap_or_default();

        if domains.is_empty() {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "at least one dns identifier required",
            );
            return;
        }

        let order_id = st.random_id("ord");
        let mut authz_ids = Vec::with_capacity(domains.len());
        for dom in &domains {
            let authz_id = st.random_id("authz");
            let chall_id = st.random_id("chall");
            let mut tok_bytes = [0u8; 24];
            st.rng.fill(&mut tok_bytes);
            let token = URL_SAFE_NO_PAD.encode(tok_bytes);

            st.chall_to_authz.insert(chall_id.clone(), authz_id.clone());
            st.authzs.insert(
                authz_id.clone(),
                AcmeAuthz {
                    authz_id: authz_id.clone(),
                    order_id: order_id.clone(),
                    account_id: acct.account_id.clone(),
                    domain: dom.clone(),
                    status: "pending".into(),
                    chall_id,
                    token,
                    chall_status: "pending".into(),
                    attestations: Vec::new(),
                },
            );
            authz_ids.push(authz_id);
        }

        let order = AcmeOrder {
            order_id: order_id.clone(),
            account_id: acct.account_id,
            domains,
            status: "pending".into(),
            authz_ids,
            cert_id: None,
        };
        let resp_val = format_order_json(&st.base_url, &order);
        let loc = format!("{}/acme/order/{}", st.base_url, order_id);
        st.orders.insert(order_id, order);
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            201,
            "Created",
            "application/json",
            &[("Replay-Nonce", nonce), ("Location", loc)],
            &serde_json::to_vec_pretty(&resp_val).unwrap(),
        );
        return;
    }

    if let Some(authz_id) = req.path.strip_prefix("/acme/authz/") {
        let mut st = shared_state.lock().unwrap();
        let (caller, _) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Some(authz) = st.authzs.get(authz_id).cloned() else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "authz not found");
            return;
        };
        if authz.account_id != acct.account_id {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
            return;
        }
        let chall_url = format!("{}/acme/chall/{}", st.base_url, authz.chall_id);
        let nonce = st.issue_nonce();
        let resp = serde_json::to_vec_pretty(&json!({
            "status": authz.status,
            "identifier": { "type": "dns", "value": authz.domain },
            "challenges": [{
                "type": "http-01",
                "url": chall_url,
                "status": authz.chall_status,
                "token": authz.token,
            }],
            "qtnDacmeValidations": authz.attestations.len(),
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[("Replay-Nonce", nonce)], &resp);
        return;
    }

    if let Some(chall_id) = req.path.strip_prefix("/acme/chall/") {
        let (order_id, authz_id, domain, token, expected_ka, target_addr, threshold) = {
            let mut st = shared_state.lock().unwrap();
            let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
                Ok(v) => v,
                Err((c, t, d)) => {
                    send_acme_problem(&mut stream, &mut st, c, &t, &d);
                    return;
                }
            };
            let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
                return;
            };
            let Some(aid) = st.chall_to_authz.get(chall_id).cloned() else {
                send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "challenge not found");
                return;
            };
            let authz = st.authzs.get(&aid).cloned().unwrap();
            if authz.account_id != acct.account_id {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
                return;
            }
            let p_json: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
            let port = p_json["http01Port"]
                .as_u64()
                .map(|p| p as u16)
                .unwrap_or(st.default_http01_port);
            let ka = format!("{}.{}", authz.token, acct.thumbprint);
            (
                authz.order_id,
                aid,
                authz.domain,
                authz.token,
                ka,
                format!("127.0.0.1:{}", port),
                st.ica_transcript.threshold,
            )
        };

        let attestations = {
            let st = shared_state.lock().unwrap();
            st.p2p_cluster.broadcast_verify_http01(
                &order_id,
                &domain,
                &target_addr,
                &token,
                &expected_ka,
            )
        };

        let mut st = shared_state.lock().unwrap();
        if attestations.len() < threshold {
            if let Some(az) = st.authzs.get_mut(&authz_id) {
                az.status = "invalid".into();
                az.chall_status = "invalid".into();
            }
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:incorrectResponse",
                &format!(
                    "dACME BFT quorum failed: only {}/{} validator nodes verified HTTP-01 challenge",
                    attestations.len(),
                    threshold
                ),
            );
            return;
        }

        let chall_url = format!("{}/acme/chall/{}", st.base_url, chall_id);
        let authz_url = format!("{}/acme/authz/{}", st.base_url, authz_id);
        {
            let az = st.authzs.get_mut(&authz_id).unwrap();
            az.status = "valid".into();
            az.chall_status = "valid".into();
            az.attestations = attestations.clone();
        }

        let all_valid = {
            let ord = &st.orders[&order_id];
            ord.authz_ids.iter().all(|id| st.authzs[id].status == "valid")
        };
        if all_valid {
            st.orders.get_mut(&order_id).unwrap().status = "ready".into();
        }

        let nonce = st.issue_nonce();
        let resp = serde_json::to_vec_pretty(&json!({
            "type": "http-01",
            "url": chall_url,
            "status": "valid",
            "token": token,
            "validatedByNodes": attestations.iter().map(|a| a.node_id).collect::<Vec<_>>(),
        }))
        .unwrap();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce), ("Link", format!("<{}>;rel=\"up\"", authz_url))],
            &resp,
        );
        return;
    }

    if let Some(order_id) = req.path.strip_prefix("/acme/finalize/") {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Some(order) = st.orders.get(order_id).cloned() else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "order not found");
            return;
        };
        if order.account_id != acct.account_id {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
            return;
        }
        if order.status != "ready" {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:orderNotReady",
                &format!("order status is '{}', expected 'ready'", order.status),
            );
            return;
        }

        let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        let Some(csr_b64) = body_val["csr"].as_str() else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "missing csr field");
            return;
        };
        let Ok(csr_der) = URL_SAFE_NO_PAD.decode(csr_b64) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "invalid base64url csr");
            return;
        };

        let verified_csr = match parse_and_verify_mldsa65_csr(&csr_der) {
            Ok(c) => c,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badCSR", &e);
                return;
            }
        };

        let mut csr_domains = verified_csr.dns_sans.clone();
        csr_domains.sort();
        csr_domains.dedup();
        let mut ord_domains = order.domains.clone();
        ord_domains.sort();
        ord_domains.dedup();
        if csr_domains != ord_domains {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                &format!(
                    "CSR DNS SANs {:?} do not match dACME authorized identifiers {:?}",
                    csr_domains, ord_domains
                ),
            );
            return;
        }

        let first_authz = &st.authzs[&order.authz_ids[0]];
        let signer_set: Vec<NodeId> = first_authz
            .attestations
            .iter()
            .map(|a| a.node_id)
            .take(st.ica_transcript.threshold)
            .collect();

        let serial_u32 = st.next_serial;
        st.next_serial += 1;
        let serial_be = serial_u32.to_be_bytes().to_vec();

        let new_height = st.smt_ct.block_height + 1;
        let spki_sha256: Hash256 =
            Sha256::digest(encode_spki_ml_dsa_65(&verified_csr.subject_pk)).into();
        let smt_key = cert_smt_key(&st.ica_ski, &serial_be);
        let rec = CtCertRecord {
            serial_bytes: serial_be.clone(),
            subject_dn: verified_csr.subject.display_dn(),
            spki_sha256,
            logged_at_height: new_height,
            updated_at_height: new_height,
            status: CertLifecycleStatus::Active,
        };
        let state_root = st.smt_ct.upsert_record(smt_key, rec, new_height);
        for d in &verified_csr.dns_sans {
            st.iccsa_uri_index.insert(format!("dns:{}", d), smt_key);
        }
        let smt_proof = st.smt_ct.generate_proof(&smt_key);
        let active_cnt = st
            .smt_ct
            .records
            .values()
            .filter(|r| r.status == CertLifecycleStatus::Active)
            .count();
        let rev_cnt = st.smt_ct.records.len() - active_cnt;
        st.blocks.push(PkiBlockHeader {
            height: new_height,
            smt_ct_state_root: state_root,
            active_certs: active_cnt,
            revoked_certs: rev_cnt,
        });
        st.certify_state_root_fast_plane(new_height, state_root);

        let tbs_der = build_tbs_certificate_der(&TbsCertParams {
            serial_be,
            issuer: st.ica_dn.clone(),
            subject: verified_csr.subject,
            not_before_utc: "261205000000Z".into(),
            not_after_utc: "270305000000Z".into(),
            subject_pk: verified_csr.subject_pk,
            issuer_ski: st.ica_ski,
            profile: CertProfile::EndEntityTlsAndEmail,
            dns_sans: verified_csr.dns_sans,
            email_sans: verified_csr.email_sans,
            smt_ct_proof_bytes: Some(smt_proof.to_bytes()),
        });

        let (sig_bytes, _win_slot) = match st.p2p_threshold_sign_tbs(&signer_set, &tbs_der) {
            Ok(s) => s,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                return;
            }
        };

        let leaf_der = assemble_x509_certificate_der(&tbs_der, &sig_bytes);
        let full_chain_pem = format!(
            "{}{}{}",
            to_pem("CERTIFICATE", &leaf_der),
            to_pem("CERTIFICATE", &st.ica_cert_der),
            to_pem("CERTIFICATE", &st.root_cert_der)
        );

        let cert_id = st.random_id("cert");
        st.issued_certs_pem_chain.insert(cert_id.clone(), full_chain_pem);
        let base_url = st.base_url.clone();
        let resp_val = {
            let ord_mut = st.orders.get_mut(order_id).unwrap();
            ord_mut.status = "valid".into();
            ord_mut.cert_id = Some(cert_id);
            format_order_json(&base_url, ord_mut)
        };
        let loc = format!("{}/acme/order/{}", base_url, order_id);
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce), ("Location", loc)],
            &serde_json::to_vec_pretty(&resp_val).unwrap(),
        );
        return;
    }

    if let Some(order_id) = req.path.strip_prefix("/acme/order/") {
        let mut st = shared_state.lock().unwrap();
        if let Err((c, t, d)) = verify_acme_jws(&mut st, &req.path, &req.body, false) {
            send_acme_problem(&mut stream, &mut st, c, &t, &d);
            return;
        }
        let Some(ord) = st.orders.get(order_id).cloned() else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "order not found");
            return;
        };
        let resp_val = format_order_json(&st.base_url, &ord);
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &serde_json::to_vec_pretty(&resp_val).unwrap(),
        );
        return;
    }

    if let Some(cert_id) = req.path.strip_prefix("/acme/cert/") {
        let mut st = shared_state.lock().unwrap();
        if let Err((c, t, d)) = verify_acme_jws(&mut st, &req.path, &req.body, false) {
            send_acme_problem(&mut stream, &mut st, c, &t, &d);
            return;
        }
        let Some(pem_chain) = st.issued_certs_pem_chain.get(cert_id).cloned() else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "certificate not found");
            return;
        };
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/pem-certificate-chain",
            &[("Replay-Nonce", nonce)],
            pem_chain.as_bytes(),
        );
        return;
    }

    if req.path == "/acme/revoke-cert" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, true) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };

        let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        let Some(cert_b64) = body_val["certificate"].as_str() else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "missing certificate field");
            return;
        };
        let reason_code = body_val["reason"].as_u64().unwrap_or(0) as u8;
        let Ok(cert_der) = URL_SAFE_NO_PAD.decode(cert_b64) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "invalid base64url certificate");
            return;
        };
        let (serial_be, cert_pk) = match parse_x509_cert_serial_and_pk(&cert_der) {
            Ok(v) => v,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", &e);
                return;
            }
        };

        if let VerifiedJwsCaller::NewOrJwk { pk_bytes, .. } = caller {
            if pk_bytes != cert_pk {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "JWK does not match certificate public key",
                );
                return;
            }
        }

        let smt_key = cert_smt_key(&st.ica_ski, &serial_be);
        let new_height = st.smt_ct.block_height + 1;
        let Ok(state_root) = st.smt_ct.revoke_certificate(&smt_key, reason_code, new_height) else {
            send_acme_problem(
                &mut stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "certificate not found in Sparse Merkle CT state tree",
            );
            return;
        };

        let active_cnt = st
            .smt_ct
            .records
            .values()
            .filter(|r| r.status == CertLifecycleStatus::Active)
            .count();
        let rev_cnt = st.smt_ct.records.len() - active_cnt;
        st.blocks.push(PkiBlockHeader {
            height: new_height,
            smt_ct_state_root: state_root,
            active_certs: active_cnt,
            revoked_certs: rev_cnt,
        });
        st.certify_state_root_fast_plane(new_height, state_root);

        let mut revoked_entries = Vec::new();
        for rec in st.smt_ct.records.values() {
            if let CertLifecycleStatus::Revoked { reason_code: rc } = rec.status {
                revoked_entries.push(RevokedEntry {
                    serial_be: rec.serial_bytes.clone(),
                    revocation_utc: "261206110000Z".into(),
                    reason_code: rc,
                });
            }
        }

        let tbs_crl = build_tbs_crl_der(
            &st.ica_dn,
            &st.ica_ski,
            "261206110000Z",
            "261213110000Z",
            new_height,
            &revoked_entries,
        );
        let signer_set: Vec<NodeId> = (1..=9).collect();
        let (crl_sig, _) = match st.p2p_threshold_sign_tbs(&signer_set, &tbs_crl) {
            Ok(s) => s,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                return;
            }
        };
        st.latest_crl_der = assemble_x509_crl_der(&tbs_crl, &crl_sig);

        let nonce = st.issue_nonce();
        write_http_response(&mut stream, 200, "OK", "application/json", &[("Replay-Nonce", nonce)], b"");
        return;
    }

    let mut st = shared_state.lock().unwrap();
    send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "unknown ACME endpoint");
}
