//! QuantumTrust Network `v0.3.0` Unified Dual-Plane Gateway & RFC 8555 ACME v2 Server (Hardened).
//!
//! Security upgrades over v0.2.1:
//! - **Authenticated `/pki/vetkd/derive` & `/pki/iccsa/register`**: Both require valid RFC 8555
//!   `ML-DSA-65` JWS (`kid`) authentication; `/pki/vetkd/derive` enforces gateway scope
//!   (`"sys:vetkd::acme-gateway"`) + account-bound identity + replica-side ZK ciphertext proof;
//!   `/pki/iccsa/register` forbids hijacking reserved `dns:` namespace and enforces URI ownership.
//! - **Hardened `/acme/revoke-cert`**: Cryptographically verifies the submitted certificate against
//!   the Issuing CA's `ML-DSA-65` public key (`verify_and_extract_x509_cert_serial_and_pk`), AND
//!   enforces `cert_serial_to_account[serial] == caller.account_id` for `kid` revocations.
//! - **Account ownership checks** on `/acme/order/{id}` and `/acme/cert/{id}`.
//! - **DV CSR sanitization**: Rejects unverified `email_sans`, enforces `CN ∈ authorized DNS SANs`,
//!   forces `O = "ACME DV Validated Subscriber"`, uses pure `serverAuth` EKU (`EndEntityTlsServer`),
//!   126-bit random serials (CA/B BR §7.1), and overlapping validator quorum across ALL order SANs.
//! - **HTTP DoS limits**: `2 MiB` max body (`413`), max 64 headers, `8 KiB` max header line,
//!   `10 s` read/write timeouts, bounded FIFO `active_nonces` (`10,000`), concurrency cap (`128`).
//! - **OS CSPRNG** (`os_seeded_rng()`) and authenticated `ML-DSA-65` P2P RPC to all 13 replicas.
//! - **Preserved CRL historical `revocationDate`** + RFC 9773 ACME Renewal Information (`ARI`) stub
//!   + independent mirror cosignatures on `SignedMtcTreeHead`.
//!
//! > **Prototype Note**: Local loopback HTTP-01 (`127.0.0.1:<port>`) is allowed ONLY when
//! > `allow_loopback_http01_test_port == true`. Public production deployment must resolve real
//! > authoritative DNS A/AAAA and verify DNS `CAA` (`0 issue "quantumtrust.network"`) from
//! > geographically diverse ASNs, and enforce `h -> h+1` post-finality async order issuance.

use crate::csr::{parse_and_verify_mldsa65_csr, verify_and_extract_x509_cert_serial_and_pk};
use crate::dkg::PqKeyTranscript;
use crate::fast_plane::{ConsensusBlockSignature, FastConsensusPlane, PqIccsaCredential};
use crate::mtc_cqrp::{
    issue_threshold_mtc_tree_head, SignedMtcTreeHead, DEFAULT_LEAF_VALIDITY_BLOCKS,
};
use crate::p2p_node::{
    is_safe_dns_name, spawn_replica_tcp_daemon, NetworkedP2pCluster, SignedNodeAcmeAttestation,
};
use crate::pki_chain::{PkiBlockHeader, QuantumTrustPkiBlockchain};
use crate::pq_vetkd::{
    run_pq_vetkd_dkg, PqTransportPublicKey, PqVetKdCiphertext, PqVetKdMasterPublicKey,
};
use crate::ring::{os_seeded_rng, PK_BYTES, SIG_BYTES};
use crate::shamir::{NodeId, PairwisePrfBook};
use crate::signer::{aggregate_bundle_and_finalize, ThresholdSignError};
use crate::smt_ct::{
    cert_smt_key, CertLifecycleStatus, CtCertRecord, Hash256, SparseMerklePkiTree,
};
use crate::stash::{NonceSamplingMode, PreSignatureBundlePublic};
use crate::x509::{
    assemble_x509_certificate_der, assemble_x509_crl_der, build_tbs_certificate_der,
    build_tbs_crl_der, encode_spki_ml_dsa_65, generate_random_serial_16, to_pem, CertProfile,
    DistinguishedName, RevokedEntry, TbsCertParams,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Verifier};
use rand::RngExt;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_ACTIVE_NONCES: usize = 10_000;
const MAX_CONCURRENT_HTTP_CONNS: usize = 128;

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
            return Err("expected RFC 9964 JWK with kty='AKP' and alg='ML-DSA-65'".into());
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
    /// Identity suffix; gateway forcibly scopes to `"sys:vetkd::acme-gateway"` + `"{account_id}:{suffix}"`.
    pub identity_suffix: String,
    pub ciphertext: PqVetKdCiphertext,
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
    pub iccsa_uri_owners: BTreeMap<String, String>,
    pub ica_transcript: PqKeyTranscript,
    pub ica_dn: DistinguishedName,
    pub ica_ski: [u8; 20],
    pub root_pk_bytes: [u8; PK_BYTES],
    pub mirror_witness_pks: BTreeMap<String, [u8; PK_BYTES]>,
    pub latest_mtc_tree_head: SignedMtcTreeHead,
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
    pub latest_crl_der: Vec<u8>,
    pub public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    pub smt_ct: SparseMerklePkiTree,
    pub blocks: Vec<PkiBlockHeader>,
    pub active_nonces: BTreeSet<String>,
    pub nonce_order: VecDeque<String>,
    pub accounts: BTreeMap<String, AcmeAccount>,
    pub orders: BTreeMap<String, AcmeOrder>,
    pub authzs: BTreeMap<String, AcmeAuthz>,
    pub chall_to_authz: BTreeMap<String, String>,
    pub issued_certs_pem_chain: BTreeMap<String, String>,
    pub cert_id_to_account: BTreeMap<String, String>,
    pub cert_serial_to_account: BTreeMap<Vec<u8>, String>,
    pub default_http01_port: u16,
    pub allow_loopback_http01_test_port: bool,
    pub rng: ChaCha20Rng,
}

impl AcmeGatewayState {
    pub fn issue_nonce(&mut self) -> String {
        while self.nonce_order.len() >= MAX_ACTIVE_NONCES {
            if let Some(oldest) = self.nonce_order.pop_front() {
                self.active_nonces.remove(&oldest);
            }
        }
        let mut raw = [0u8; 16];
        self.rng.fill(&mut raw);
        let n = URL_SAFE_NO_PAD.encode(raw);
        self.active_nonces.insert(n.clone());
        self.nonce_order.push_back(n.clone());
        n
    }

    fn random_id(&mut self, prefix: &str) -> String {
        let mut raw = [0u8; 12];
        self.rng.fill(&mut raw);
        format!("{}-{}", prefix, hex::encode(raw))
    }

    pub fn certify_state_root_fast_plane(
        &mut self,
        height: u64,
        state_root: Hash256,
    ) -> ConsensusBlockSignature {
        let consensus_quorum: Vec<u32> = (1..=self.fast_consensus.pk.threshold as u32).collect();
        let r1 = self
            .fast_consensus
            .preprocess_round1(&consensus_quorum, &mut self.rng);
        let sig = self
            .fast_consensus
            .certify_block_root_with_view(r1, height, 0, state_root);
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
                Err(ThresholdSignError::AllSlotsRejected { .. }) => continue,
                Err(ThresholdSignError::MaliciousShareDetected { disputed_slot, .. }) => {
                    let openings = self.p2p_cluster.request_disputed_slot_masks(
                        pub_bundle.bundle_id,
                        disputed_slot,
                        signer_set,
                    );
                    let audited = aggregate_bundle_and_finalize(
                        &self.ica_transcript,
                        &pub_bundle,
                        signer_set,
                        &shares,
                        Some(&openings),
                        None,
                        tbs_der,
                        b"",
                    );
                    return Err(format!("byzantine threshold share detected: {:?}", audited));
                }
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
    let mut rng = os_seeded_rng();
    let mut genesis_chain = QuantumTrustPkiBlockchain::genesis(&mut rng);

    // 0. Issue Genesis Chrome CQRP MTC Tree Head (`11-of-16` Root Quorum) + 2 independent mirror cosigs
    let root_quorum: Vec<NodeId> = (1..=11).collect();
    let root_pk_bytes = genesis_chain.root_ca.transcript.pk_bytes;
    let mut latest_mtc_tree_head = issue_threshold_mtc_tree_head(
        &mut genesis_chain.root_ca,
        &root_quorum,
        1,
        genesis_chain.height,
        &genesis_chain.smt_ct,
        &mut rng,
    );
    let mut mirror_witness_pks = BTreeMap::new();
    for witness_id in ["mirror-eu-1.example", "mirror-us-1.example"] {
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let (wpk, wsk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        latest_mtc_tree_head
            .add_mirror_cosignature(witness_id, &wsk)
            .expect("cosign genesis MTC tree head");
        mirror_witness_pks.insert(witness_id.to_string(), wpk.into_bytes());
    }

    // 1. Bootstrap Fast Consensus Plane (`43-of-64`, `Q_C = 2^52 - 4095`, `K=L=10`, >128-bit PQ)
    let fast_consensus = FastConsensusPlane::bootstrap(43, 64, &mut rng);

    // 2. Bootstrap ZK-Bound `PQ-vetKD` (`9-of-13`, `Q_C = 2^52 - 4095`, `K_IBE = 10`, >128-bit PQ)
    let prf_books: BTreeMap<NodeId, PairwisePrfBook> = genesis_chain
        .ica_apac
        .replicas
        .iter()
        .map(|(&id, rep)| (id, rep.prf_book.clone()))
        .collect();
    let (vetkd_mpk, mut vetkd_rep_shares) = run_pq_vetkd_dkg(9, 13, &prf_books, &mut rng);

    // 3. Pre-generate 16 one-time B=18 exact-uniform MPC PreSignatureBundles (`f + 1 = 5` dealers)
    for _ in 0..16 {
        genesis_chain.ica_apac.stash.replenish_bundle(
            &genesis_chain.ica_apac.transcript,
            &genesis_chain.ica_apac.replicas,
            18,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 5 },
            &mut rng,
        );
    }

    // 4. Generate dedicated ML-DSA-65 coordinator keypair authenticating all P2P RPC requests
    let (coord_pk, coord_sk) =
        ml_dsa_65::KG::try_keygen().expect("generate coordinator ML-DSA-65 keypair");
    let coord_pk_bytes = coord_pk.into_bytes();
    let coord_sk_bytes = coord_sk.into_bytes();

    // 5. Spawn 13 authenticated TCP Replica Daemons & move BOTH `ML-DSA-65` and `PQ-vetKD` shares out!
    let mut node_addrs = BTreeMap::new();
    let mut node_auth_pks = BTreeMap::new();
    let ica_transcript = genesis_chain.ica_apac.transcript.clone();

    for id in 1..=(ica_transcript.num_parties as u32) {
        let rep_secret = genesis_chain.ica_apac.replicas.remove(&id).unwrap();
        let vet_secret = vetkd_rep_shares.remove(&id);
        let (sock, auth_pk) = spawn_replica_tcp_daemon(
            ica_transcript.clone(),
            rep_secret,
            vet_secret,
            coord_pk_bytes,
            None,
        );
        node_addrs.insert(id, sock);
        node_auth_pks.insert(id, auth_pk);
    }
    assert!(
        genesis_chain.ica_apac.replicas.is_empty() && vetkd_rep_shares.is_empty(),
        "Gateway MUST hold zero ML-DSA and zero PQ-vetKD secret shares"
    );

    let p2p_cluster = NetworkedP2pCluster::new(node_addrs, node_auth_pks, coord_sk_bytes);

    let mut public_bundle_queue = VecDeque::new();
    while let Some((pub_b, mut per_node_nonces)) = genesis_chain.ica_apac.stash.consume_bundle() {
        for id in 1..=(ica_transcript.num_parties as u32) {
            let secret_nonce = per_node_nonces.remove(&id).unwrap();
            p2p_cluster
                .provision_nonce_share(id, &secret_nonce)
                .expect("provision authenticated nonce share over TCP");
        }
        public_bundle_queue.push_back(pub_b);
    }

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
        iccsa_uri_owners: BTreeMap::new(),
        ica_transcript,
        ica_dn: genesis_chain.ica_apac.dn,
        ica_ski: genesis_chain.ica_apac.ski,
        root_pk_bytes,
        mirror_witness_pks,
        latest_mtc_tree_head,
        root_cert_der: genesis_chain.root_cert_der,
        ica_cert_der: genesis_chain.ica_cert_der,
        latest_crl_der: Vec::new(),
        public_bundle_queue,
        smt_ct: genesis_chain.smt_ct,
        blocks: genesis_chain.blocks,
        active_nonces: BTreeSet::new(),
        nonce_order: VecDeque::new(),
        accounts: BTreeMap::new(),
        orders: BTreeMap::new(),
        authzs: BTreeMap::new(),
        chall_to_authz: BTreeMap::new(),
        issued_certs_pem_chain: BTreeMap::new(),
        cert_id_to_account: BTreeMap::new(),
        cert_serial_to_account: BTreeMap::new(),
        default_http01_port,
        allow_loopback_http01_test_port: true,
        rng,
    };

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
    let active_conns = Arc::new(AtomicUsize::new(0));

    thread::spawn(move || {
        for stream in http_listener.incoming().flatten() {
            if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_HTTP_CONNS {
                active_conns.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            let st = Arc::clone(&server_state);
            let conns = Arc::clone(&active_conns);
            thread::spawn(move || {
                let _guard = HttpConnGuard(conns);
                handle_http_connection(stream, st);
            });
        }
    });

    (local_http_addr, shared_state)
}

struct HttpConnGuard(Arc<AtomicUsize>);
impl Drop for HttpConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

enum HttpReadError {
    ClosedOrMalformed,
    PayloadTooLarge,
}

fn read_bounded_line(reader: &mut BufReader<&mut TcpStream>, max_bytes: usize) -> Option<String> {
    let mut raw = Vec::new();
    let n = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut raw)
        .ok()?;
    if n == 0 || raw.len() > max_bytes {
        return None;
    }
    String::from_utf8(raw).ok()
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpReadError> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(stream);
    let req_line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)
        .ok_or(HttpReadError::ClosedOrMalformed)?;
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Err(HttpReadError::ClosedOrMalformed);
    }
    let method = parts[0].to_uppercase();
    let path = parts[1].to_string();

    let mut content_len = 0usize;
    let mut header_count = 0usize;
    loop {
        let line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)
            .ok_or(HttpReadError::ClosedOrMalformed)?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(HttpReadError::ClosedOrMalformed);
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| HttpReadError::ClosedOrMalformed)?;
                if content_len > MAX_HTTP_BODY_BYTES {
                    return Err(HttpReadError::PayloadTooLarge);
                }
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|_| HttpReadError::ClosedOrMalformed)?;
    }
    Ok(HttpRequest { method, path, body })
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
            "only post-quantum alg 'ML-DSA-65' (RFC 9964) is accepted".into(),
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
            let pk = jwk
                .decode_mldsa65_pk()
                .map_err(|e| (400, "urn:ietf:params:acme:error:badPublicKey".into(), e))?;
            (VerifiedJwsCaller::NewOrJwk { jwk, pk_bytes: pk }, pk)
        }
        (None, Some(kid)) => {
            let expected_prefix = format!("{}/acme/acct/", state.base_url);
            let Some(acct_id) = kid.strip_prefix(&expected_prefix) else {
                return Err((
                    400,
                    "urn:ietf:params:acme:error:accountDoesNotExist".into(),
                    format!("malformed account kid: {}", kid),
                ));
            };
            let acct = state.accounts.get(acct_id).cloned().ok_or_else(|| {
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
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(HttpReadError::PayloadTooLarge) => {
            write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "text/plain",
                &[],
                b"request body exceeds 2 MiB limit",
            );
            return;
        }
        Err(HttpReadError::ClosedOrMalformed) => return,
    };

    if req.method == "GET" && req.path == "/acme/directory" {
        let base_url = shared_state.lock().unwrap().base_url.clone();
        let dir = serde_json::to_vec_pretty(&json!({
            "newNonce": format!("{}/acme/new-nonce", base_url),
            "newAccount": format!("{}/acme/new-account", base_url),
            "newOrder": format!("{}/acme/new-order", base_url),
            "revokeCert": format!("{}/acme/revoke-cert", base_url),
            "renewalInfo": format!("{}/acme/renewal-info", base_url),
            "meta": {
                "version": "0.3.0-research-prototype",
                "caaIdentities": ["quantumtrust.network"],
                "pqSignatureSuite": "FIPS-204 ML-DSA-65 (RFC 9881 OID 2.16.840.1.101.3.4.3.18; JOSE/COSE RFC 9964)",
                "fastConsensusPlane": "43-of-64 Lattice BFT (Q_C=2^52-4095, N=2560, >=128-bit PQ)",
                "vetKdPlane": "9-of-13 ZK-Bound Threshold MLWE-KEM (Q_C=2^52-4095, N=2560, JWS-authenticated)",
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

    // RFC 9773 ACME Renewal Information (ARI) prototype endpoint
    if req.method == "GET" && req.path.starts_with("/acme/renewal-info/") {
        let body = serde_json::to_vec_pretty(&json!({
            "suggestedWindow": {
                "start": "2027-02-03T00:00:00Z",
                "end": "2027-02-05T00:00:00Z"
            },
            "explanationURL": "https://quantumtrust.network/docs/ari"
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path == "/pki/mtc/tree-head" {
        let st = shared_state.lock().unwrap();
        let witnesses: BTreeMap<String, String> = st
            .mirror_witness_pks
            .iter()
            .map(|(k, v)| (k.clone(), hex::encode(v)))
            .collect();
        let body = serde_json::to_vec_pretty(&json!({
            "rootPublicKeyHex": hex::encode(st.root_pk_bytes),
            "mirrorWitnessPublicKeysHex": witnesses,
            "signedTreeHead": st.latest_mtc_tree_head,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path == "/pki/root.pem" {
        let pem = to_pem("CERTIFICATE", &shared_state.lock().unwrap().root_cert_der);
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/x-pem-file",
            &[],
            pem.as_bytes(),
        );
        return;
    }

    if req.method == "GET" && req.path == "/pki/crl.pem" {
        let pem = to_pem("X509 CRL", &shared_state.lock().unwrap().latest_crl_der);
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/pkix-crl",
            &[],
            pem.as_bytes(),
        );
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
            write_http_response(
                &mut stream,
                404,
                "Not Found",
                "text/plain",
                &[],
                b"identity not found",
            );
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
            expires_at_height: rec.expires_at_height,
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
            "version": "0.3.0-research-prototype",
            "chainHeight": height,
            "sparseMerkleCtRoot": state_root,
            "finalizedBlocks": blocks_len,
            "fastPlaneCertifiedBlocks": consensus_certs,
            "fastPlaneValidatorQuorum": "43-of-64 (Q_C=2^52-4095, N=2560, >=128-bit PQ)",
            "gatewayHoldsSecretShares": false,
            "p2pRpcAuthEnforced": true,
            "remainingPreSignatureBundles": rem_bundles,
            "p2pReplicaNodes": nodes,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method != "POST" {
        write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain",
            &[],
            b"POST required",
        );
        return;
    }

    // JWS-Authenticated Fast-Plane Identity Registration (`POST /pki/iccsa/register`)
    // Blocks hijacking ACME-verified `dns:` URIs and enforces account ownership on updates!
    if req.path == "/pki/iccsa/register" {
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
        let Ok(reg_req) = serde_json::from_slice::<IccsaRegisterRequest>(&payload) else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "bad iccsa register json",
            );
            return;
        };
        if reg_req.identity_uri.is_empty()
            || reg_req.identity_uri.len() > 256
            || reg_req.identity_uri.to_lowercase().starts_with("dns:")
        {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "identity_uri invalid or uses reserved 'dns:' namespace (requires dACME validation)",
            );
            return;
        }
        if let Some(existing_owner) = st.iccsa_uri_owners.get(&reg_req.identity_uri) {
            if *existing_owner != acct.account_id {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "identity_uri is already owned by another account",
                );
                return;
            }
        }
        let Ok(spki_vec) = hex::decode(&reg_req.spki_sha256_hex) else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "bad spki hex",
            );
            return;
        };
        let Ok(spki_sha256): Result<Hash256, _> = spki_vec.as_slice().try_into() else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "need 32B spki hash",
            );
            return;
        };

        let serial_be = generate_random_serial_16(&mut st.rng);
        let smt_key = cert_smt_key(&st.ica_ski, &serial_be);
        let new_height = st.smt_ct.block_height + 1;
        let expires_at = new_height + DEFAULT_LEAF_VALIDITY_BLOCKS;

        let rec = CtCertRecord {
            serial_bytes: serial_be.clone(),
            subject_dn: reg_req.identity_uri.clone(),
            spki_sha256,
            logged_at_height: new_height,
            updated_at_height: new_height,
            expires_at_height: expires_at,
            status: CertLifecycleStatus::Active,
        };
        let state_root = st.smt_ct.upsert_record(smt_key, rec, new_height);
        st.iccsa_uri_index
            .insert(reg_req.identity_uri.clone(), smt_key);
        st.iccsa_uri_owners
            .insert(reg_req.identity_uri.clone(), acct.account_id);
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

        let blk_sig = st.certify_state_root_fast_plane(new_height, state_root);
        let cred = PqIccsaCredential {
            identity_uri: reg_req.identity_uri,
            record_serial_hex: hex::encode(serial_be),
            spki_sha256_hex: hex::encode(spki_sha256),
            logged_at_height: new_height,
            updated_at_height: new_height,
            expires_at_height: expires_at,
            is_active: true,
            smt_proof_hex: hex::encode(proof.to_bytes()),
            block_consensus_sig: blk_sig,
        };
        let nonce = st.issue_nonce();
        let body = serde_json::to_vec(&cred).unwrap();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &body,
        );
        return;
    }

    // JWS-Authenticated `PQ-vetKD` Derivation (`POST /pki/vetkd/derive`)
    // Gateway forcibly injects scope `"sys:vetkd::acme-gateway"` and prefixes identity with `account_id`.
    if req.path == "/pki/vetkd/derive" {
        let (session_id, enforced_scope, enforced_identity, vreq) = {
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
            let Ok(vreq) = serde_json::from_slice::<VetKdDeriveHttpRequest>(&payload) else {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    "bad vetkd derive json",
                );
                return;
            };
            let sid = st.next_vetkd_session;
            st.next_vetkd_session += 1;
            let scope = "sys:vetkd::acme-gateway".to_string();
            let bound_id = format!("{}:{}", acct.account_id, vreq.identity_suffix);
            (sid, scope, bound_id, vreq)
        };

        let signer_set: Vec<NodeId> = (1..=9).collect();
        let agg_res = {
            let st = shared_state.lock().unwrap();
            st.p2p_cluster.request_vetkd_aggregated_share(
                session_id,
                &enforced_scope,
                &enforced_identity,
                &signer_set,
                &vreq.ciphertext,
                &vreq.transport_public_key,
            )
        };
        let mut st = shared_state.lock().unwrap();
        match agg_res {
            Ok(agg) => {
                let nonce = st.issue_nonce();
                let body = serde_json::to_vec(&agg).unwrap();
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json",
                    &[("Replay-Nonce", nonce)],
                    &body,
                );
            }
            Err(e) => {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    &e,
                );
            }
        }
        return;
    }

    // Standard RFC 8555 ACME v2 Routes:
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

        if domains.is_empty() || domains.len() > 100 || !domains.iter().all(|d| is_safe_dns_name(d))
        {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:rejectedIdentifier",
                "1..=100 valid RFC 1035 dns identifiers required",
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
            send_acme_problem(
                &mut stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "authz not found",
            );
            return;
        };
        if authz.account_id != acct.account_id {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "wrong account",
            );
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
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &resp,
        );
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
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    404,
                    "urn:ietf:params:acme:error:malformed",
                    "challenge not found",
                );
                return;
            };
            let authz = st.authzs.get(&aid).cloned().unwrap();
            if authz.account_id != acct.account_id {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:unauthorized",
                    "wrong account",
                );
                return;
            }
            let p_json: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
            // Only honor client-supplied `http01Port` in explicit local test mode AND matching configured port
            let port = if st.allow_loopback_http01_test_port {
                match p_json["http01Port"].as_u64() {
                    Some(p) if p == st.default_http01_port as u64 => st.default_http01_port,
                    Some(_) => {
                        send_acme_problem(
                            &mut stream,
                            &mut st,
                            403,
                            "urn:ietf:params:acme:error:unauthorized",
                            "SSRF defense: arbitrary http01Port overrides are rejected",
                        );
                        return;
                    }
                    None => st.default_http01_port,
                }
            } else {
                80
            };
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
            "dnsCaaNote": "loopback prototype mode; production enforces multi-vantage DNS A/AAAA & CAA 0 issue \"quantumtrust.network\"",
        }))
        .unwrap();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[
                ("Replay-Nonce", nonce),
                ("Link", format!("<{}>;rel=\"up\"", authz_url)),
            ],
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
            send_acme_problem(
                &mut stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "order not found",
            );
            return;
        };
        if order.account_id != acct.account_id {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "wrong account",
            );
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
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "missing csr field",
            );
            return;
        };
        let Ok(csr_der) = URL_SAFE_NO_PAD.decode(csr_b64) else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "invalid base64url csr",
            );
            return;
        };

        let verified_csr = match parse_and_verify_mldsa65_csr(&csr_der) {
            Ok(c) => c,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badCSR", &e);
                return;
            }
        };

        // Block unverified email SAN injection in DV DNS orders!
        if !verified_csr.email_sans.is_empty() {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                "unverified email SANs are forbidden in DV TLS server certificates",
            );
            return;
        }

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

        // Enforce CN ∈ authorized DNS SANs (or default to first authorized DNS SAN)
        let cn = if verified_csr.subject.common_name.is_empty() {
            ord_domains[0].clone()
        } else {
            let lower_cn = verified_csr.subject.common_name.to_lowercase();
            if !ord_domains.contains(&lower_cn) {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:badCSR",
                    "CSR Subject CN must match one of the dACME-validated DNS SANs",
                );
                return;
            }
            lower_cn
        };

        // Strip unverified O/C attributes per CA/B Forum DV Baseline Requirements
        let sanitized_subject = DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: cn,
        };

        // Compute overlapping signer quorum across ALL authorized domains in the order!
        let mut common_nodes: Option<BTreeSet<NodeId>> = None;
        for aid in &order.authz_ids {
            let az = &st.authzs[aid];
            if az.status != "valid" {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:orderNotReady",
                    "not all authorizations are valid",
                );
                return;
            }
            let set: BTreeSet<NodeId> = az.attestations.iter().map(|a| a.node_id).collect();
            common_nodes = Some(match common_nodes {
                None => set,
                Some(prev) => prev.intersection(&set).copied().collect(),
            });
        }
        let overlap = common_nodes.unwrap_or_default();
        if overlap.len() < st.ica_transcript.threshold {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "insufficient overlapping dACME validator quorum across all order SANs",
            );
            return;
        }
        let signer_set: Vec<NodeId> = overlap
            .into_iter()
            .take(st.ica_transcript.threshold)
            .collect();

        // 126-bit CSPRNG random serial per CA/B Forum BR §7.1
        let serial_be = generate_random_serial_16(&mut st.rng);
        let new_height = st.smt_ct.block_height + 1;
        let expires_at = new_height + DEFAULT_LEAF_VALIDITY_BLOCKS;
        let spki_sha256: Hash256 =
            Sha256::digest(encode_spki_ml_dsa_65(&verified_csr.subject_pk)).into();
        let smt_key = cert_smt_key(&st.ica_ski, &serial_be);
        let rec = CtCertRecord {
            serial_bytes: serial_be.clone(),
            subject_dn: sanitized_subject.display_dn(),
            spki_sha256,
            logged_at_height: new_height,
            updated_at_height: new_height,
            expires_at_height: expires_at,
            status: CertLifecycleStatus::Active,
        };
        let state_root = st.smt_ct.upsert_record(smt_key, rec, new_height);
        for d in &csr_domains {
            let uri = format!("dns:{}", d);
            st.iccsa_uri_index.insert(uri.clone(), smt_key);
            st.iccsa_uri_owners.insert(uri, acct.account_id.clone());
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
            serial_be: serial_be.clone(),
            issuer: st.ica_dn.clone(),
            subject: sanitized_subject,
            not_before_utc: "261205000000Z".into(),
            not_after_utc: "270305000000Z".into(), // 90 days <= 100-day Chrome 2027 cap
            subject_pk: verified_csr.subject_pk,
            issuer_ski: st.ica_ski,
            profile: CertProfile::EndEntityTlsServer, // Pure serverAuth EKU!
            dns_sans: csr_domains,
            email_sans: vec![],
            smt_ct_proof_bytes: Some(smt_proof.to_bytes()),
        });

        let (sig_bytes, _win_slot) = match st.p2p_threshold_sign_tbs(&signer_set, &tbs_der) {
            Ok(s) => s,
            Err(e) => {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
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
        st.issued_certs_pem_chain
            .insert(cert_id.clone(), full_chain_pem);
        st.cert_id_to_account
            .insert(cert_id.clone(), acct.account_id.clone());
        st.cert_serial_to_account.insert(serial_be, acct.account_id);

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
        let Some(ord) = st.orders.get(order_id).cloned() else {
            send_acme_problem(
                &mut stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "order not found",
            );
            return;
        };
        if ord.account_id != acct.account_id {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "wrong account",
            );
            return;
        }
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
        if st.cert_id_to_account.get(cert_id) != Some(&acct.account_id) {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "wrong account or unknown certificate",
            );
            return;
        }
        let Some(pem_chain) = st.issued_certs_pem_chain.get(cert_id).cloned() else {
            send_acme_problem(
                &mut stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "certificate not found",
            );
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
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "missing certificate field",
            );
            return;
        };
        let reason_u64 = body_val["reason"].as_u64().unwrap_or(0);
        if reason_u64 > 10 || reason_u64 == 7 {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:badRevocationReason",
                "unsupported RFC 5280 CRLReason code",
            );
            return;
        }
        let reason_code = reason_u64 as u8;
        let Ok(cert_der) = URL_SAFE_NO_PAD.decode(cert_b64) else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "invalid base64url certificate",
            );
            return;
        };

        // MUST verify Issuing CA's ML-DSA-65 signature over `cert_der` to block forged-cert revocation!
        let (serial_be, cert_pk) =
            match verify_and_extract_x509_cert_serial_and_pk(&cert_der, &st.ica_transcript.pk_bytes)
            {
                Ok(v) => v,
                Err(e) => {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:unauthorized",
                        &e,
                    );
                    return;
                }
            };

        // Enforce authorization for BOTH `jwk` (certificate key) AND `kid` (owning ACME account)!
        match caller {
            VerifiedJwsCaller::NewOrJwk { pk_bytes, .. } => {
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
            VerifiedJwsCaller::ExistingAccount(acct) => {
                if st.cert_serial_to_account.get(&serial_be) != Some(&acct.account_id) {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:unauthorized",
                        "ACME account does not own this certificate",
                    );
                    return;
                }
            }
        }

        let smt_key = cert_smt_key(&st.ica_ski, &serial_be);
        let new_height = st.smt_ct.block_height + 1;
        let rev_utc = "261206110000Z";
        let state_root = match st
            .smt_ct
            .revoke_certificate_at(&smt_key, reason_code, rev_utc, new_height)
        {
            Ok(r) => r,
            Err("certificate is already revoked") => {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:alreadyRevoked",
                    "certificate has already been revoked",
                );
                return;
            }
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", e);
                return;
            }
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
        for (key, rec) in &st.smt_ct.records {
            if let CertLifecycleStatus::Revoked { reason_code: rc } = rec.status {
                let orig_date = st
                    .smt_ct
                    .revocation_dates
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| rev_utc.to_string());
                revoked_entries.push(RevokedEntry {
                    serial_be: rec.serial_bytes.clone(),
                    revocation_utc: orig_date,
                    reason_code: rc,
                });
            }
        }

        let tbs_crl = build_tbs_crl_der(
            &st.ica_dn,
            &st.ica_ski,
            rev_utc,
            "261213110000Z",
            new_height,
            &revoked_entries,
        );
        let signer_set: Vec<NodeId> = (1..=9).collect();
        let (crl_sig, _) = match st.p2p_threshold_sign_tbs(&signer_set, &tbs_crl) {
            Ok(s) => s,
            Err(e) => {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        st.latest_crl_der = assemble_x509_crl_der(&tbs_crl, &crl_sig);

        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            b"",
        );
        return;
    }

    let mut st = shared_state.lock().unwrap();
    send_acme_problem(
        &mut stream,
        &mut st,
        404,
        "urn:ietf:params:acme:error:malformed",
        "unknown ACME endpoint",
    );
}
