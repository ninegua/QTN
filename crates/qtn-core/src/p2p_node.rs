//! Networked P2P / TCP Replica Nodes (`1..=13` Signer + `dACME` + `PQ-vetKD` Daemons) — v0.3.0.
//!
//! Security upgrades over v0.2.1:
//! 1. **Authenticated RPC Envelopes (`ML-DSA-65`)**: Every RPC request is wrapped in
//!    `AuthenticatedP2pRpcEnvelope` carrying a monotonic `rpc_nonce` (anti-replay) and an
//!    `ML-DSA-65` signature verified against the pinned `coordinator_pk_bytes`. Unauthenticated
//!    callers are rejected immediately.
//! 2. **Anti-Overwrite Nonce Provisioning**: `ProvisionNonceShare` rejects BOTH consumed IDs AND
//!    already-provisioned `bundle_id`s so an attacker cannot overwrite an honest nonce share.
//! 3. **Optional Persistent WAL Tombstones**: Supports append-only `fsync`ed disk tombstones
//!    (`tombstone_wal_path`) so consumed `bundle_id`s and `vetkd_session_id`s survive restarts.
//! 4. **Replica-Side `PQ-vetKD` ZK Verification + Signed Shares + Session Anti-Replay**:
//!    Replicas verify `ct.zk_proof` before decryption, reject duplicate `session_id`s, and sign
//!    every `ReplicaEncryptedVetKdShare` with their `ML-DSA-65` identity key.
//! 5. **Ephemeral Disputed-Slot Mask Opening (`OpenDisputedSlotMask`)**: Exposes ONLY the single
//!    disputed `(bundle_id, slot_idx)` zero-sum mask vectors — NEVER long-term pairwise PRF seeds.
//! 6. **Zero-panic wire deserialization**, OS CSPRNG (`os_seeded_rng()`), HTTP-01 CRLF/path
//!    injection defense, `8 KiB` response cap, socket timeouts, and concurrency cap.
//!
//! > **Prototype Transport Notice**: Single-host prototype uses local TCP (`127.0.0.1`) with
//! > `ML-DSA-65` envelope authentication. Multi-host production deployments MUST add transport
//! > confidentiality (e.g., mTLS 1.3 with `X25519MLKEM768` / Noise_PQ) so masked threshold
//! > shares are encrypted in transit.

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::pq_vetkd::{
    aggregate_encrypted_vetkd_shares, replica_derive_encrypted_vetkd_share,
    AggregatedEncryptedVetKdShare, PqTransportPublicKey, PqVetKdCiphertext,
    ReplicaEncryptedVetKdShare, ReplicaVetKdShare,
};
use crate::ring::{os_seeded_rng, Poly, K, L, PK_BYTES, Q, SIG_BYTES, W1_BYTES};
use crate::shamir::{validate_signer_set, NodeId};
use crate::signer::{replica_create_sig_share_bundle, SlotMaskOpening, ThresholdSigShareBundle};
use crate::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use cbor2::Cbor;
use cose2::{iana as cose_iana, Error as CoseError, Label as CoseLabel, Sign1Message};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use zeroize::Zeroize;

/// Gateway-originated `PQ-vetKD` session IDs live in the upper half of the `u64` space
/// (`GATEWAY_VETKD_SESSION_NAMESPACE | n`), on-chain syscall `call_id`s in the lower half, so the
/// replicas' shared session tombstone set can never see a cross-origin collision.
pub const GATEWAY_VETKD_SESSION_NAMESPACE: u64 = 1u64 << 63;

const RPC_AUTH_CTX: &[u8] = b"qtn-p2p-rpc-auth-v3";
const VETKD_SHARE_SIG_CTX: &[u8] = b"qtn-vetkd-share-auth-v3";
const MAX_RPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_HTTP01_RESPONSE_BYTES: u64 = 8 * 1024;
const MAX_REPLICA_CONNS: usize = 64;

#[derive(Clone, Serialize, Deserialize)]
pub struct WirePoly(pub Vec<i32>);

impl From<&Poly> for WirePoly {
    fn from(p: &Poly) -> Self {
        Self(p.0.to_vec())
    }
}

impl WirePoly {
    pub fn try_to_poly(&self) -> Result<Poly, String> {
        if self.0.len() != 256 {
            return Err(format!(
                "invalid WirePoly length: expected 256, got {}",
                self.0.len()
            ));
        }
        if !self.0.iter().all(|&c| (0..Q).contains(&c)) {
            return Err("non-canonical WirePoly coeff outside [0, Q)".into());
        }
        let arr: [i32; 256] = self.0.as_slice().try_into().unwrap();
        Ok(Poly(arr))
    }
}

fn wire_arr_to_poly<const N: usize>(arr: &[WirePoly; N]) -> Result<[Poly; N], String> {
    let mut tmp = Vec::with_capacity(N);
    for wp in arr {
        tmp.push(wp.try_to_poly()?);
    }
    Ok(core::array::from_fn(|i| tmp[i]))
}

#[derive(Clone, Cbor)]
pub struct WireNonceShare {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub y_shares: Vec<[WirePoly; L]>,
    #[cbor(key = 3)]
    pub y_blinds: Vec<[WirePoly; K]>,
}

impl From<&ReplicaNonceBundleShare> for WireNonceShare {
    fn from(s: &ReplicaNonceBundleShare) -> Self {
        Self {
            bundle_id: s.bundle_id,
            y_shares: s
                .y_shares
                .iter()
                .map(|arr| core::array::from_fn(|i| WirePoly::from(&arr[i])))
                .collect(),
            y_blinds: s
                .y_blinds
                .iter()
                .map(|arr| core::array::from_fn(|i| WirePoly::from(&arr[i])))
                .collect(),
        }
    }
}

impl WireNonceShare {
    pub fn try_into_native(self) -> Result<ReplicaNonceBundleShare, String> {
        if self.y_shares.is_empty() || self.y_shares.len() != self.y_blinds.len() {
            return Err("mismatched or empty y_shares / y_blinds length".into());
        }
        let mut y_shares = Vec::with_capacity(self.y_shares.len());
        for arr in &self.y_shares {
            y_shares.push(wire_arr_to_poly(arr)?);
        }
        let mut y_blinds = Vec::with_capacity(self.y_blinds.len());
        for arr in &self.y_blinds {
            y_blinds.push(wire_arr_to_poly(arr)?);
        }
        Ok(ReplicaNonceBundleShare {
            bundle_id: self.bundle_id,
            y_shares,
            y_blinds,
        })
    }
}

#[derive(Clone, Cbor)]
pub struct WirePublicBundle {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub bundle_width: usize,
    #[cbor(key = 3)]
    pub slots_w1_encoded: Vec<ByteBuf>,
}

impl From<&PreSignatureBundlePublic> for WirePublicBundle {
    fn from(b: &PreSignatureBundlePublic) -> Self {
        Self {
            bundle_id: b.bundle_id,
            bundle_width: b.bundle_width,
            slots_w1_encoded: b
                .slots_w1_encoded
                .iter()
                .map(|a| ByteBuf::from(a.to_vec()))
                .collect(),
        }
    }
}

#[derive(Clone, Cbor)]
pub struct WireSigShareBundle {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub masked_z_shares: Vec<[WirePoly; L]>,
    #[cbor(key = 4)]
    pub masked_blind_shares: Vec<[WirePoly; K]>,
}

impl From<&ThresholdSigShareBundle> for WireSigShareBundle {
    fn from(b: &ThresholdSigShareBundle) -> Self {
        Self {
            node_id: b.node_id,
            bundle_id: b.bundle_id,
            masked_z_shares: b
                .masked_z_shares
                .iter()
                .map(|arr| core::array::from_fn(|i| WirePoly::from(&arr[i])))
                .collect(),
            masked_blind_shares: b
                .masked_blind_shares
                .iter()
                .map(|arr| core::array::from_fn(|i| WirePoly::from(&arr[i])))
                .collect(),
        }
    }
}

impl WireSigShareBundle {
    pub fn try_into_native(self) -> Result<ThresholdSigShareBundle, String> {
        if self.masked_z_shares.len() != self.masked_blind_shares.len() {
            return Err("mismatched z/blind share lengths".into());
        }
        let mut masked_z_shares = Vec::with_capacity(self.masked_z_shares.len());
        for arr in &self.masked_z_shares {
            masked_z_shares.push(wire_arr_to_poly(arr)?);
        }
        let mut masked_blind_shares = Vec::with_capacity(self.masked_blind_shares.len());
        for arr in &self.masked_blind_shares {
            masked_blind_shares.push(wire_arr_to_poly(arr)?);
        }
        Ok(ThresholdSigShareBundle {
            node_id: self.node_id,
            bundle_id: self.bundle_id,
            masked_z_shares,
            masked_blind_shares,
        })
    }
}

#[derive(Clone, Cbor)]
pub struct WireSlotMaskOpening {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub slot_idx: usize,
    #[cbor(key = 4)]
    pub mask_z: [WirePoly; L],
    #[cbor(key = 5)]
    pub mask_b: [WirePoly; K],
}

impl WireSlotMaskOpening {
    pub fn try_into_native(self) -> Result<SlotMaskOpening, String> {
        Ok(SlotMaskOpening {
            node_id: self.node_id,
            bundle_id: self.bundle_id,
            slot_idx: self.slot_idx,
            mask_z: wire_arr_to_poly(&self.mask_z)?,
            mask_b: wire_arr_to_poly(&self.mask_b)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedNodeAcmeAttestation {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub order_id: String,
    #[cbor(key = 3)]
    pub domain: String,
    #[cbor(key = 4)]
    pub verified_key_auth: String,
    #[cbor(key = 5)]
    pub node_sig_hex: String,
}

#[derive(Clone, Debug, Cbor)]
pub struct NodeHealthInfo {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub listen_addr: String,
    #[cbor(key = 3)]
    pub generation: u64,
    #[cbor(key = 4)]
    pub available_bundles: usize,
    #[cbor(key = 5)]
    pub consumed_bundles: usize,
    #[cbor(key = 6)]
    pub persistent_tombstone_wal: bool,
    #[cbor(key = 7)]
    pub rpc_auth_enforced: bool,
    #[cbor(key = 8)]
    pub vetkd_enabled: bool,
    #[cbor(key = 9)]
    pub vetkd_derivations: u64,
}

struct MlDsa65CoseSigner<'a> {
    kid: &'a [u8],
    ctx: &'a [u8],
    sk_bytes: &'a [u8; ml_dsa_65::SK_LEN],
}

impl cose2::Signer for MlDsa65CoseSigner<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*self.sk_bytes)
            .map_err(|_| CoseError::custom("invalid coordinator ML-DSA-65 SK"))?;
        sk.try_sign(data, self.ctx)
            .map(|s| s.to_vec())
            .map_err(|_| CoseError::custom("ML-DSA-65 COSE_Sign1 signing failed"))
    }
}

struct MlDsa65CoseVerifier<'a> {
    ctx: &'a [u8],
    pk_bytes: &'a [u8; PK_BYTES],
}

impl cose2::Verifier for MlDsa65CoseVerifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig_arr: [u8; SIG_BYTES] = signature
            .try_into()
            .map_err(|_| CoseError::verify("invalid ML-DSA-65 COSE signature length"))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*self.pk_bytes)
            .map_err(|_| CoseError::custom("invalid pinned coordinator PK"))?;
        if pk.verify(data, &sig_arr, self.ctx) {
            Ok(())
        } else {
            Err(CoseError::verify("invalid ML-DSA-65 COSE_Sign1 signature"))
        }
    }
}

/// RFC 9052 / RFC 9964 `COSE_Sign1` (`alg = -49` `ML-DSA-65`) envelope authenticating every
/// binary CBOR P2P RPC request against the coordinator's pinned `ML-DSA-65` public key.
#[derive(Cbor)]
pub struct AuthenticatedP2pRpcEnvelope {
    #[cbor(key = 1)]
    pub rpc_nonce: u64,
    /// Tagged `COSE_Sign1` bytes wrapping the canonical CBOR-encoded `P2pRpcRequest`.
    #[cbor(key = 2)]
    pub cose_sign1_bytes: ByteBuf,
}

impl AuthenticatedP2pRpcEnvelope {
    fn external_aad(rpc_nonce: u64) -> [u8; 24] {
        let mut aad = [0u8; 24];
        aad[..16].copy_from_slice(b"QTN-P2P-COSE-V3|");
        aad[16..24].copy_from_slice(&rpc_nonce.to_be_bytes());
        aad
    }

    pub fn sign(
        coordinator_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
        rpc_nonce: u64,
        req: &P2pRpcRequest,
    ) -> Result<Self, String> {
        let payload_cbor = cbor2::to_canonical_vec(req).map_err(|e| e.to_string())?;
        let aad = Self::external_aad(rpc_nonce);
        let signer = MlDsa65CoseSigner {
            kid: b"qtn-coordinator-g1",
            ctx: RPC_AUTH_CTX,
            sk_bytes: coordinator_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(payload_cbor));
        let cose_sign1_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("COSE_Sign1 encode failed: {}", e))?;
        Ok(Self {
            rpc_nonce,
            cose_sign1_bytes: ByteBuf::from(cose_sign1_bytes),
        })
    }

    pub fn verify(&self, coordinator_pk_bytes: &[u8; PK_BYTES]) -> Result<P2pRpcRequest, String> {
        let aad = Self::external_aad(self.rpc_nonce);
        let verifier = MlDsa65CoseVerifier {
            ctx: RPC_AUTH_CTX,
            pk_bytes: coordinator_pk_bytes,
        };
        let verified = Sign1Message::verify_and_decode(&verifier, &self.cose_sign1_bytes, Some(&aad))
            .map_err(|e| format!("RPC_AUTH_REJECTED: {}", e))?;
        let payload = verified
            .payload
            .ok_or_else(|| "RPC_AUTH_REJECTED: missing COSE_Sign1 payload".to_string())?;
        cbor2::from_slice(&payload).map_err(|e| e.to_string())
    }
}

fn default_allow_loopback() -> bool {
    true
}

#[derive(Cbor)]
pub enum P2pRpcRequest {
    ProvisionNonceShare(WireNonceShare),
    VerifyHttp01 {
        #[cbor(key = 1)]
        order_id: String,
        #[cbor(key = 2)]
        domain: String,
        /// Explicit `"host:port"` socket address OR `"AUTO_DNS"` to resolve `(domain, 80)` via DNS.
        #[cbor(key = 3)]
        http_target_addr: String,
        #[cbor(key = 4)]
        token: String,
        #[cbor(key = 5)]
        expected_key_auth: String,
        #[cbor(key = 6)]
        #[serde(default = "default_allow_loopback")]
        allow_loopback: bool,
    },
    /// RFC 8555 §8.4 DNS-01 challenge (`_acme-challenge.<base_domain>` TXT == `b64url(SHA256(keyAuth))`).
    /// Supports wildcard identifiers (`*.example.com`).
    VerifyDns01 {
        #[cbor(key = 1)]
        order_id: String,
        #[cbor(key = 2)]
        domain: String,
        #[cbor(key = 7)]
        resolver_addr: String,
        #[cbor(key = 8)]
        expected_txt_digest: String,
    },
    SignThresholdTbs {
        #[cbor(key = 9)]
        pub_bundle: WirePublicBundle,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 11)]
        tbs_der: ByteBuf,
    },
    OpenDisputedSlotMask {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 13)]
        slot_idx: usize,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
    },
    DeriveEncryptedVetKdShare {
        #[cbor(key = 14)]
        session_id: u64,
        #[cbor(key = 15)]
        enforced_scope: String,
        #[cbor(key = 16)]
        enforced_identity: String,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 17)]
        ciphertext: PqVetKdCiphertext,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
    },
    GetHealth,
}

#[derive(Serialize, Deserialize)]
pub enum P2pRpcResponse {
    Ack,
    Http01Verified(SignedNodeAcmeAttestation),
    ThresholdSigShare(WireSigShareBundle),
    DisputedSlotMask(WireSlotMaskOpening),
    VetKdEncryptedShare(ReplicaEncryptedVetKdShare),
    Health(NodeHealthInfo),
    Error(String),
}

fn send_frame<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<(), String> {
    let payload = cbor2::to_vec(msg).map_err(|e| e.to_string())?;
    if payload.len() > MAX_RPC_FRAME_BYTES {
        return Err("RPC outbound CBOR frame exceeds 32 MiB limit".into());
    }
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len).map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}

fn recv_frame<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err("RPC CBOR frame size out of bounds (max 32 MiB)".into());
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    cbor2::from_slice(&buf).map_err(|e| e.to_string())
}

/// Sends a raw envelope over TCP (used internally and for negative unauthenticated tests).
pub fn call_p2p_rpc_raw(
    addr: SocketAddr,
    env: &AuthenticatedP2pRpcEnvelope,
) -> Result<P2pRpcResponse, String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    send_frame(&mut stream, env)?;
    recv_frame(&mut stream)
}

/// Sends an `ML-DSA-65` authenticated RPC request to a replica daemon.
pub fn call_p2p_rpc(
    addr: SocketAddr,
    coordinator_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    rpc_nonce: u64,
    req: &P2pRpcRequest,
) -> Result<P2pRpcResponse, String> {
    let env = AuthenticatedP2pRpcEnvelope::sign(coordinator_sk_bytes, rpc_nonce, req)?;
    call_p2p_rpc_raw(addr, &env)
}

/// Validates RFC 1035 DNS names (blocks CRLF injection, whitespace, and control chars).
pub fn is_safe_dns_name(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

/// Validates an ACME DNS identifier, optionally permitting a single leftmost wildcard (`*.example.com`)
/// per RFC 8555 §7.1.3 (wildcards are restricted to `dns-01` challenges).
pub fn is_safe_acme_dns_identifier(ident: &str) -> bool {
    if let Some(base) = ident.strip_prefix("*.") {
        base.contains('.') && is_safe_dns_name(base)
    } else {
        is_safe_dns_name(ident)
    }
}

/// Returns `true` if `ip` is loopback, RFC 1918 private, link-local, CGNAT, unspecified,
/// multicast, unique-local IPv6, or an IPv4-mapped form thereof (SSRF guard for public HTTP-01).
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_v4(v4);
            }
            is_non_public_v6(v6)
        }
    }
}

fn is_non_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // RFC 6598 CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // Reserved
}

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link Local
}

/// Validates RFC 8555 ACME challenge tokens (base64url charset only — blocks path traversal & CRLF).
fn is_safe_acme_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn fetch_http01_token(
    target_addr: &str,
    domain: &str,
    token: &str,
    allow_loopback: bool,
) -> Result<String, String> {
    if !is_safe_dns_name(domain) {
        return Err("HTTP-01 rejected: invalid domain characters (wildcards require dns-01)".into());
    }
    if !is_safe_acme_token(token) {
        return Err("HTTP-01 rejected: invalid ACME challenge token characters".into());
    }
    let sock_addr: SocketAddr = if target_addr == "AUTO_DNS" {
        let resolved: Vec<SocketAddr> = (domain, 80)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for '{}': {}", domain, e))?
            .collect();
        if resolved.is_empty() {
            return Err(format!("DNS returned no A/AAAA records for '{}'", domain));
        }
        let chosen = resolved
            .into_iter()
            .find(|sa| allow_loopback || !is_private_or_loopback_ip(sa.ip()))
            .ok_or_else(|| {
                format!(
                    "SSRF_BLOCKED: domain '{}' resolved exclusively to private/loopback IP",
                    domain
                )
            })?;
        chosen
    } else {
        let sa: SocketAddr = target_addr
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;
        if !allow_loopback && is_private_or_loopback_ip(sa.ip()) {
            return Err(format!(
                "SSRF_BLOCKED: HTTP-01 target {} is a private/loopback address",
                sa.ip()
            ));
        }
        sa
    };
    let mut stream =
        TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;

    let req = format!(
        "GET /.well-known/acme-challenge/{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: QuantumTrust-dACME-Validator/0.5.0\r\nConnection: close\r\n\r\n",
        token, domain
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream
        .take(MAX_HTTP01_RESPONSE_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let resp = String::from_utf8(raw).map_err(|_| "non-UTF-8 HTTP-01 response".to_string())?;
    let (headers, body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP-01 response".to_string())?;
    if !headers.starts_with("HTTP/1.1 200") && !headers.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "HTTP-01 challenge non-200 status: {}",
            headers.lines().next().unwrap_or("")
        ));
    }
    Ok(body.trim().to_string())
}

fn skip_dns_name(packet: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut steps = 0usize;
    while pos < packet.len() {
        steps += 1;
        if steps > 128 {
            return Err("DNS name label limit exceeded".into());
        }
        let len = packet[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("truncated DNS compression pointer".into());
            }
            return Ok(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return Err("invalid DNS label header bits".into());
        }
        let next = pos + 1 + (len as usize);
        if next > packet.len() {
            return Err("truncated DNS label".into());
        }
        pos = next;
    }
    Err("unterminated DNS name".into())
}

/// Zero-dependency RFC 1035 UDP DNS `TXT` record lookup (`QTYPE=16, QCLASS=1`).
/// Concatenates multi-chunk character-strings inside each TXT RR per RFC 7208 / RFC 8555 §8.4.
pub fn query_dns_txt_records(resolver_addr: &str, qname: &str) -> Result<Vec<String>, String> {
    let clean = qname.trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err("invalid DNS qname length".into());
    }
    let txid: u16 = {
        let mut b = [0u8; 2];
        rand::RngExt::fill(&mut os_seeded_rng(), &mut b);
        u16::from_be_bytes(b)
    };
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&txid.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    query.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    query.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    query.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label '{}'", label));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00);
    query.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    let resolver: SocketAddr = resolver_addr
        .parse()
        .map_err(|e: std::net::AddrParseError| format!("bad DNS resolver address: {}", e))?;
    let bind_local = if resolver.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_local).map_err(|e| format!("UDP bind failed: {}", e))?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    sock.send_to(&query, resolver)
        .map_err(|e| format!("DNS send failed: {}", e))?;

    let mut buf = [0u8; 4096];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("DNS recv timeout/error: {}", e))?;
    let resp = &buf[..n];
    if resp.len() < 12 {
        return Err("truncated DNS header".into());
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != txid {
        return Err("DNS transaction ID mismatch".into());
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is not a response".into());
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS resolver returned RCODE {}", rcode));
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(resp, pos)?;
        if pos + 4 > resp.len() {
            return Err("truncated DNS question".into());
        }
        pos += 4;
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(resp, pos)?;
        if pos + 10 > resp.len() {
            return Err("truncated DNS answer header".into());
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return Err("truncated DNS answer RDATA".into());
        }
        if rtype == 16 && rclass == 1 {
            let rdata = &resp[pos..pos + rdlen];
            let mut rpos = 0usize;
            let mut joined = Vec::new();
            while rpos < rdata.len() {
                let slen = rdata[rpos] as usize;
                rpos += 1;
                if rpos + slen > rdata.len() {
                    return Err("truncated DNS TXT character-string".into());
                }
                joined.extend_from_slice(&rdata[rpos..rpos + slen]);
                rpos += slen;
            }
            if let Ok(txt) = String::from_utf8(joined) {
                out.push(txt);
            }
        }
        pos += rdlen;
    }
    Ok(out)
}

fn load_wal_tombstones(path: &PathBuf) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let mut bundles = BTreeSet::new();
    let mut vetkd_sessions = BTreeSet::new();
    if let Ok(file) = File::open(path) {
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("B:") {
                if let Ok(id) = rest.trim().parse::<u64>() {
                    bundles.insert(id);
                }
            } else if let Some(rest) = line.strip_prefix("V:") {
                if let Ok(sid) = rest.trim().parse::<u64>() {
                    vetkd_sessions.insert(sid);
                }
            }
        }
    }
    (bundles, vetkd_sessions)
}

fn append_wal_tombstone(path: &PathBuf, entry: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("WAL open failed: {}", e))?;
    writeln!(file, "{}", entry).map_err(|e| format!("WAL write failed: {}", e))?;
    file.sync_all()
        .map_err(|e| format!("WAL fsync failed: {}", e))
}

struct ReplicaVault {
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    vetkd_derivations: u64,
    coordinator_pk_bytes: [u8; PK_BYTES],
    node_auth_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    nonce_vault: BTreeMap<u64, ReplicaNonceBundleShare>,
    consumed_bundle_ids: BTreeSet<u64>,
    consumed_vetkd_sessions: BTreeSet<u64>,
    seen_rpc_nonces: BTreeSet<u64>,
    tombstone_wal_path: Option<PathBuf>,
    rng: ChaCha20Rng,
}

impl Drop for ReplicaVault {
    fn drop(&mut self) {
        self.node_auth_sk_bytes.zeroize();
    }
}

pub fn dacme_statement_bytes(
    node_id: NodeId,
    order_id: &str,
    domain: &str,
    key_auth: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"QTN-DACME-ATTEST-V3|");
    out.extend_from_slice(&node_id.to_be_bytes());
    out.extend_from_slice(&(order_id.len() as u32).to_be_bytes());
    out.extend_from_slice(order_id.as_bytes());
    out.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&(key_auth.len() as u32).to_be_bytes());
    out.extend_from_slice(key_auth.as_bytes());
    out
}

pub fn spawn_replica_tcp_daemon(
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> (SocketAddr, [u8; PK_BYTES]) {
    spawn_replica_tcp_daemon_on(
        "127.0.0.1:0",
        transcript,
        replica_state,
        vetkd_share,
        coordinator_pk_bytes,
        tombstone_wal_path,
    )
}

pub fn spawn_replica_tcp_daemon_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> (SocketAddr, [u8; PK_BYTES]) {
    let listener = TcpListener::bind(bind_addr).expect("bind replica TCP socket");
    let listen_addr = listener.local_addr().unwrap();
    let node_id = replica_state.node_id;

    let (auth_pk, auth_sk) =
        ml_dsa_65::KG::try_keygen().expect("generate replica ML-DSA-65 identity");
    let auth_pk_bytes = auth_pk.into_bytes();
    let auth_sk_bytes = auth_sk.into_bytes();

    let (consumed_bundle_ids, consumed_vetkd_sessions) = tombstone_wal_path
        .as_ref()
        .map(load_wal_tombstones)
        .unwrap_or_default();

    let vault = Arc::new(Mutex::new(ReplicaVault {
        transcript,
        replica_state,
        vetkd_share,
        vetkd_derivations: 0,
        coordinator_pk_bytes,
        node_auth_sk_bytes: auth_sk_bytes,
        nonce_vault: BTreeMap::new(),
        consumed_bundle_ids,
        consumed_vetkd_sessions,
        seen_rpc_nonces: BTreeSet::new(),
        tombstone_wal_path,
        rng: os_seeded_rng(),
    }));
    let active_conns = Arc::new(AtomicUsize::new(0));

    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_REPLICA_CONNS {
                active_conns.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            let vault_ref = Arc::clone(&vault);
            let conns_ref = Arc::clone(&active_conns);
            let addr_str = listen_addr.to_string();
            thread::spawn(move || {
                let _guard = ConnGuard(conns_ref);
                let mut stream = incoming;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

                let Ok(env) = recv_frame::<AuthenticatedP2pRpcEnvelope>(&mut stream) else {
                    return;
                };

                // Enforce ML-DSA-65 coordinator authentication & anti-replay rpc_nonce
                let req = {
                    let mut v = match vault_ref.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    if v.seen_rpc_nonces.contains(&env.rpc_nonce) {
                        let _ = send_frame(
                            &mut stream,
                            &P2pRpcResponse::Error("RPC_AUTH_REJECTED: replayed rpc_nonce".into()),
                        );
                        return;
                    }
                    match env.verify(&v.coordinator_pk_bytes) {
                        Ok(r) => {
                            v.seen_rpc_nonces.insert(env.rpc_nonce);
                            r
                        }
                        Err(e) => {
                            let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                            return;
                        }
                    }
                };

                let resp = match req {
                    P2pRpcRequest::ProvisionNonceShare(wire_sh) => {
                        let native = match wire_sh.try_into_native() {
                            Ok(n) => n,
                            Err(e) => {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                        };
                        let mut v = vault_ref.lock().unwrap();
                        if v.consumed_bundle_ids.contains(&native.bundle_id) {
                            P2pRpcResponse::Error(
                                "SECURITY_ABORT: cannot re-provision consumed bundle_id".into(),
                            )
                        } else if v.nonce_vault.contains_key(&native.bundle_id) {
                            P2pRpcResponse::Error(
                                "SECURITY_ABORT: cannot overwrite existing provisioned bundle_id"
                                    .into(),
                            )
                        } else {
                            v.nonce_vault.insert(native.bundle_id, native);
                            P2pRpcResponse::Ack
                        }
                    }
                    P2pRpcRequest::VerifyHttp01 {
                        order_id,
                        domain,
                        http_target_addr,
                        token,
                        expected_key_auth,
                        allow_loopback,
                    } => match fetch_http01_token(&http_target_addr, &domain, &token, allow_loopback) {
                        Ok(actual_body) if actual_body == expected_key_auth => {
                            let sk_bytes = vault_ref.lock().unwrap().node_auth_sk_bytes;
                            let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes).unwrap();
                            let msg =
                                dacme_statement_bytes(node_id, &order_id, &domain, &actual_body);
                            let sig = sk
                                .try_sign(&msg, b"qtn-dacme-v3")
                                .expect("ML-DSA-65 node attestation sign");
                            P2pRpcResponse::Http01Verified(SignedNodeAcmeAttestation {
                                node_id,
                                order_id,
                                domain,
                                verified_key_auth: actual_body,
                                node_sig_hex: hex::encode(sig),
                            })
                        }
                        Ok(other) => P2pRpcResponse::Error(format!(
                            "HTTP-01 keyAuthorization mismatch: got '{}'",
                            other
                        )),
                        Err(e) => P2pRpcResponse::Error(e),
                    },
                    P2pRpcRequest::VerifyDns01 {
                        order_id,
                        domain,
                        resolver_addr,
                        expected_txt_digest,
                    } => {
                        if !is_safe_acme_dns_identifier(&domain) {
                            P2pRpcResponse::Error("DNS-01 rejected: invalid domain identifier".into())
                        } else {
                            let base_domain = domain.strip_prefix("*.").unwrap_or(&domain);
                            let qname = format!("_acme-challenge.{}", base_domain);
                            match query_dns_txt_records(&resolver_addr, &qname) {
                                Ok(records) if records.iter().any(|r| r.trim() == expected_txt_digest) => {
                                    let sk_bytes = vault_ref.lock().unwrap().node_auth_sk_bytes;
                                    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes).unwrap();
                                    let msg = dacme_statement_bytes(
                                        node_id,
                                        &order_id,
                                        &domain,
                                        &expected_txt_digest,
                                    );
                                    let sig = sk
                                        .try_sign(&msg, b"qtn-dacme-v3")
                                        .expect("ML-DSA-65 node DNS-01 attestation sign");
                                    P2pRpcResponse::Http01Verified(SignedNodeAcmeAttestation {
                                        node_id,
                                        order_id,
                                        domain,
                                        verified_key_auth: expected_txt_digest,
                                        node_sig_hex: hex::encode(sig),
                                    })
                                }
                                Ok(records) => P2pRpcResponse::Error(format!(
                                    "DNS-01 TXT mismatch for {}: expected '{}', saw {:?}",
                                    qname, expected_txt_digest, records
                                )),
                                Err(e) => P2pRpcResponse::Error(e),
                            }
                        }
                    }
                    P2pRpcRequest::SignThresholdTbs {
                        pub_bundle,
                        signer_set,
                        tbs_der,
                    } => {
                        let slots_w1: Result<Vec<[u8; W1_BYTES]>, String> = pub_bundle
                            .slots_w1_encoded
                            .iter()
                            .map(|w| {
                                w.as_ref()
                                    .try_into()
                                    .map_err(|_| "invalid w1 slot length (expected 768 B)".into())
                            })
                            .collect();
                        let slots_w1_encoded = match slots_w1 {
                            Ok(s) if s.len() == pub_bundle.bundle_width && !s.is_empty() => s,
                            Ok(_) => {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error("bundle_width mismatch".into()),
                                );
                                return;
                            }
                            Err(e) => {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                        };

                        let (transcript_cl, rep_cl, nonce_sh) = {
                            let mut v = vault_ref.lock().unwrap();
                            if let Err(e) = validate_signer_set(&signer_set, v.transcript.threshold)
                            {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                            if !signer_set.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{} not in signer_set",
                                        node_id
                                    )),
                                );
                                return;
                            }
                            if v.consumed_bundle_ids.contains(&pub_bundle.bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                        pub_bundle.bundle_id, node_id
                                    )),
                                );
                                return;
                            }
                            let Some(peek) = v.nonce_vault.get(&pub_bundle.bundle_id) else {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "missing bundle_id {} on replica #{}",
                                        pub_bundle.bundle_id, node_id
                                    )),
                                );
                                return;
                            };
                            if peek.y_shares.len() != pub_bundle.bundle_width {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "bundle_width does not match provisioned nonce share".into(),
                                    ),
                                );
                                return;
                            }
                            if let Some(ref wal) = v.tombstone_wal_path {
                                if let Err(e) =
                                    append_wal_tombstone(wal, &format!("B:{}", pub_bundle.bundle_id))
                                {
                                    let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                    return;
                                }
                            }
                            let sh = v.nonce_vault.remove(&pub_bundle.bundle_id).unwrap();
                            v.consumed_bundle_ids.insert(pub_bundle.bundle_id);
                            (v.transcript.clone(), v.replica_state.clone(), sh)
                        };

                        let reconstructed_pub = PreSignatureBundlePublic {
                            bundle_id: pub_bundle.bundle_id,
                            bundle_width: pub_bundle.bundle_width,
                            slots_w1_encoded,
                            slots_w1_polys: Vec::new(),
                            y_commitments: Vec::new(),
                        };

                        let share_bundle = replica_create_sig_share_bundle(
                            &transcript_cl,
                            &rep_cl,
                            &reconstructed_pub,
                            &nonce_sh,
                            &signer_set,
                            &tbs_der,
                            b"",
                        );
                        P2pRpcResponse::ThresholdSigShare(WireSigShareBundle::from(&share_bundle))
                    }
                    P2pRpcRequest::OpenDisputedSlotMask {
                        bundle_id,
                        slot_idx,
                        signer_set,
                    } => {
                        let v = vault_ref.lock().unwrap();
                        if !v.consumed_bundle_ids.contains(&bundle_id) {
                            P2pRpcResponse::Error(
                                "can only open ephemeral mask for an already-consumed bundle_id"
                                    .into(),
                            )
                        } else if let Err(e) =
                            validate_signer_set(&signer_set, v.transcript.threshold)
                        {
                            P2pRpcResponse::Error(e)
                        } else {
                            let (mask_z, mask_b) = v.replica_state.open_disputed_slot_masks(
                                &signer_set,
                                bundle_id,
                                slot_idx as u32,
                            );
                            P2pRpcResponse::DisputedSlotMask(WireSlotMaskOpening {
                                node_id,
                                bundle_id,
                                slot_idx,
                                mask_z: core::array::from_fn(|i| WirePoly::from(&mask_z[i])),
                                mask_b: core::array::from_fn(|i| WirePoly::from(&mask_b[i])),
                            })
                        }
                    }
                    P2pRpcRequest::DeriveEncryptedVetKdShare {
                        session_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                        ciphertext,
                        tpk,
                    } => {
                        let mut v = vault_ref.lock().unwrap();
                        if v.consumed_vetkd_sessions.contains(&session_id) {
                            P2pRpcResponse::Error(format!(
                                "SECURITY_ABORT: duplicate vetKD session_id {} rejected",
                                session_id
                            ))
                        } else if let Some(vet_sh) = v.vetkd_share.clone() {
                            match replica_derive_encrypted_vetkd_share(
                                &vet_sh,
                                &signer_set,
                                session_id,
                                &enforced_scope,
                                &enforced_identity,
                                &ciphertext,
                                &tpk,
                                &mut v.rng,
                            ) {
                                Ok(mut enc_sh) => {
                                    if let Some(ref wal) = v.tombstone_wal_path {
                                        if let Err(e) =
                                            append_wal_tombstone(wal, &format!("V:{}", session_id))
                                        {
                                            let _ =
                                                send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                            return;
                                        }
                                    }
                                    v.consumed_vetkd_sessions.insert(session_id);
                                    v.vetkd_derivations += 1;
                                    let sk =
                                        ml_dsa_65::PrivateKey::try_from_bytes(v.node_auth_sk_bytes)
                                            .unwrap();
                                    let s_bytes =
                                        enc_sh.signing_bytes(&enforced_scope, &enforced_identity);
                                    let sig = sk
                                        .try_sign(&s_bytes, VETKD_SHARE_SIG_CTX)
                                        .expect("sign vetKD share");
                                    enc_sh.replica_sig_hex = hex::encode(sig);
                                    P2pRpcResponse::VetKdEncryptedShare(enc_sh)
                                }
                                Err(e) => P2pRpcResponse::Error(e),
                            }
                        } else {
                            P2pRpcResponse::Error("PQ-vetKD share not provisioned on replica".into())
                        }
                    }
                    P2pRpcRequest::GetHealth => {
                        let v = vault_ref.lock().unwrap();
                        P2pRpcResponse::Health(NodeHealthInfo {
                            node_id,
                            listen_addr: addr_str,
                            generation: v.transcript.generation,
                            available_bundles: v.nonce_vault.len(),
                            consumed_bundles: v.consumed_bundle_ids.len(),
                            persistent_tombstone_wal: v.tombstone_wal_path.is_some(),
                            rpc_auth_enforced: true,
                            vetkd_enabled: v.vetkd_share.is_some(),
                            vetkd_derivations: v.vetkd_derivations,
                        })
                    }
                };
                let _ = send_frame(&mut stream, &resp);
            });
        }
    });

    (listen_addr, auth_pk_bytes)
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct NetworkedP2pCluster {
    pub node_addrs: BTreeMap<NodeId, SocketAddr>,
    pub node_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    pub coordinator_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    pub next_rpc_nonce: AtomicU64,
}

impl Drop for NetworkedP2pCluster {
    fn drop(&mut self) {
        self.coordinator_sk_bytes.zeroize();
    }
}

impl NetworkedP2pCluster {
    pub fn new(
        node_addrs: BTreeMap<NodeId, SocketAddr>,
        node_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        coordinator_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    ) -> Self {
        Self {
            node_addrs,
            node_auth_pks,
            coordinator_sk_bytes,
            next_rpc_nonce: AtomicU64::new(1),
        }
    }

    pub fn take_out(&mut self) -> Self {
        let next = self.next_rpc_nonce.load(Ordering::Acquire);
        Self {
            node_addrs: std::mem::take(&mut self.node_addrs),
            node_auth_pks: std::mem::take(&mut self.node_auth_pks),
            coordinator_sk_bytes: self.coordinator_sk_bytes,
            next_rpc_nonce: AtomicU64::new(next),
        }
    }

    fn alloc_nonce(&self) -> u64 {
        self.next_rpc_nonce.fetch_add(1, Ordering::AcqRel)
    }

    pub fn provision_nonce_share(
        &self,
        node_id: NodeId,
        share: &ReplicaNonceBundleShare,
    ) -> Result<(), String> {
        let addr = *self
            .node_addrs
            .get(&node_id)
            .ok_or_else(|| format!("unknown node_id {}", node_id))?;
        let resp = call_p2p_rpc(
            addr,
            &self.coordinator_sk_bytes,
            self.alloc_nonce(),
            &P2pRpcRequest::ProvisionNonceShare(WireNonceShare::from(share)),
        )?;
        match resp {
            P2pRpcResponse::Ack => Ok(()),
            P2pRpcResponse::Error(e) => Err(e),
            _ => Err("unexpected RPC response to ProvisionNonceShare".into()),
        }
    }

    pub fn broadcast_verify_http01(
        &self,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
    ) -> Vec<SignedNodeAcmeAttestation> {
        self.broadcast_verify_http01_mode(
            order_id,
            domain,
            http_target_addr,
            token,
            expected_key_auth,
            true,
        )
    }

    pub fn broadcast_verify_http01_mode(
        &self,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
        allow_loopback: bool,
    ) -> Vec<SignedNodeAcmeAttestation> {
        let peers: Vec<(NodeId, SocketAddr)> =
            self.node_addrs.iter().map(|(&id, &a)| (id, a)).collect();

        peers
            .into_par_iter()
            .filter_map(|(id, addr)| {
                let req = P2pRpcRequest::VerifyHttp01 {
                    order_id: order_id.to_string(),
                    domain: domain.to_string(),
                    http_target_addr: http_target_addr.to_string(),
                    token: token.to_string(),
                    expected_key_auth: expected_key_auth.to_string(),
                    allow_loopback,
                };
                match call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req) {
                    Ok(P2pRpcResponse::Http01Verified(att)) if att.node_id == id => {
                        let pk_bytes = self.node_auth_pks[&id];
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).ok()?;
                        let sig_vec = hex::decode(&att.node_sig_hex).ok()?;
                        let sig_arr: [u8; SIG_BYTES] = sig_vec.as_slice().try_into().ok()?;
                        let msg =
                            dacme_statement_bytes(id, order_id, domain, &att.verified_key_auth);
                        if att.verified_key_auth == expected_key_auth
                            && pk.verify(&msg, &sig_arr, b"qtn-dacme-v3")
                        {
                            Some(att)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// Broadcasts an RFC 8555 §8.4 `dns-01` TXT verification request (`_acme-challenge.<domain>`)
    /// across all P2P validator daemons and verifies their `ML-DSA-65` attestations.
    pub fn broadcast_verify_dns01(
        &self,
        order_id: &str,
        domain: &str,
        resolver_addr: &str,
        expected_txt_digest: &str,
    ) -> Vec<SignedNodeAcmeAttestation> {
        let peers: Vec<(NodeId, SocketAddr)> =
            self.node_addrs.iter().map(|(&id, &a)| (id, a)).collect();

        peers
            .into_par_iter()
            .filter_map(|(id, addr)| {
                let req = P2pRpcRequest::VerifyDns01 {
                    order_id: order_id.to_string(),
                    domain: domain.to_string(),
                    resolver_addr: resolver_addr.to_string(),
                    expected_txt_digest: expected_txt_digest.to_string(),
                };
                match call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req) {
                    Ok(P2pRpcResponse::Http01Verified(att)) if att.node_id == id => {
                        let pk_bytes = self.node_auth_pks[&id];
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).ok()?;
                        let sig_vec = hex::decode(&att.node_sig_hex).ok()?;
                        let sig_arr: [u8; SIG_BYTES] = sig_vec.as_slice().try_into().ok()?;
                        let msg =
                            dacme_statement_bytes(id, order_id, domain, &att.verified_key_auth);
                        if att.verified_key_auth == expected_txt_digest
                            && pk.verify(&msg, &sig_arr, b"qtn-dacme-v3")
                        {
                            Some(att)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            })
            .collect()
    }

    pub fn request_threshold_shares(
        &self,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<Vec<ThresholdSigShareBundle>, String> {
        let wire_pub = WirePublicBundle::from(pub_bundle);
        let targets: Vec<(NodeId, SocketAddr)> = signer_set
            .iter()
            .map(|&id| {
                self.node_addrs
                    .get(&id)
                    .map(|&a| (id, a))
                    .ok_or_else(|| format!("missing node_id {} in cluster", id))
            })
            .collect::<Result<_, _>>()?;

        targets
            .into_par_iter()
            .map(|(expected_id, addr)| {
                let req = P2pRpcRequest::SignThresholdTbs {
                    pub_bundle: wire_pub.clone(),
                    signer_set: signer_set.to_vec(),
                    tbs_der: ByteBuf::from(tbs_der.to_vec()),
                };
                match call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req)? {
                    P2pRpcResponse::ThresholdSigShare(w) => {
                        let native = w.try_into_native()?;
                        if native.node_id != expected_id {
                            return Err("replica returned mismatched node_id".into());
                        }
                        Ok(native)
                    }
                    P2pRpcResponse::Error(e) => Err(e),
                    _ => Err("unexpected RPC variant".into()),
                }
            })
            .collect()
    }

    /// Collects single-use ephemeral mask openings for a disputed `(bundle_id, slot_idx)`.
    pub fn request_disputed_slot_masks(
        &self,
        bundle_id: u64,
        slot_idx: usize,
        signer_set: &[NodeId],
    ) -> BTreeMap<NodeId, SlotMaskOpening> {
        let mut out = BTreeMap::new();
        for &id in signer_set {
            let Some(&addr) = self.node_addrs.get(&id) else {
                continue;
            };
            let req = P2pRpcRequest::OpenDisputedSlotMask {
                bundle_id,
                slot_idx,
                signer_set: signer_set.to_vec(),
            };
            if let Ok(P2pRpcResponse::DisputedSlotMask(w)) =
                call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req)
            {
                if let Ok(native) = w.try_into_native() {
                    if native.node_id == id {
                        out.insert(id, native);
                    }
                }
            }
        }
        out
    }

    /// Dispatches `DeriveEncryptedVetKdShare` over TCP, verifies every replica's `ML-DSA-65`
    /// share authentication signature, and homomorphically aggregates the encrypted shares.
    pub fn request_vetkd_aggregated_share(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: &PqVetKdCiphertext,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        let targets: Vec<(NodeId, SocketAddr)> = signer_set
            .iter()
            .map(|&id| {
                self.node_addrs
                    .get(&id)
                    .map(|&a| (id, a))
                    .ok_or_else(|| format!("missing node_id {} in cluster", id))
            })
            .collect::<Result<_, _>>()?;

        let enc_shares: Result<Vec<ReplicaEncryptedVetKdShare>, String> = targets
            .into_par_iter()
            .map(|(expected_id, addr)| {
                let req = P2pRpcRequest::DeriveEncryptedVetKdShare {
                    session_id,
                    enforced_scope: enforced_scope.to_string(),
                    enforced_identity: enforced_identity.to_string(),
                    signer_set: signer_set.to_vec(),
                    ciphertext: ciphertext.clone(),
                    tpk: tpk.clone(),
                };
                match call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req)? {
                    P2pRpcResponse::VetKdEncryptedShare(s) => {
                        if s.node_id != expected_id || s.session_id != session_id {
                            return Err("vetKD share node_id/session_id mismatch".into());
                        }
                        let pk_bytes = self.node_auth_pks[&expected_id];
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
                            .map_err(|_| "invalid replica auth PK".to_string())?;
                        let sig_vec = hex::decode(&s.replica_sig_hex)
                            .map_err(|_| "invalid vetKD share signature hex".to_string())?;
                        let sig_arr: [u8; SIG_BYTES] = sig_vec
                            .as_slice()
                            .try_into()
                            .map_err(|_| "invalid vetKD share ML-DSA-65 sig length".to_string())?;
                        let msg = s.signing_bytes(enforced_scope, enforced_identity);
                        if !pk.verify(&msg, &sig_arr, VETKD_SHARE_SIG_CTX) {
                            return Err(format!(
                                "replica #{} vetKD share ML-DSA-65 signature invalid",
                                expected_id
                            ));
                        }
                        Ok(s)
                    }
                    P2pRpcResponse::Error(e) => Err(e),
                    _ => Err("unexpected RPC variant".into()),
                }
            })
            .collect();

        aggregate_encrypted_vetkd_shares(&enc_shares?, signer_set.len())
    }

    pub fn query_cluster_health(&self) -> Vec<NodeHealthInfo> {
        self.node_addrs
            .iter()
            .filter_map(|(_, &addr)| {
                match call_p2p_rpc(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &P2pRpcRequest::GetHealth,
                ) {
                    Ok(P2pRpcResponse::Health(h)) => Some(h),
                    _ => None,
                }
            })
            .collect()
    }
}
