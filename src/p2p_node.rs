//! Real Networked P2P / TCP Replica Nodes (`1..=13` Independent Signer + `dACME` + `PQ-vetKD` Daemons)
//! Each replica runs on its own TCP socket, holds ONLY its isolated Shamir `ML-DSA-65` key share,
//! one-time nonce vault (with anti-reuse tombstones), and `PQ-vetKD` MLWE secret share!

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::pq_vetkd::{
    aggregate_encrypted_vetkd_shares, replica_derive_encrypted_vetkd_share,
    AggregatedEncryptedVetKdShare, PqTransportPublicKey, ReplicaEncryptedVetKdShare,
    ReplicaVetKdShare, WirePoly32,
};
use crate::ring::{Poly, PK_BYTES, SIG_BYTES};
use crate::shamir::NodeId;
use crate::signer::{replica_create_sig_share_bundle, ThresholdSigShareBundle};
use crate::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone, Serialize, Deserialize)]
pub struct WirePoly(pub Vec<i32>);

impl From<&Poly> for WirePoly {
    fn from(p: &Poly) -> Self {
        Self(p.0.to_vec())
    }
}

impl WirePoly {
    pub fn to_poly(&self) -> Poly {
        let arr: [i32; 256] = self.0.as_slice().try_into().expect("256 coeffs");
        Poly(arr)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WireNonceShare {
    pub bundle_id: u64,
    pub y_shares: Vec<[WirePoly; 5]>,
    pub y_blinds: Vec<[WirePoly; 5]>,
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
    pub fn into_native(self) -> ReplicaNonceBundleShare {
        ReplicaNonceBundleShare {
            bundle_id: self.bundle_id,
            y_shares: self
                .y_shares
                .into_iter()
                .map(|arr| core::array::from_fn(|i| arr[i].to_poly()))
                .collect(),
            y_blinds: self
                .y_blinds
                .into_iter()
                .map(|arr| core::array::from_fn(|i| arr[i].to_poly()))
                .collect(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WirePublicBundle {
    pub bundle_id: u64,
    pub bundle_width: usize,
    pub slots_w1_encoded: Vec<Vec<u8>>,
}

impl From<&PreSignatureBundlePublic> for WirePublicBundle {
    fn from(b: &PreSignatureBundlePublic) -> Self {
        Self {
            bundle_id: b.bundle_id,
            bundle_width: b.bundle_width,
            slots_w1_encoded: b.slots_w1_encoded.iter().map(|a| a.to_vec()).collect(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WireSigShareBundle {
    pub node_id: NodeId,
    pub bundle_id: u64,
    pub masked_z_shares: Vec<[WirePoly; 5]>,
    pub masked_blind_shares: Vec<[WirePoly; 5]>,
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
    pub fn into_native(self) -> ThresholdSigShareBundle {
        ThresholdSigShareBundle {
            node_id: self.node_id,
            bundle_id: self.bundle_id,
            masked_z_shares: self
                .masked_z_shares
                .into_iter()
                .map(|arr| core::array::from_fn(|i| arr[i].to_poly()))
                .collect(),
            masked_blind_shares: self
                .masked_blind_shares
                .into_iter()
                .map(|arr| core::array::from_fn(|i| arr[i].to_poly()))
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedNodeAcmeAttestation {
    pub node_id: NodeId,
    pub order_id: String,
    pub domain: String,
    pub verified_key_auth: String,
    pub node_sig_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeHealthInfo {
    pub node_id: NodeId,
    pub listen_addr: String,
    pub generation: u64,
    pub available_bundles: usize,
    pub consumed_bundles: usize,
    pub vetkd_enabled: bool,
    pub vetkd_derivations: u64,
}

#[derive(Serialize, Deserialize)]
pub enum P2pRpcRequest {
    ProvisionNonceShare(WireNonceShare),
    VerifyHttp01 {
        order_id: String,
        domain: String,
        http_target_addr: String,
        token: String,
        expected_key_auth: String,
    },
    SignThresholdTbs {
        pub_bundle: WirePublicBundle,
        signer_set: Vec<NodeId>,
        tbs_der: Vec<u8>,
    },
    DeriveEncryptedVetKdShare {
        session_id: u64,
        enforced_scope: String,
        enforced_identity: String,
        signer_set: Vec<NodeId>,
        u_vec: Vec<WirePoly32>,
        tpk: PqTransportPublicKey,
    },
    GetHealth,
}

#[derive(Serialize, Deserialize)]
pub enum P2pRpcResponse {
    Ack,
    Http01Verified(SignedNodeAcmeAttestation),
    ThresholdSigShare(WireSigShareBundle),
    VetKdEncryptedShare(ReplicaEncryptedVetKdShare),
    Health(NodeHealthInfo),
    Error(String),
}

fn send_frame<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len).map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}

fn recv_frame<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 32 * 1024 * 1024 {
        return Err("RPC frame exceeds 32 MiB safety limit".into());
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

pub fn call_p2p_rpc(addr: SocketAddr, req: &P2pRpcRequest) -> Result<P2pRpcResponse, String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    send_frame(&mut stream, req)?;
    recv_frame(&mut stream)
}

fn fetch_http01_token(target_addr: &str, domain: &str, token: &str) -> Result<String, String> {
    let sock_addr: SocketAddr = target_addr
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let mut stream =
        TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;

    let req = format!(
        "GET /.well-known/acme-challenge/{} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        token, domain
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp).map_err(|e| e.to_string())?;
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

struct ReplicaVault {
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    vetkd_derivations: u64,
    node_auth_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    nonce_vault: BTreeMap<u64, ReplicaNonceBundleShare>,
    consumed_bundle_ids: BTreeSet<u64>,
    rng: ChaCha20Rng,
}

pub fn dacme_statement_bytes(
    node_id: NodeId,
    order_id: &str,
    domain: &str,
    key_auth: &str,
) -> Vec<u8> {
    format!(
        "QTN-DACME-ATTEST-V1|node={}|order={}|domain={}|ka={}",
        node_id, order_id, domain, key_auth
    )
    .into_bytes()
}

pub fn spawn_replica_tcp_daemon(
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
) -> (SocketAddr, [u8; PK_BYTES]) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind replica TCP socket");
    let listen_addr = listener.local_addr().unwrap();
    let node_id = replica_state.node_id;

    let (auth_pk, auth_sk) =
        ml_dsa_65::KG::try_keygen().expect("generate replica ML-DSA-65 identity");
    let auth_pk_bytes = auth_pk.into_bytes();
    let auth_sk_bytes = auth_sk.into_bytes();

    let vault = Arc::new(Mutex::new(ReplicaVault {
        transcript,
        replica_state,
        vetkd_share,
        vetkd_derivations: 0,
        node_auth_sk_bytes: auth_sk_bytes,
        nonce_vault: BTreeMap::new(),
        consumed_bundle_ids: BTreeSet::new(),
        rng: ChaCha20Rng::seed_from_u64(0x9000_0000u64 + node_id as u64),
    }));

    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            let vault_ref = Arc::clone(&vault);
            let addr_str = listen_addr.to_string();
            thread::spawn(move || {
                let mut stream = incoming;
                let Ok(req) = recv_frame::<P2pRpcRequest>(&mut stream) else {
                    return;
                };
                let resp = match req {
                    P2pRpcRequest::ProvisionNonceShare(wire_sh) => {
                        let mut v = vault_ref.lock().unwrap();
                        if v.consumed_bundle_ids.contains(&wire_sh.bundle_id) {
                            P2pRpcResponse::Error("cannot re-provision consumed bundle_id".into())
                        } else {
                            v.nonce_vault.insert(wire_sh.bundle_id, wire_sh.into_native());
                            P2pRpcResponse::Ack
                        }
                    }
                    P2pRpcRequest::VerifyHttp01 {
                        order_id,
                        domain,
                        http_target_addr,
                        token,
                        expected_key_auth,
                    } => match fetch_http01_token(&http_target_addr, &domain, &token) {
                        Ok(actual_body) if actual_body == expected_key_auth => {
                            let sk_bytes = vault_ref.lock().unwrap().node_auth_sk_bytes;
                            let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes).unwrap();
                            let msg =
                                dacme_statement_bytes(node_id, &order_id, &domain, &actual_body);
                            let sig = sk
                                .try_sign(&msg, b"qtn-dacme-v1")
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
                    P2pRpcRequest::SignThresholdTbs {
                        pub_bundle,
                        signer_set,
                        tbs_der,
                    } => {
                        let (transcript_cl, rep_cl, nonce_sh) = {
                            let mut v = vault_ref.lock().unwrap();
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
                            let Some(sh) = v.nonce_vault.remove(&pub_bundle.bundle_id) else {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "missing bundle_id {} on replica #{}",
                                        pub_bundle.bundle_id, node_id
                                    )),
                                );
                                return;
                            };
                            v.consumed_bundle_ids.insert(pub_bundle.bundle_id);
                            (v.transcript.clone(), v.replica_state.clone(), sh)
                        };

                        let reconstructed_pub = PreSignatureBundlePublic {
                            bundle_id: pub_bundle.bundle_id,
                            bundle_width: pub_bundle.bundle_width,
                            slots_w1_encoded: pub_bundle
                                .slots_w1_encoded
                                .iter()
                                .map(|v| v.as_slice().try_into().expect("768B w1"))
                                .collect(),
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
                    P2pRpcRequest::DeriveEncryptedVetKdShare {
                        session_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                        u_vec,
                        tpk,
                    } => {
                        let mut v = vault_ref.lock().unwrap();
                        if let Some(vet_sh) = v.vetkd_share.clone() {
                            let enc_sh = replica_derive_encrypted_vetkd_share(
                                &vet_sh,
                                &signer_set,
                                session_id,
                                &enforced_scope,
                                &enforced_identity,
                                &u_vec,
                                &tpk,
                                &mut v.rng,
                            );
                            v.vetkd_derivations += 1;
                            P2pRpcResponse::VetKdEncryptedShare(enc_sh)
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

pub struct NetworkedP2pCluster {
    pub node_addrs: BTreeMap<NodeId, SocketAddr>,
    pub node_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
}

impl NetworkedP2pCluster {
    pub fn broadcast_verify_http01(
        &self,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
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
                };
                match call_p2p_rpc(addr, &req) {
                    Ok(P2pRpcResponse::Http01Verified(att)) if att.node_id == id => {
                        let pk_bytes = self.node_auth_pks[&id];
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).ok()?;
                        let sig_vec = hex::decode(&att.node_sig_hex).ok()?;
                        let sig_arr: [u8; SIG_BYTES] = sig_vec.as_slice().try_into().ok()?;
                        let msg =
                            dacme_statement_bytes(id, order_id, domain, &att.verified_key_auth);
                        if pk.verify(&msg, &sig_arr, b"qtn-dacme-v1") {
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
            .map(|&id| (id, self.node_addrs[&id]))
            .collect();

        targets
            .into_par_iter()
            .map(|(_id, addr)| {
                let req = P2pRpcRequest::SignThresholdTbs {
                    pub_bundle: wire_pub.clone(),
                    signer_set: signer_set.to_vec(),
                    tbs_der: tbs_der.to_vec(),
                };
                match call_p2p_rpc(addr, &req)? {
                    P2pRpcResponse::ThresholdSigShare(w) => Ok(w.into_native()),
                    P2pRpcResponse::Error(e) => Err(e),
                    _ => Err("unexpected RPC variant".into()),
                }
            })
            .collect()
    }

    /// Dispatches `DeriveEncryptedVetKdShare` over TCP to `signer_set` (`9-of-13` nodes) and
    /// homomorphically aggregates the `9` transport-encrypted shares on the untrusted gateway!
    pub fn request_vetkd_aggregated_share(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        u_vec: &[WirePoly32],
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        let targets: Vec<(NodeId, SocketAddr)> = signer_set
            .iter()
            .map(|&id| (id, self.node_addrs[&id]))
            .collect();

        let enc_shares: Result<Vec<ReplicaEncryptedVetKdShare>, String> = targets
            .into_par_iter()
            .map(|(_id, addr)| {
                let req = P2pRpcRequest::DeriveEncryptedVetKdShare {
                    session_id,
                    enforced_scope: enforced_scope.to_string(),
                    enforced_identity: enforced_identity.to_string(),
                    signer_set: signer_set.to_vec(),
                    u_vec: u_vec.to_vec(),
                    tpk: tpk.clone(),
                };
                match call_p2p_rpc(addr, &req)? {
                    P2pRpcResponse::VetKdEncryptedShare(s) => Ok(s),
                    P2pRpcResponse::Error(e) => Err(e),
                    _ => Err("unexpected RPC variant".into()),
                }
            })
            .collect();

        Ok(aggregate_encrypted_vetkd_shares(&enc_shares?))
    }

    pub fn query_cluster_health(&self) -> Vec<NodeHealthInfo> {
        self.node_addrs
            .iter()
            .filter_map(|(_, &addr)| match call_p2p_rpc(addr, &P2pRpcRequest::GetHealth) {
                Ok(P2pRpcResponse::Health(h)) => Some(h),
                _ => None,
            })
            .collect()
    }
}
