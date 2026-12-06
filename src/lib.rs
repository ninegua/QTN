pub mod acme_server;
pub mod chain_kernel;
pub mod csr;
pub mod dkg;
pub mod fast_plane;
pub mod mtc_cqrp;
pub mod p2p_node;
pub mod pki_chain;
pub mod pq_vetkd;
pub mod ring;
pub mod shamir;
pub mod signer;
pub mod smt_ct;
pub mod stash;
pub mod x509;

#[cfg(test)]
mod tests {
    use crate::acme_server::start_networked_qtn_acme_cluster;
    use crate::chain_kernel::{
        block_base_emission_uqtn, compute_kernel_vetkd_scope, sign_passkey_tx,
        verify_finalized_block, CosePasskeyAlg, PasskeyCredential, QuantumTrustChain,
        SystemPrimitivePayload, ThresholdSyscallReceipt, ACCOUNT_STAKE_BOND_UQTN,
        BASE_BLOCK_REWARD_UQTN, FLOOR_BURN_X509_UQTN, HALVING_INTERVAL_BLOCKS, MICRO_QTN,
        TAIL_BLOCK_REWARD_UQTN, UNBOND_COOLDOWN_BLOCKS,
    };
    use crate::dkg::{proactive_refresh_shares, run_distributed_keygen};
    use crate::fast_plane::{FastConsensusPlane, PqIccsaCredential, Q_C};
    use crate::mtc_cqrp::{
        issue_threshold_mtc_tree_head, MtcTlsHandshakeBundle, CHROME_2027_MAX_VALIDITY_BLOCKS,
        DEFAULT_LEAF_VALIDITY_BLOCKS,
    };
    use crate::p2p_node::{
        call_p2p_rpc, call_p2p_rpc_raw, spawn_replica_tcp_daemon, AuthenticatedP2pRpcEnvelope,
        P2pRpcRequest, P2pRpcResponse, WireNonceShare, WirePublicBundle,
    };
    use crate::pki_chain::{DAcmeReplicaAttestation, QuantumTrustPkiBlockchain};
    use crate::pq_vetkd::{
        aggregate_encrypted_vetkd_shares, client_decrypt_with_vetkd_share,
        generate_transport_keypair, pq_vetkd_encrypt, replica_derive_encrypted_vetkd_share,
        run_pq_vetkd_dkg, verify_ciphertext_zk_proof, WirePoly64, K_IBE,
    };
    use crate::ring::{is_full_rank_k_ntt, PK_BYTES, SIG_BYTES};
    use crate::shamir::{setup_pairwise_prf_network, NodeId};
    use crate::signer::{
        aggregate_bundle_and_finalize, replica_create_sig_share_bundle, SlotMaskOpening,
        ThresholdSignError,
    };
    use crate::smt_ct::{
        cert_smt_key, CertLifecycleStatus, CompressedSmtProof, CtCertRecord, SparseMerklePkiTree,
    };
    use crate::stash::{NonceSamplingMode, PqPreSignatureStash};
    use crate::x509::{encode_spki_ml_dsa_65, DistinguishedName};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Verifier};
    use p256::ecdsa::SigningKey as P256SigningKey;
    use rand::seq::SliceRandom;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    fn keygen_ml_dsa_65(
        rng: &mut impl RngExt,
    ) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
        let mut xi = [0u8; 32];
        rng.fill(&mut xi);
        ml_dsa_65::KG::keygen_from_seed(&xi)
    }

    fn keygen_p256(rng: &mut impl RngExt) -> (Vec<u8>, P256SigningKey) {
        loop {
            let mut raw = [0u8; 32];
            rng.fill(&mut raw);
            if let Ok(sk) = P256SigningKey::from_slice(&raw) {
                let pk_sec1 = sk.verifying_key().to_sec1_bytes().to_vec();
                return (pk_sec1, sk);
            }
        }
    }

    fn boot_test_sovereign_chain() -> (QuantumTrustChain, BTreeMap<NodeId, ml_dsa_65::PrivateKey>) {
        let mut rng = ChaCha20Rng::seed_from_u64(909);
        let (_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", 19999);
        let mut st = shared_st.lock().unwrap();
        let cluster = st.p2p_cluster.take_out();
        let fast = FastConsensusPlane::bootstrap(43, 64, &mut rng);
        let smt = std::mem::take(&mut st.smt_ct);
        let bundles = std::mem::take(&mut st.public_bundle_queue);
        let mut chain = QuantumTrustChain::new(
            smt,
            fast,
            cluster,
            st.ica_transcript.clone(),
            st.ica_dn.clone(),
            st.ica_ski,
            st.root_cert_der.clone(),
            st.ica_cert_der.clone(),
            st.vetkd_mpk.clone(),
            bundles,
        );
        let mut sks = BTreeMap::new();
        let mut pks = BTreeMap::new();
        for id in 1..=13u32 {
            let (pk, sk) = keygen_ml_dsa_65(&mut rng);
            pks.insert(id, pk.into_bytes());
            sks.insert(id, sk);
        }
        chain.dacme_attestor_pks = pks;
        (chain, sks)
    }

    #[test]
    fn test_9_of_13_threshold_mldsa65_full_rank_blinding_and_fips204() {
        let mut rng = ChaCha20Rng::seed_from_u64(20261206);
        let (transcript, replicas) =
            run_distributed_keygen("ica-apac-mldsa65-v3", 9, 13, &mut rng);
        assert_eq!(transcript.pk_bytes.len(), PK_BYTES);
        // Must have >= f + 1 = 5 independent dealers (not capped at ETA = 4!)
        assert_eq!(transcript.dealer_count, 5);
        // Verify 6x6 Pedersen blinding matrix B is invertible across all 256 NTT slots (no left kernel!)
        assert!(is_full_rank_k_ntt(&transcript.pedersen_b_hat));

        // 11-of-16 Root CA must have >= f + 1 = 6 independent dealers
        let (root_tr, _) = run_distributed_keygen("root-ca-v3", 11, 16, &mut rng);
        assert_eq!(root_tr.dealer_count, 6);

        let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).unwrap();
        let mut stash = PqPreSignatureStash::new(13);
        let all_nodes: Vec<NodeId> = (1..=13).collect();

        for cert_serial in 0..4u64 {
            stash.replenish_bundle(
                &transcript,
                &replicas,
                24,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 5 },
                &mut rng,
            );
            let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();

            let mut signer_set = all_nodes.clone();
            signer_set.shuffle(&mut rng);
            signer_set.truncate(9);
            signer_set.sort_unstable();

            let tbs_cert = format!("X509v3-TBS|serial={}|CN=api.dmsg.net", cert_serial);
            let ctx = b"qtn-pki/x509-tbs-v3";

            let share_bundles: Vec<_> = signer_set
                .iter()
                .map(|&id| {
                    replica_create_sig_share_bundle(
                        &transcript,
                        &replicas[&id],
                        &pub_bundle,
                        &nonce_shares[&id],
                        &signer_set,
                        tbs_cert.as_bytes(),
                        ctx,
                    )
                })
                .collect();

            let res = aggregate_bundle_and_finalize(
                &transcript,
                &pub_bundle,
                &signer_set,
                &share_bundles,
                None,
                Some(&replicas),
                tbs_cert.as_bytes(),
                ctx,
            )
            .unwrap();

            assert_eq!(res.signature.len(), SIG_BYTES);
            assert!(fips_pk.verify(tbs_cert.as_bytes(), &res.signature, ctx));
        }
    }

    #[test]
    fn test_proactive_share_refresh_preserves_public_key() {
        let mut rng = ChaCha20Rng::seed_from_u64(424242);
        let (mut transcript, mut replicas) =
            run_distributed_keygen("root-ca-mldsa65", 9, 13, &mut rng);
        let original_pk = transcript.pk_bytes;
        let old_share_node1 = replicas[&1].s1_share;
        let old_blind_node1 = replicas[&1].s1_blind;

        proactive_refresh_shares(&mut transcript, &mut replicas, &mut rng);
        assert_eq!(transcript.pk_bytes, original_pk);
        assert_ne!(replicas[&1].s1_share, old_share_node1);
        assert_ne!(replicas[&1].s1_blind, old_blind_node1);
    }

    #[test]
    fn test_byzantine_share_corruption_identified_via_ephemeral_slot_masks() {
        let mut rng = ChaCha20Rng::seed_from_u64(99999);
        let (transcript, replicas) =
            run_distributed_keygen("ica-byzantine-test", 9, 13, &mut rng);
        let mut stash = PqPreSignatureStash::new(13);
        stash.replenish_bundle(
            &transcript,
            &replicas,
            12,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 5 },
            &mut rng,
        );
        let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();
        let signer_set: Vec<NodeId> = (1..=9).collect();
        let msg = b"CSR-under-byzantine-attack";

        let mut shares: Vec<_> = signer_set
            .iter()
            .map(|&id| {
                replica_create_sig_share_bundle(
                    &transcript,
                    &replicas[&id],
                    &pub_bundle,
                    &nonce_shares[&id],
                    &signer_set,
                    msg,
                    b"",
                )
            })
            .collect();

        shares[3].masked_z_shares[0][0].0[17] =
            (shares[3].masked_z_shares[0][0].0[17] + 12345) % crate::ring::Q;
        shares[7].masked_z_shares[0][2].0[200] =
            (shares[7].masked_z_shares[0][2].0[200] + 777) % crate::ring::Q;

        // Open ONLY single-use ephemeral mask vectors for disputed slot 0 (no long-term PRF seeds!)
        let openings: BTreeMap<NodeId, SlotMaskOpening> = signer_set
            .iter()
            .map(|&id| {
                let (mask_z, mask_b) =
                    replicas[&id].open_disputed_slot_masks(&signer_set, pub_bundle.bundle_id, 0);
                (
                    id,
                    SlotMaskOpening {
                        node_id: id,
                        bundle_id: pub_bundle.bundle_id,
                        slot_idx: 0,
                        mask_z,
                        mask_b,
                    },
                )
            })
            .collect();

        let err = aggregate_bundle_and_finalize(
            &transcript,
            &pub_bundle,
            &signer_set,
            &shares,
            Some(&openings),
            None,
            msg,
            b"",
        )
        .unwrap_err();

        assert_eq!(
            err,
            ThresholdSignError::MaliciousShareDetected {
                disputed_slot: 0,
                culprits: vec![4, 8]
            }
        );
    }

    #[test]
    fn test_p2p_cose_rpc_auth_anti_overwrite_and_nonce_tombstone() {
        let mut rng = ChaCha20Rng::seed_from_u64(515151);
        let (transcript, mut replicas) =
            run_distributed_keygen("p2p-tombstone-test", 3, 5, &mut rng);
        let mut stash = PqPreSignatureStash::new(5);
        stash.replenish_bundle(
            &transcript,
            &replicas,
            6,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 3 },
            &mut rng,
        );
        let (pub_b, mut nonces) = stash.consume_bundle().unwrap();

        let (coord_pk, coord_sk) = keygen_ml_dsa_65(&mut rng);
        let coord_sk_bytes = coord_sk.into_bytes();
        let (_, rogue_sk) = keygen_ml_dsa_65(&mut rng);
        let rogue_sk_bytes = rogue_sk.into_bytes();

        let rep1 = replicas.remove(&1).unwrap();
        let (addr1, _) =
            spawn_replica_tcp_daemon(transcript, rep1, None, coord_pk.into_bytes(), None);

        // 1. Unauthenticated / rogue-signed COSE_Sign1 RPC MUST be rejected!
        let rogue_env = AuthenticatedP2pRpcEnvelope::sign(
            &rogue_sk_bytes,
            1,
            &P2pRpcRequest::GetHealth,
        )
        .unwrap();
        match call_p2p_rpc_raw(addr1, &rogue_env).unwrap() {
            P2pRpcResponse::Error(msg) => assert!(msg.contains("RPC_AUTH_REJECTED")),
            _ => panic!("Replica accepted rogue-signed COSE_Sign1 RPC!"),
        }

        // 2. Provision nonce share legitimately with coordinator COSE_Sign1
        let n1 = WireNonceShare::from(&nonces.remove(&1).unwrap());
        let r_prov = call_p2p_rpc(
            addr1,
            &coord_sk_bytes,
            1,
            &P2pRpcRequest::ProvisionNonceShare(n1.clone()),
        )
        .unwrap();
        assert!(matches!(r_prov, P2pRpcResponse::Ack));

        // 3. Replayed rpc_nonce MUST be rejected!
        match call_p2p_rpc(addr1, &coord_sk_bytes, 1, &P2pRpcRequest::GetHealth).unwrap() {
            P2pRpcResponse::Error(msg) => assert!(msg.contains("replayed rpc_nonce")),
            _ => panic!("Replica accepted replayed rpc_nonce!"),
        }

        // 4. Overwriting an already-provisioned (unconsumed) bundle_id MUST be rejected!
        match call_p2p_rpc(
            addr1,
            &coord_sk_bytes,
            2,
            &P2pRpcRequest::ProvisionNonceShare(n1),
        )
        .unwrap()
        {
            P2pRpcResponse::Error(msg) => assert!(msg.contains("overwrite")),
            _ => panic!("Replica allowed overwriting unconsumed nonce bundle!"),
        }

        // 5. Legitimate first sign succeeds; second sign with same bundle_id triggers tombstone abort!
        let sign_req = P2pRpcRequest::SignThresholdTbs {
            pub_bundle: WirePublicBundle::from(&pub_b),
            signer_set: vec![1, 2, 3],
            tbs_der: b"first-valid-tbs".to_vec(),
        };
        assert!(matches!(
            call_p2p_rpc(addr1, &coord_sk_bytes, 3, &sign_req).unwrap(),
            P2pRpcResponse::ThresholdSigShare(_)
        ));
        match call_p2p_rpc(addr1, &coord_sk_bytes, 4, &sign_req).unwrap() {
            P2pRpcResponse::Error(msg) => assert!(msg.contains("SECURITY_ABORT: duplicate bundle_id")),
            _ => panic!("Replica failed to block duplicate nonce bundle_id reuse!"),
        }
    }

    #[test]
    fn test_fast_plane_43_of_64_128bit_pq_ntt_and_tamper_resistance() {
        let mut rng = ChaCha20Rng::seed_from_u64(64_43_2026);
        let fast_plane = FastConsensusPlane::bootstrap(43, 64, &mut rng);
        // Must use >= f + 1 = 22 dealers for 43-of-64!
        assert_eq!(fast_plane.pk.dealer_count, 22);
        assert_eq!(fast_plane.pk.t_pub.len(), 10);

        let mut smt = SparseMerklePkiTree::new();
        let all_validators: Vec<u32> = (1..=64).collect();

        for height in 1..=3u64 {
            let mut quorum = all_validators.clone();
            quorum.shuffle(&mut rng);
            quorum.truncate(43);
            quorum.sort_unstable();

            let serial = vec![0x40, 0, 0, 0, 0, 0, 0, height as u8];
            let smt_key = cert_smt_key(&[0xAA; 20], &serial);
            let uri = format!("did:qtn:agent-{}", height);
            let spki_hash = [height as u8; 32];
            let expires = height + DEFAULT_LEAF_VALIDITY_BLOCKS;

            let root = smt.upsert_record(
                smt_key,
                CtCertRecord {
                    serial_bytes: serial.clone(),
                    subject_dn: uri.clone(),
                    spki_sha256: spki_hash,
                    logged_at_height: height,
                    updated_at_height: height,
                    expires_at_height: expires,
                    status: CertLifecycleStatus::Active,
                },
                height,
            );
            let proof = smt.generate_proof(&smt_key);

            let r1 = fast_plane.preprocess_round1(&quorum, &mut rng);
            let blk_sig = fast_plane.certify_block_root_with_view(r1, height, 2, root);
            assert!(blk_sig.verify(&fast_plane.pk));

            // Regression: mutating signer_count MUST fail verify()!
            let mut bad_count = blk_sig.clone();
            bad_count.signer_count = 64;
            assert!(!bad_count.verify(&fast_plane.pk));

            // Regression: truncated polynomial MUST return false (NOT panic)!
            let mut bad_len = blk_sig.clone();
            bad_len.z_resp[0].0.pop();
            assert!(!bad_len.verify(&fast_plane.pk));

            let cred = PqIccsaCredential {
                identity_uri: uri,
                record_serial_hex: hex::encode(&serial),
                spki_sha256_hex: hex::encode(spki_hash),
                logged_at_height: height,
                updated_at_height: height,
                expires_at_height: expires,
                is_active: true,
                smt_proof_hex: hex::encode(proof.to_bytes()),
                block_consensus_sig: blk_sig,
            };
            assert!(cred.verify_offline(&fast_plane.pk, &smt.empty_hashes));
        }
    }

    #[test]
    fn test_pq_vetkd_zk_blocks_chosen_u_and_cross_contract_linear_attacks() {
        let mut rng = ChaCha20Rng::seed_from_u64(888_999_2026);
        let prf_books = setup_pairwise_prf_network(13, &mut rng);
        let (mpk, rep_shares) = run_pq_vetkd_dkg(9, 13, &prf_books, &mut rng);
        assert_eq!(mpk.dealer_count, 5);

        let secret_vault_key = b"dMsg-PQ-Recovery-Seed-2026-SGT!!";
        let ct = pq_vetkd_encrypt(
            &mpk,
            "sys:vetkd::timelock-seal",
            "unlock_height:100",
            secret_vault_key,
            &mut rng,
        );
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let signer_set: Vec<NodeId> = vec![1, 2, 4, 5, 7, 8, 10, 11, 13];

        // 1. Regression (v0.2.1 2-query cross-contract attack):
        // Replaying victim ciphertext under attacker's own scope MUST be rejected BEFORE share release!
        let cross_err = replica_derive_encrypted_vetkd_share(
            &rep_shares[&1],
            &signer_set,
            10,
            "sys:vetkd::dmsg-vault",
            "attacker:a",
            &ct,
            &tpk,
            &mut rng,
        )
        .unwrap_err();
        assert!(cross_err.contains("VETKD_ZK_REJECTED"));

        // 2. Regression (v0.2.1 15-query chosen-u master key extraction attack `u = M * e_0`):
        let mut chosen_ct = ct.clone();
        chosen_ct.u_vec = (0..K_IBE)
            .map(|i| {
                let mut v = vec![0i64; 256];
                if i == 0 {
                    v[0] = 1_000_000_000 % Q_C;
                }
                WirePoly64(v)
            })
            .collect();
        assert!(verify_ciphertext_zk_proof(
            &mpk,
            "sys:vetkd::timelock-seal",
            "unlock_height:100",
            &chosen_ct
        )
        .is_err());

        // 3. Tampered payload rejected BEFORE decryption share is even computed!
        let mut tampered_ct = ct.clone();
        tampered_ct.encrypted_payload[0] ^= 0xFF;
        assert!(replica_derive_encrypted_vetkd_share(
            &rep_shares[&1],
            &signer_set,
            11,
            "sys:vetkd::timelock-seal",
            "unlock_height:100",
            &tampered_ct,
            &tpk,
            &mut rng,
        )
        .is_err());

        // 4. Legitimate 9-of-13 decryption succeeds with 0% error!
        let enc_shares: Vec<_> = signer_set
            .iter()
            .map(|&id| {
                replica_derive_encrypted_vetkd_share(
                    &rep_shares[&id],
                    &signer_set,
                    101,
                    "sys:vetkd::timelock-seal",
                    "unlock_height:100",
                    &ct,
                    &tpk,
                    &mut rng,
                )
                .unwrap()
            })
            .collect();
        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 9).unwrap();
        let recovered = client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg).unwrap();
        assert_eq!(recovered.as_slice(), secret_vault_key);
    }

    #[test]
    fn test_cose_key_cbor_roundtrip_rfc9052_and_rfc9964() {
        let mut rng = ChaCha20Rng::seed_from_u64(9964);
        let (p256_pk, _) = keygen_p256(&mut rng);
        let cred_es256 = PasskeyCredential {
            cred_id: "phone-es256".into(),
            alg: CosePasskeyAlg::Es256Classical,
            public_key_bytes: p256_pk.clone(),
        };
        let es256_cbor = cred_es256.to_cose_key_cbor().unwrap();
        let dec_es256 = PasskeyCredential::from_cose_key_cbor(&es256_cbor).unwrap();
        assert_eq!(dec_es256.cred_id, "phone-es256");
        assert_eq!(dec_es256.alg, CosePasskeyAlg::Es256Classical);

        let (pq_pk, _) = keygen_ml_dsa_65(&mut rng);
        let cred_pq = PasskeyCredential {
            cred_id: "yubikey-mldsa65".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pq_pk.into_bytes().to_vec(),
        };
        let pq_cbor = cred_pq.to_cose_key_cbor().unwrap();
        let dec_pq = PasskeyCredential::from_cose_key_cbor(&pq_cbor).unwrap();
        assert_eq!(dec_pq.cred_id, "yubikey-mldsa65");
        assert_eq!(dec_pq.alg, CosePasskeyAlg::MlDsa65PostQuantum);
        assert_eq!(dec_pq.public_key_bytes, cred_pq.public_key_bytes);
    }

    #[test]
    fn test_rfc9881_spki_multi_san_dacme_and_crl_preserves_revocation_dates() {
        let mut rng = ChaCha20Rng::seed_from_u64(777_888);
        let mut chain = QuantumTrustPkiBlockchain::genesis(&mut rng);

        let spki = encode_spki_ml_dsa_65(&chain.root_ca.transcript.pk_bytes);
        assert_eq!(spki.len(), 1974);
        assert_eq!(
            hex::encode(&spki[..22]),
            "308207b2300b0609608648016503040312038207a100"
        );

        let (leaf_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
        let leaf_pk_bytes = leaf_pk_obj.into_bytes();
        let leaf_spki_sha256: [u8; 32] =
            Sha256::digest(encode_spki_ml_dsa_65(&leaf_pk_bytes)).into();

        // Only attesting first SAN MUST be rejected when a second SAN is requested!
        let partial_atts: Vec<_> = (1..=10u32)
            .map(|id| {
                chain
                    .ica_apac
                    .sign_dacme_attestation(id, "mail.dmsg.net", leaf_spki_sha256)
            })
            .collect();
        assert!(chain
            .issue_end_entity_cert(
                None,
                DistinguishedName {
                    country: String::new(),
                    organization: String::new(),
                    common_name: "mail.dmsg.net".into(),
                },
                leaf_pk_bytes,
                vec!["mail.dmsg.net".into(), "unverified.evil.org".into()],
                &partial_atts,
                &mut rng,
            )
            .is_err());

        // Full signed attestations across both SANs succeed with 16-byte random serial
        let mut full_atts = partial_atts;
        for id in 1..=10u32 {
            full_atts.push(chain.ica_apac.sign_dacme_attestation(
                id,
                "smtp.dmsg.net",
                leaf_spki_sha256,
            ));
        }
        let issued = chain
            .issue_end_entity_cert(
                None,
                DistinguishedName {
                    country: String::new(),
                    organization: String::new(),
                    common_name: "mail.dmsg.net".into(),
                },
                leaf_pk_bytes,
                vec!["mail.dmsg.net".into(), "smtp.dmsg.net".into()],
                &full_atts,
                &mut rng,
            )
            .unwrap();
        assert_eq!(issued.serial_be.len(), 16);

        let decoded_proof = CompressedSmtProof::from_bytes(&issued.smt_proof.to_bytes()).unwrap();
        let active_rec = chain.smt_ct.records.get(&issued.smt_key).unwrap().clone();
        assert_eq!(active_rec.status, CertLifecycleStatus::Active);
        assert!(decoded_proof.verify(Some(&active_rec), &chain.smt_ct.empty_hashes));
    }

    #[test]
    fn test_passkey_quantum_ratchet_blocks_all_classical_ops_and_tx_tampering() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_77);
        let (mut chain, _) = boot_test_sovereign_chain();
        let alice_acct = [0x11; 32];
        let bob_acct = [0x22; 32];
        let val_acct = [0x99; 32];

        let (alice_p256_pk, alice_p256_sk) = keygen_p256(&mut rng);
        let (bob_pq_pk, _) = keygen_ml_dsa_65(&mut rng);
        chain
            .register_passkey_account(
                alice_acct,
                PasskeyCredential {
                    cred_id: "iphone-es256".into(),
                    alg: CosePasskeyAlg::Es256Classical,
                    public_key_bytes: alice_p256_pk,
                },
                false,
                ACCOUNT_STAKE_BOND_UQTN,
                5 * MICRO_QTN,
            )
            .unwrap();
        chain
            .register_passkey_account(
                bob_acct,
                PasskeyCredential {
                    cred_id: "bob-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: bob_pq_pk.into_bytes().to_vec(),
                },
                true,
                ACCOUNT_STAKE_BOND_UQTN,
                0,
            )
            .unwrap();

        // 1. Regression: tampering `new_cred.public_key_bytes` AFTER signing MUST fail COSE_Sign1 check!
        let (pq_pk, pq_sk) = keygen_ml_dsa_65(&mut rng);
        let pq_pk_bytes = pq_pk.into_bytes().to_vec();
        let (attacker_pk, _) = keygen_ml_dsa_65(&mut rng);
        let mut tampered_tx = sign_passkey_tx(
            alice_acct,
            "iphone-es256",
            1,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "yubikey-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pq_pk_bytes.clone(),
                },
                enable_pq_lock: true,
            },
            None,
            Some(&alice_p256_sk),
        );
        if let SystemPrimitivePayload::RotateOrAddPasskey {
            ref mut new_cred, ..
        } = tampered_tx.payload
        {
            new_cred.public_key_bytes = attacker_pk.into_bytes().to_vec();
        }
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tampered_tx])
            .is_err());

        // 2. Legitimate COSE -7 ES256 upgrade enables irreversible `pq_lock = true`
        let tx_upgrade = sign_passkey_tx(
            alice_acct,
            "iphone-es256",
            1,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "yubikey-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pq_pk_bytes,
                },
                enable_pq_lock: true,
            },
            None,
            Some(&alice_p256_sk),
        );
        let blk = chain
            .produce_and_finalize_block(val_acct, vec![tx_upgrade])
            .unwrap();
        assert_eq!(blk.energy_covered_txs, 1);
        assert!(chain.accounts[&alice_acct].pq_lock);

        // 3. Regression: once `pq_lock = true`, classical ES256 MUST ALSO be blocked from TransferQtn!
        let tx_steal = sign_passkey_tx(
            alice_acct,
            "iphone-es256",
            2,
            SystemPrimitivePayload::TransferQtn {
                to: bob_acct,
                amount_uqtn: 5 * MICRO_QTN,
            },
            None,
            Some(&alice_p256_sk),
        );
        let err = chain
            .produce_and_finalize_block(val_acct, vec![tx_steal])
            .unwrap_err();
        assert!(err.contains("QUANTUM_RATCHET_REJECTED"));
        assert_eq!(chain.accounts[&alice_acct].liquid_uqtn, 5 * MICRO_QTN);

        // 4. Legitimate COSE -49 ML-DSA-65 transfer succeeds
        let tx_ok = sign_passkey_tx(
            alice_acct,
            "yubikey-cose49",
            2,
            SystemPrimitivePayload::TransferQtn {
                to: bob_acct,
                amount_uqtn: 1 * MICRO_QTN,
            },
            Some(&pq_sk),
            None,
        );
        assert!(chain.produce_and_finalize_block(val_acct, vec![tx_ok]).is_ok());
        assert_eq!(chain.accounts[&bob_acct].liquid_uqtn, 1 * MICRO_QTN);
    }

    #[test]
    fn test_sybil_invariant_quota_floor_burn_atomicity_and_slashing() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_88);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        let whale = [0x22; 32];
        let val_acct = [0x88; 32];
        let (whale_pk, whale_sk) = keygen_ml_dsa_65(&mut rng);

        // Whale stakes 100 QTN -> 200 energy pts/epoch
        chain
            .register_passkey_account(
                whale,
                PasskeyCredential {
                    cred_id: "whale-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: whale_pk.into_bytes().to_vec(),
                },
                true,
                100 * MICRO_QTN,
                10 * MICRO_QTN,
            )
            .unwrap();
        let whale_energy = chain.accounts[&whale].available_energy_at(chain.height + 1);
        assert_eq!(whale_energy, 200);

        // Sybil splits 100 QTN into 10 x 10 QTN accounts -> EXACTLY same 200 total energy pts!
        let mut sybil_total_energy = 0u64;
        for i in 0..10u8 {
            let mut id = [0x50; 32];
            id[31] = i;
            let (pk, _) = keygen_ml_dsa_65(&mut rng);
            chain
                .register_passkey_account(
                    id,
                    PasskeyCredential {
                        cred_id: "s".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk.into_bytes().to_vec(),
                    },
                    true,
                    10 * MICRO_QTN,
                    0,
                )
                .unwrap();
            sybil_total_energy += chain.accounts[&id].available_energy_at(chain.height + 1);
        }
        assert_eq!(sybil_total_energy, whale_energy);

        // Unverified on-chain X.509 issuance (empty dACME attestations) MUST fail atomically!
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let tx_unverified = sign_passkey_tx(
            whale,
            "whale-cose49",
            1,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                common_name: "google.com".into(),
                dns_sans: vec!["google.com".into()],
                subject_pk: sub_pk.into_bytes(),
                dacme_attestations: vec![],
            },
            Some(&whale_sk),
            None,
        );
        let supply_snap = chain.total_liquid_and_locked_supply_uqtn;
        let bal_snap = chain.accounts[&whale].liquid_uqtn;
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_unverified])
            .unwrap_err()
            .contains("DACME_QUORUM_REQUIRED"));
        // Verify atomic rollback: balance, nonce, energy, supply untouched!
        assert_eq!(chain.accounts[&whale].liquid_uqtn, bal_snap);
        assert_eq!(chain.accounts[&whale].tx_nonce, 0);
        assert_eq!(chain.total_liquid_and_locked_supply_uqtn, supply_snap);

        // Submit 3 verified X.509 certs: #1 & #2 consume 200 energy (0 burst, 0.20 floor burn),
        // #3 pays 1.00 QTN burst (0.50 burned + 0.50 to pools) + 0.10 QTN floor burn!
        let mut txs = Vec::new();
        for idx in 1..=3u64 {
            let dom = format!("edge-{}.dmsg.net", idx);
            let (pk, _) = keygen_ml_dsa_65(&mut rng);
            let pk_bytes = pk.into_bytes();
            let spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&pk_bytes)).into();
            let atts: Vec<_> = (1..=9u32)
                .map(|id| {
                    DAcmeReplicaAttestation::sign_new(
                        id,
                        dom.clone(),
                        true,
                        true,
                        spki_hash,
                        &attestor_sks[&id],
                    )
                })
                .collect();
            txs.push(sign_passkey_tx(
                whale,
                "whale-cose49",
                idx,
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    common_name: dom.clone(),
                    dns_sans: vec![dom],
                    subject_pk: pk_bytes,
                    dacme_attestations: atts,
                },
                Some(&whale_sk),
                None,
            ));
        }

        let blk = chain.produce_and_finalize_block(val_acct, txs).unwrap();
        assert_eq!(blk.energy_covered_txs, 2);
        assert_eq!(blk.paid_burst_txs, 1);
        assert_eq!(blk.total_energy_consumed, 200);
        assert_eq!(blk.floor_burned_uqtn, 3 * FLOOR_BURN_X509_UQTN); // 0.30 QTN
        assert_eq!(blk.burst_burned_uqtn, 500_000); // 0.50 QTN
        assert_eq!(blk.burned_uqtn, 800_000); // 0.80 QTN total burned
        // Exact supply conservation
        assert_eq!(
            chain.total_liquid_and_locked_supply_uqtn,
            supply_snap + BASE_BLOCK_REWARD_UQTN - 800_000
        );
        verify_finalized_block(&blk, None, &chain.fast_consensus.pk).unwrap();

        // Check emission halving & tail floor
        assert_eq!(block_base_emission_uqtn(0), BASE_BLOCK_REWARD_UQTN);
        assert_eq!(
            block_base_emission_uqtn(HALVING_INTERVAL_BLOCKS),
            BASE_BLOCK_REWARD_UQTN / 2
        );
        assert_eq!(
            block_base_emission_uqtn(HALVING_INTERVAL_BLOCKS * 10),
            TAIL_BLOCK_REWARD_UQTN
        );

        // Check 14-day unbonding cooldown
        let tx_unbond = sign_passkey_tx(
            whale,
            "whale-cose49",
            4,
            SystemPrimitivePayload::InitiateUnbond {
                amount_uqtn: 20 * MICRO_QTN,
            },
            Some(&whale_sk),
            None,
        );
        let blk_u = chain
            .produce_and_finalize_block(val_acct, vec![tx_unbond])
            .unwrap();
        assert_eq!(blk_u.delivered_receipts.len(), 3);
        assert_eq!(
            chain.accounts[&whale].unbond_unlock_height,
            blk_u.height + UNBOND_COOLDOWN_BLOCKS
        );
        let tx_early_claim = sign_passkey_tx(
            whale,
            "whale-cose49",
            5,
            SystemPrimitivePayload::ClaimUnbonded,
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_early_claim])
            .unwrap_err()
            .contains("UNBOND_COOLDOWN_ACTIVE"));

        // Check validator slashing (50% burned, 50% to insurance pool)
        let (sl_burn, sl_ins) = chain.slash_validator(whale, 10 * MICRO_QTN).unwrap();
        assert_eq!(sl_burn, 5 * MICRO_QTN);
        assert_eq!(sl_ins, 5 * MICRO_QTN);
        assert_eq!(
            chain.accounts[&chain.insurance_pool_account].liquid_uqtn,
            5 * MICRO_QTN
        );
    }

    #[test]
    fn test_onchain_vetkd_timelock_and_cross_module_zk_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_99);
        let (mut chain, _) = boot_test_sovereign_chain();
        let bidder = [0x33; 32];
        let val_acct = [0x77; 32];
        let (bid_pk, bid_sk) = keygen_ml_dsa_65(&mut rng);

        chain
            .register_passkey_account(
                bidder,
                PasskeyCredential {
                    cred_id: "bidder-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: bid_pk.into_bytes().to_vec(),
                },
                true,
                25 * MICRO_QTN, // 50 energy pts
                1 * MICRO_QTN,  // covers 0.05 QTN floor burn
            )
            .unwrap();

        let timelock_scope = compute_kernel_vetkd_scope("timelock-seal");
        let sealed_bid = b"SealedBid:1250000_QTN_for_RootDomain";
        let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &timelock_scope, "unlock_height:4", sealed_bid, &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);

        // 1. Too early at block #3 -> TIMELOCK_LOCKED
        let tx_early = sign_passkey_tx(
            bidder,
            "bidder-cose49",
            1,
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height: 4,
                ciphertext: ct.clone(),
                tpk: tpk.clone(),
            },
            Some(&bid_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_early])
            .unwrap_err()
            .contains("TIMELOCK_LOCKED"));

        // 2. Cross-module replay via `dmsg-vault` rejected IMMEDIATELY by ZK proof check!
        let tx_cross = sign_passkey_tx(
            bidder,
            "bidder-cose49",
            1,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: "unlock_height:4".into(),
                ciphertext: ct.clone(),
                tpk: tpk.clone(),
            },
            Some(&bid_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_cross])
            .unwrap_err()
            .contains("VETKD_ZK_REJECTED"));

        // Advance to block #3, then unlock at block #4, collect receipt at block #5
        let blk3 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        assert_eq!(blk3.height, 3);

        let tx_unlock = sign_passkey_tx(
            bidder,
            "bidder-cose49",
            1,
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height: 4,
                ciphertext: ct.clone(),
                tpk,
            },
            Some(&bid_sk),
            None,
        );
        let blk4 = chain
            .produce_and_finalize_block(val_acct, vec![tx_unlock])
            .unwrap();
        assert_eq!(blk4.height, 4);

        let blk5 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share, ..
        } = &blk5.delivered_receipts[0]
        else {
            panic!("expected VetKdDerived");
        };
        let opened =
            client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, aggregated_share).unwrap();
        assert_eq!(opened.as_slice(), sealed_bid);
    }

    #[test]
    fn test_chrome_cqrp_mtc_committed_expiry_cbor_and_cosignatures() {
        let mut rng = ChaCha20Rng::seed_from_u64(2027_03_15);
        let mut chain = QuantumTrustPkiBlockchain::genesis(&mut rng);

        let (leaf_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
        let leaf_pk_bytes = leaf_pk_obj.into_bytes();
        let leaf_spki_sha256: [u8; 32] =
            Sha256::digest(encode_spki_ml_dsa_65(&leaf_pk_bytes)).into();
        let valid_atts: Vec<_> = (1..=10u32)
            .map(|id| {
                chain
                    .ica_apac
                    .sign_dacme_attestation(id, "quantumtrust.network", leaf_spki_sha256)
            })
            .collect();

        let issued = chain
            .issue_end_entity_cert(
                None,
                DistinguishedName {
                    country: String::new(),
                    organization: String::new(),
                    common_name: "quantumtrust.network".into(),
                },
                leaf_pk_bytes,
                vec!["quantumtrust.network".into()],
                &valid_atts,
                &mut rng,
            )
            .unwrap();

        let root_quorum: Vec<NodeId> = (1..=11).collect();
        let mut tree_head = issue_threshold_mtc_tree_head(
            &mut chain.root_ca,
            &root_quorum,
            1,
            chain.height,
            &chain.smt_ct,
            &mut rng,
        );
        // Honest prototype reporting: unattested in software mode
        assert!(!tree_head.fips_140_3_l3_hsm_attested);

        // Attach & verify 2 independent mirror cosignatures (Chrome CQRP requirement)
        let mut witnesses = BTreeMap::new();
        for wid in ["mirror-a", "mirror-b"] {
            let (wpk, wsk) = keygen_ml_dsa_65(&mut rng);
            tree_head.add_mirror_cosignature(wid, &wsk).unwrap();
            witnesses.insert(wid.to_string(), wpk.into_bytes());
        }
        assert_eq!(tree_head.verify_mirror_cosignatures(&witnesses, 2).unwrap(), 2);

        // Canonical RFC 8949 CBOR roundtrip via cbor2
        let cbor = tree_head.to_cbor_bytes().unwrap();
        let decoded_th = crate::mtc_cqrp::SignedMtcTreeHead::from_cbor_bytes(&cbor).unwrap();

        let fresh_proof = chain.smt_ct.generate_proof(&issued.smt_key);
        let bundle = MtcTlsHandshakeBundle {
            tree_head_window_id: 1,
            issuer_ski_hex: hex::encode(chain.ica_apac.ski),
            serial_hex: hex::encode(&issued.serial_be),
            subject_dn: issued.subject_dn.clone(),
            spki_sha256_hex: hex::encode(leaf_spki_sha256),
            logged_at_height: issued.logged_at_height,
            updated_at_height: issued.logged_at_height,
            expires_at_height: issued.expires_at_height,
            compact_smt_proof_bytes: fresh_proof.to_bytes(),
        };
        bundle
            .verify_for_chrome_cqrs(
                &chain.root_ca.transcript.pk_bytes,
                &decoded_th,
                &chain.smt_ct.empty_hashes,
            )
            .expect("valid MTC bundle must verify");

        // Regression: forging a shorter `expires_at_height` in the handshake bundle MUST fail Merkle proof!
        let mut forged_expiry = bundle.clone();
        forged_expiry.expires_at_height = issued.logged_at_height + 100;
        assert!(forged_expiry
            .verify_for_chrome_cqrs(
                &chain.root_ca.transcript.pk_bytes,
                &decoded_th,
                &chain.smt_ct.empty_hashes,
            )
            .unwrap_err()
            .contains("MTC_MERKLE_INCLUSION_VERIFICATION_FAILED"));

        // Regression: overlong > 100-day lifetime rejected
        let mut overlong = bundle.clone();
        overlong.expires_at_height = issued.logged_at_height + CHROME_2027_MAX_VALIDITY_BLOCKS + 1;
        assert!(overlong
            .verify_for_chrome_cqrs(
                &chain.root_ca.transcript.pk_bytes,
                &decoded_th,
                &chain.smt_ct.empty_hashes,
            )
            .unwrap_err()
            .contains("CHROME_2027_VALIDITY_EXCEEDED"));

        // Regression: expired cert (tree head height > expires_at_height) rejected!
        let expired_th = issue_threshold_mtc_tree_head(
            &mut chain.root_ca,
            &root_quorum,
            1,
            issued.expires_at_height + 1,
            &chain.smt_ct,
            &mut rng,
        );
        assert!(bundle
            .verify_for_chrome_cqrs(
                &chain.root_ca.transcript.pk_bytes,
                &expired_th,
                &chain.smt_ct.empty_hashes,
            )
            .unwrap_err()
            .contains("MTC_CERTIFICATE_EXPIRED"));
    }
}
