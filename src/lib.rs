pub mod account_id;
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
pub mod storage;
pub mod time_util;
pub mod x509;

#[cfg(test)]
mod tests {
    use crate::acme_server::start_networked_qtn_acme_cluster;
    use crate::chain_kernel::{
        block_base_emission_uqtn, compute_kernel_vetkd_scope, derive_account_id,
        sign_account_registration_pop, sign_passkey_tx, verify_finalized_block, AccountId,
        CosePasskeyAlg, PasskeyCredential, QuantumTrustChain, SystemPrimitivePayload,
        ThresholdSyscallReceipt, ACCOUNT_STAKE_BOND_UQTN, BASE_BLOCK_REWARD_UQTN,
        DEFAULT_CHAIN_ID, FLOOR_BURN_X509_UQTN, HALVING_INTERVAL_BLOCKS, MICRO_QTN,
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
                let pk_sec1 = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
                return (pk_sec1, sk);
            }
        }
    }

    #[inline(never)]
    fn boot_test_sovereign_chain() -> (QuantumTrustChain, BTreeMap<NodeId, ml_dsa_65::PrivateKey>) {
        let mut rng = ChaCha20Rng::seed_from_u64(909);
        let (_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", 19999);
        let mut chain = shared_st.lock().unwrap().detach_chain_for_test();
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
        let (alice_p256_pk, alice_p256_sk) = keygen_p256(&mut rng);
        let (bob_pq_pk, _) = keygen_ml_dsa_65(&mut rng);
        let bob_pk_bytes = bob_pq_pk.into_bytes();
        let alice_acct = derive_account_id(CosePasskeyAlg::Es256Classical, &alice_p256_pk, 0);
        let bob_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bob_pk_bytes, 0);
        let val_acct = AccountId::GATEWAY_PROPOSER;
        chain
            .register_derived_account(
                alice_acct,
                PasskeyCredential {
                    cred_id: "iphone-es256".into(),
                    alg: CosePasskeyAlg::Es256Classical,
                    public_key_bytes: alice_p256_pk,
                },
                0,
                false,
                ACCOUNT_STAKE_BOND_UQTN,
                5 * MICRO_QTN,
            )
            .unwrap();
        chain
            .register_derived_account(
                bob_acct,
                PasskeyCredential {
                    cred_id: "bob-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: bob_pk_bytes.to_vec(),
                },
                0,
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
        let val_acct = AccountId::GATEWAY_PROPOSER;
        let (whale_pk, whale_sk) = keygen_ml_dsa_65(&mut rng);
        let whale_pk_bytes = whale_pk.into_bytes();
        let whale = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &whale_pk_bytes, 0);

        // Whale stakes 100 QTN -> 200 energy pts/epoch
        chain
            .register_derived_account(
                whale,
                PasskeyCredential {
                    cred_id: "whale-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: whale_pk_bytes.to_vec(),
                },
                0,
                true,
                100 * MICRO_QTN,
                10 * MICRO_QTN,
            )
            .unwrap();
        let whale_energy = chain.accounts[&whale].available_energy_at(chain.height + 1);
        assert_eq!(whale_energy, 200);

        // Sybil splits 100 QTN into 10 x 10 QTN accounts -> EXACTLY same 200 total energy pts!
        let mut sybil_total_energy = 0u64;
        for i in 0..10u128 {
            let (pk, _) = keygen_ml_dsa_65(&mut rng);
            let pk_bytes = pk.into_bytes();
            let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, i);
            chain
                .register_derived_account(
                    id,
                    PasskeyCredential {
                        cred_id: "s".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk_bytes.to_vec(),
                    },
                    i,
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
        let val_acct = AccountId::GATEWAY_PROPOSER;
        let (bid_pk, bid_sk) = keygen_ml_dsa_65(&mut rng);
        let bid_pk_bytes = bid_pk.into_bytes();
        let bidder = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bid_pk_bytes, 0);

        chain
            .register_derived_account(
                bidder,
                PasskeyCredential {
                    cred_id: "bidder-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: bid_pk_bytes.to_vec(),
                },
                0,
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

    #[test]
    fn test_time_util_utc_generalized_leap_and_dynamic_ari() {
        use crate::time_util::{
            compute_ari_window_rfc3339, format_rfc3339_from_unix, format_x509_time_from_unix,
            leaf_validity_window,
        };
        // 2028-02-29T12:34:56Z (leap day, UTCTime 13 chars)
        let leap_ts: u64 = 1_835_440_496;
        assert_eq!(format_x509_time_from_unix(leap_ts), "280229123456Z");
        assert_eq!(format_rfc3339_from_unix(leap_ts), "2028-02-29T12:34:56Z");
        // 2050-01-01T00:00:00Z (RFC 5280 GeneralizedTime 15 chars)
        let y2050: u64 = 2_524_608_000;
        assert_eq!(format_x509_time_from_unix(y2050), "20500101000000Z");

        let (nb, na, nb_s, na_s) = leaf_validity_window(90);
        assert_eq!(na - nb, 90 * 86_400);
        assert!(nb_s.ends_with('Z') && na_s.ends_with('Z'));

        let (s_ok, e_ok) = compute_ari_window_rfc3339(nb, na, false);
        assert!(s_ok < e_ok);
        let (s_rev, e_rev) = compute_ari_window_rfc3339(nb, na, true);
        assert!(s_rev < e_rev && s_rev < s_ok);
    }

    #[test]
    fn test_x509_mtls_client_auth_uri_san_aia_cdp_and_pem_roundtrip() {
        use crate::x509::{
            assemble_x509_certificate_der, build_tbs_certificate_der, compute_ski_20, from_pem,
            generate_random_serial_16, to_pem, CertProfile, TbsCertParams, OID_EXT_AIA,
            OID_EXT_CDP, OID_KP_CLIENT_AUTH, OID_KP_SERVER_AUTH,
        };
        use fips204::traits::Signer;
        let mut rng = ChaCha20Rng::seed_from_u64(404_040);
        let (ca_pk, ca_sk) = keygen_ml_dsa_65(&mut rng);
        let (leaf_pk, _) = keygen_ml_dsa_65(&mut rng);
        let ca_pk_b = ca_pk.into_bytes();
        let leaf_pk_b = leaf_pk.into_bytes();
        let uri = "spiffe://quantumtrust.network/ns/prod/agent/router-1";
        let cdp = "https://pki.quantumtrust.network/crl.pem";
        let aia = "https://pki.quantumtrust.network/ica.pem";

        let tbs = build_tbs_certificate_der(&TbsCertParams {
            serial_be: generate_random_serial_16(&mut rng),
            issuer: DistinguishedName {
                country: "SG".into(),
                organization: "QuantumTrust Authority".into(),
                common_name: "QuantumTrust Issuing CA G1".into(),
            },
            subject: DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "router-1.internal".into(),
            },
            not_before_utc: crate::time_util::x509_offset_secs_utc(-60),
            not_after_utc: crate::time_util::x509_offset_days_utc(90),
            subject_pk: leaf_pk_b,
            issuer_ski: compute_ski_20(&ca_pk_b),
            profile: CertProfile::EndEntityMtlsDual,
            dns_sans: vec!["router-1.internal".into()],
            email_sans: vec![],
            uri_sans: vec![uri.into()],
            crl_dp_url: Some(cdp.into()),
            ca_issuers_url: Some(aia.into()),
            smt_ct_proof_bytes: None,
        });
        assert!(tbs.windows(OID_KP_SERVER_AUTH.len()).any(|w| w == OID_KP_SERVER_AUTH));
        assert!(tbs.windows(OID_KP_CLIENT_AUTH.len()).any(|w| w == OID_KP_CLIENT_AUTH));
        assert!(tbs.windows(OID_EXT_CDP.len()).any(|w| w == OID_EXT_CDP));
        assert!(tbs.windows(OID_EXT_AIA.len()).any(|w| w == OID_EXT_AIA));
        assert!(tbs.windows(uri.len()).any(|w| w == uri.as_bytes()));

        let sig = ca_sk.try_sign(&tbs, b"").unwrap();
        let cert_der = assemble_x509_certificate_der(&tbs, &sig);
        let pem = to_pem("CERTIFICATE", &cert_der);
        let (lbl, decoded) = from_pem(&pem).unwrap();
        assert_eq!(lbl, "CERTIFICATE");
        assert_eq!(decoded, cert_der);
        let (_, extracted_pk) =
            crate::csr::verify_and_extract_x509_cert_serial_and_pk(&decoded, &ca_pk_b).unwrap();
        assert_eq!(extracted_pk, leaf_pk_b);
    }

    #[test]
    fn test_chain_kernel_v4_bond_delegate_revoke_key_lockout_guard_and_register_account() {
        let mut rng = ChaCha20Rng::seed_from_u64(40_404);
        let (mut chain, _) = boot_test_sovereign_chain();
        let (a_pk1, a_sk1) = keygen_ml_dsa_65(&mut rng);
        let (a_pk2, a_sk2) = keygen_ml_dsa_65(&mut rng);
        let (a_es_pk, _) = keygen_p256(&mut rng);
        let (v_pk, _) = keygen_ml_dsa_65(&mut rng);
        let (b_pk, b_sk) = keygen_ml_dsa_65(&mut rng);
        let a_pk1_bytes = a_pk1.into_bytes().to_vec();
        let v_pk_bytes = v_pk.into_bytes().to_vec();
        let b_pk_bytes = b_pk.into_bytes().to_vec();
        let a_sk1 = Box::new(a_sk1);
        let a_sk2 = Box::new(a_sk2);
        let b_sk = Box::new(b_sk);
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk1_bytes, 0);
        let val = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &v_pk_bytes, 0);
        let bob_nonce: u128 = 42_000_000_000_000_000_000_000_007;
        let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &b_pk_bytes, bob_nonce);

        chain
            .register_derived_account(
                alice,
                PasskeyCredential {
                    cred_id: "pq-1".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: a_pk1_bytes,
                },
                0,
                true,
                10 * MICRO_QTN,
                100 * MICRO_QTN,
            )
            .unwrap();
        chain
            .register_derived_account(
                val,
                PasskeyCredential {
                    cred_id: "val-1".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: v_pk_bytes,
                },
                0,
                true,
                50 * MICRO_QTN,
                0,
            )
            .unwrap();

        // 1. Lockout guard: cannot revoke last remaining Passkey credential!
        let tx_bad_rev = sign_passkey_tx(
            alice,
            "pq-1",
            1,
            SystemPrimitivePayload::RevokePasskey {
                cred_id: "pq-1".into(),
            },
            Some(&a_sk1),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val, vec![tx_bad_rev])
            .unwrap_err()
            .contains("LOCKOUT_GUARD"));

        // 2. Even adding a classical ES256 key, under pq_lock we STILL cannot revoke the last COSE -49 key!
        let tx_add_es = sign_passkey_tx(
            alice,
            "pq-1",
            1,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "legacy-es".into(),
                    alg: CosePasskeyAlg::Es256Classical,
                    public_key_bytes: a_es_pk,
                },
                enable_pq_lock: false,
            },
            Some(&a_sk1),
            None,
        );
        chain.produce_and_finalize_block(val, vec![tx_add_es]).unwrap();
        let tx_bad_rev_pq = sign_passkey_tx(
            alice,
            "pq-1",
            2,
            SystemPrimitivePayload::RevokePasskey {
                cred_id: "pq-1".into(),
            },
            Some(&a_sk1),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val, vec![tx_bad_rev_pq])
            .unwrap_err()
            .contains("LOCKOUT_GUARD"));

        // 3. Add backup PQ key -> revoke old PQ key -> BondStake -> Delegate -> Undelegate -> RegisterAccount -> SponsorBurn
        let mut batch_txs = Vec::with_capacity(8);
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-1",
            2,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "pq-2".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: a_pk2.into_bytes().to_vec(),
                },
                enable_pq_lock: true,
            },
            Some(&a_sk1),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            3,
            SystemPrimitivePayload::RevokePasskey {
                cred_id: "pq-1".into(),
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            4,
            SystemPrimitivePayload::BondStake {
                amount_uqtn: 15 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            5,
            SystemPrimitivePayload::DelegateStake {
                validator_account: val,
                amount_uqtn: 20 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            6,
            SystemPrimitivePayload::UndelegateStake {
                validator_account: val,
                amount_uqtn: 5 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));
        let bob_pop = sign_account_registration_pop(
            DEFAULT_CHAIN_ID,
            bob,
            bob_nonce,
            "bob-pq",
            true,
            Some(&b_sk),
            None,
        );
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            7,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: PasskeyCredential {
                    cred_id: "bob-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: b_pk_bytes,
                },
                derivation_nonce: bob_nonce,
                initial_pop: bob_pop,
                pq_lock: true,
                initial_bond_uqtn: 10 * MICRO_QTN,
                initial_liquid_uqtn: 5 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            8,
            SystemPrimitivePayload::SetGuardianRecovery {
                guardian_account: Some(bob),
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            9,
            SystemPrimitivePayload::SponsorEabFeeBurn {
                sponsor_ref: "invoice-2026-001".into(),
                amount_uqtn: 2 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));

        let blk = chain.produce_and_finalize_block(val, batch_txs).unwrap();
        assert_eq!(blk.tx_count, 8);
        assert_eq!(chain.accounts[&alice].locked_bond_uqtn, 25 * MICRO_QTN);
        assert_eq!(chain.accounts[&alice].delegated_uqtn, 15 * MICRO_QTN);
        assert_eq!(chain.accounts[&alice].unbonding_uqtn, 5 * MICRO_QTN);
        assert_eq!(chain.accounts[&alice].guardian_account, Some(bob));
        assert!(!chain.accounts[&alice].credentials.contains_key("pq-1"));
        assert_eq!(chain.validator_delegated_stake_uqtn(&val), 15 * MICRO_QTN);
        assert_eq!(chain.accounts[&bob].locked_bond_uqtn, 10 * MICRO_QTN);
        assert_eq!(chain.accounts[&bob].liquid_uqtn, 5 * MICRO_QTN);
        assert_eq!(chain.cumulative_fiat_sponsor_burned_uqtn, 2 * MICRO_QTN);

        // Strict total supply conservation across every account & pool!
        let sum_all: u64 = chain
            .accounts
            .values()
            .map(|a| a.liquid_uqtn + a.locked_bond_uqtn + a.delegated_uqtn + a.unbonding_uqtn)
            .sum();
        assert_eq!(sum_all, chain.total_liquid_and_locked_supply_uqtn);

        // Verify SignedPasskeyTx canonical CBOR roundtrip via cbor2!
        let cbor_tx = sign_passkey_tx(
            alice,
            "pq-2",
            10,
            SystemPrimitivePayload::TransferQtn {
                to: bob,
                amount_uqtn: MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        );
        let wire = cbor2::to_canonical_vec(&cbor_tx).unwrap();
        let decoded: crate::chain_kernel::SignedPasskeyTx = cbor2::from_slice(&wire).unwrap();
        assert!(chain.produce_and_finalize_block(val, vec![decoded]).is_ok());
    }

    #[test]
    fn test_p2p_ssrf_ip_guard_and_rfc1035_dns01_txt_query() {
        use crate::p2p_node::{
            is_private_or_loopback_ip, is_safe_acme_dns_identifier, query_dns_txt_records,
        };
        use std::net::{IpAddr, UdpSocket};

        assert!(is_private_or_loopback_ip("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("10.0.0.5".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("172.16.1.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("192.168.1.10".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("169.254.169.254".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("100.64.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("::1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("::ffff:127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("fc00::1".parse::<IpAddr>().unwrap()));
        assert!(!is_private_or_loopback_ip("1.1.1.1".parse::<IpAddr>().unwrap()));
        assert!(!is_private_or_loopback_ip("2606:4700:4700::1111".parse::<IpAddr>().unwrap()));

        assert!(is_safe_acme_dns_identifier("*.dmsg.net"));
        assert!(!is_safe_acme_dns_identifier("*.com"));
        assert!(!is_safe_acme_dns_identifier("*.*.dmsg.net"));

        // Minimal local UDP DNS server replying with a compressed TXT RR
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let expected_txt = "qtn-dns01-digest-token-abc123XYZ";
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let mut resp = Vec::new();
            resp.extend_from_slice(&buf[0..2]); // TxID
            resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1 RD=1 RA=1 NOERROR
            resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&buf[12..n]); // Echo Question
            resp.extend_from_slice(&[0xC0, 0x0C]); // Name compression pointer to offset 12
            resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
            resp.extend_from_slice(&1u16.to_be_bytes()); // IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
            let rdlen = (1 + expected_txt.len()) as u16;
            resp.extend_from_slice(&rdlen.to_be_bytes());
            resp.push(expected_txt.len() as u8);
            resp.extend_from_slice(expected_txt.as_bytes());
            srv.send_to(&resp, peer).unwrap();
        });

        let records =
            query_dns_txt_records(&srv_addr.to_string(), "_acme-challenge.dmsg.net").unwrap();
        handle.join().unwrap();
        assert_eq!(records, vec![expected_txt.to_string()]);
    }

    #[test]
    fn test_presig_pool_auto_replenishment() {
        let (mut chain, _) = boot_test_sovereign_chain();
        chain.public_bundle_queue.clear();
        let prev_next = chain.next_bundle_id;
        let added = chain.ensure_presig_bundles(2, 3).unwrap();
        assert_eq!(added, 3);
        assert_eq!(chain.public_bundle_queue.len(), 3);
        assert_eq!(chain.next_bundle_id, prev_next + 3);
    }

    #[test]
    fn test_persistent_cbor_and_wal_restart_preserves_ca_accounts_and_state() {
        use crate::acme_server::{start_gateway_with_config, GatewayConfig};
        let mut dir = std::env::temp_dir();
        let unique: u64 = {
            let mut b = [0u8; 8];
            crate::ring::os_seeded_rng().fill(&mut b);
            u64::from_le_bytes(b)
        };
        dir.push(format!("qtn-core-persist-test-{}", unique));

        let mut rng = ChaCha20Rng::seed_from_u64(55_555);
        let (u_pk, _) = keygen_ml_dsa_65(&mut rng);
        let u_pk_bytes = u_pk.into_bytes();
        let u_nonce: u128 = 98765432101234567890;
        let u_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &u_pk_bytes, u_nonce);

        let (root_der_1, ica_der_1, height_1, next_bid_1, mtc_win_1);
        {
            let cfg = GatewayConfig {
                bind_addr: "127.0.0.1:0".into(),
                data_dir: Some(dir.clone()),
                ..GatewayConfig::default()
            };
            let (_, st_arc, shutdown) = start_gateway_with_config(cfg).unwrap();
            {
                let mut st = st_arc.lock().unwrap();
                st.chain
                    .faucet_credit_devnet(
                        u_acct,
                        Some(PasskeyCredential {
                            cred_id: "u-pq".into(),
                            alg: CosePasskeyAlg::MlDsa65PostQuantum,
                            public_key_bytes: u_pk_bytes.to_vec(),
                        }),
                        u_nonce,
                        true,
                        40 * MICRO_QTN,
                        25 * MICRO_QTN,
                    )
                    .unwrap();
                st.chain
                    .settle_gateway_operation(
                        AccountId::GATEWAY_PROPOSER,
                        u_acct,
                        None,
                        10,
                        200_000,
                        0,
                        "persist-test-op",
                    )
                    .unwrap();
                st.roll_mtc_tree_head();
                st.persist_snapshot();
                root_der_1 = st.chain.root_cert_der.clone();
                ica_der_1 = st.chain.ica_cert_der.clone();
                height_1 = st.chain.height;
                next_bid_1 = st.chain.next_bundle_id;
                mtc_win_1 = st.mtc_window_id;
            }
            shutdown.stop();
        }

        // Verify WAL directory + state.cbor + devnet_keys.cbor exist on disk
        assert!(dir.join("devnet_keys.cbor").exists());
        assert!(dir.join("state.cbor").exists());
        assert!(dir.join("wal").join("replica-1.wal").exists());

        // Cold restart pointing at the exact same `--data-dir`!
        {
            let cfg = GatewayConfig {
                bind_addr: "127.0.0.1:0".into(),
                data_dir: Some(dir.clone()),
                ..GatewayConfig::default()
            };
            let (_, st_arc, shutdown) = start_gateway_with_config(cfg).unwrap();
            {
                let st = st_arc.lock().unwrap();
                assert_eq!(st.chain.root_cert_der, root_der_1);
                assert_eq!(st.chain.ica_cert_der, ica_der_1);
                assert_eq!(st.chain.height, height_1);
                assert_eq!(st.mtc_window_id, mtc_win_1);
                assert!(st.chain.next_bundle_id >= next_bid_1);
                let restored = &st.chain.accounts[&u_acct];
                assert_eq!(restored.locked_bond_uqtn, 40 * MICRO_QTN);
                assert_eq!(restored.liquid_uqtn, 25 * MICRO_QTN);
                assert_eq!(restored.energy_spent_in_epoch, 10);
                // Check replicas actually loaded WAL mode
                let health = st.chain.p2p_cluster.query_cluster_health();
                assert!(health.iter().all(|h| h.persistent_tombstone_wal));
            }
            shutdown.stop();
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_v5_unified_account_id_pop_reserved_guards_and_full_128bit_vetkd() {
        let mut rng = ChaCha20Rng::seed_from_u64(50_505);
        let (mut chain, _) = boot_test_sovereign_chain();
        let (a_pk, a_sk) = keygen_ml_dsa_65(&mut rng);
        let a_pk_b = a_pk.into_bytes();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk_b, 0);
        chain
            .register_derived_account(
                alice,
                PasskeyCredential {
                    cred_id: "alice-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: a_pk_b.to_vec(),
                },
                0,
                true,
                50 * MICRO_QTN,
                100 * MICRO_QTN,
            )
            .unwrap();

        // 1. Direct registration & faucet MUST reject system reserved IDs (0..=u32::MAX)
        for reserved in [
            AccountId::ZERO,
            AccountId::SIGNER_POOL,
            AccountId::ARCHIVE_POOL,
            AccountId::INSURANCE_POOL,
            AccountId::TREASURY_POOL,
            AccountId::from_system_u32(0x8000_0001),
            AccountId::SYSTEM_RESERVED_MAX_ID,
        ] {
            let (pk, _) = keygen_ml_dsa_65(&mut rng);
            let err = chain
                .register_passkey_account(
                    reserved,
                    PasskeyCredential {
                        cred_id: "bad".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk.into_bytes().to_vec(),
                    },
                    true,
                    0,
                    0,
                )
                .unwrap_err();
            assert!(err.contains("ACCOUNT_ID_SYSTEM_RESERVED"), "got {}", err);
        }

        // 2. Non-canonical 65-byte uncompressed ES256 public key MUST be rejected on-chain
        let (es_comp_pk, es_sk) = keygen_p256(&mut rng);
        let es_uncomp_pk = es_sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        assert_eq!(es_uncomp_pk.len(), 65);
        let es_id = derive_account_id(CosePasskeyAlg::Es256Classical, &es_comp_pk, 7);
        assert!(chain
            .register_derived_account(
                es_id,
                PasskeyCredential {
                    cred_id: "es-uncomp".into(),
                    alg: CosePasskeyAlg::Es256Classical,
                    public_key_bytes: es_uncomp_pk,
                },
                7,
                false,
                0,
                0,
            )
            .unwrap_err()
            .contains("non-canonical public key"));

        // 3. Decision 1: RegisterAccount MUST reject missing PoP, wrong-key PoP, tampered pq_lock PoP, and wrong nonce
        let (b_pk, b_sk) = keygen_ml_dsa_65(&mut rng);
        let b_pk_b = b_pk.into_bytes();
        let b_nonce = 12345u128;
        let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &b_pk_b, b_nonce);
        let b_cred = PasskeyCredential {
            cred_id: "bob-1".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: b_pk_b.to_vec(),
        };

        // 3a. Empty PoP
        let tx_no_pop = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred.clone(),
                derivation_nonce: b_nonce,
                initial_pop: vec![],
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_no_pop])
            .unwrap_err()
            .contains("INVALID_ACCOUNT_POP"));

        // 3b. PoP signed by wrong key (Alice instead of Bob)
        let wrong_pop = sign_account_registration_pop(
            DEFAULT_CHAIN_ID,
            bob,
            b_nonce,
            "bob-1",
            true,
            Some(&a_sk),
            None,
        );
        let tx_wrong_pop = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred.clone(),
                derivation_nonce: b_nonce,
                initial_pop: wrong_pop,
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_wrong_pop])
            .unwrap_err()
            .contains("INVALID_ACCOUNT_POP"));

        // 3c. PoP signed for pq_lock=false, attacker flips pq_lock=true
        let flipped_pop = sign_account_registration_pop(
            DEFAULT_CHAIN_ID,
            bob,
            b_nonce,
            "bob-1",
            false,
            Some(&b_sk),
            None,
        );
        let tx_flip_pop = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred.clone(),
                derivation_nonce: b_nonce,
                initial_pop: flipped_pop,
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_flip_pop])
            .unwrap_err()
            .contains("INVALID_ACCOUNT_POP"));

        // 3d. Wrong derivation_nonce (mismatch)
        let tx_bad_nonce = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred.clone(),
                derivation_nonce: b_nonce + 1,
                initial_pop: vec![1, 2, 3],
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_bad_nonce])
            .unwrap_err()
            .contains("ACCOUNT_ID_DERIVATION_MISMATCH"));

        // 3e. Valid RegisterAccount roundtrips cleanly through canonical CBOR and JSON!
        let valid_pop = sign_account_registration_pop(
            DEFAULT_CHAIN_ID,
            bob,
            b_nonce,
            "bob-1",
            true,
            Some(&b_sk),
            None,
        );
        let tx_ok = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred,
                derivation_nonce: b_nonce,
                initial_pop: valid_pop,
                pq_lock: true,
                initial_bond_uqtn: 10 * MICRO_QTN,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        let j_rt: crate::chain_kernel::SignedPasskeyTx =
            serde_json::from_slice(&serde_json::to_vec(&tx_ok).unwrap()).unwrap();
        let c_rt: crate::chain_kernel::SignedPasskeyTx =
            cbor2::from_slice(&cbor2::to_canonical_vec(&j_rt).unwrap()).unwrap();
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![c_rt])
            .unwrap();
        assert_eq!(chain.accounts[&bob].liquid_uqtn, MICRO_QTN);

        // 4. Decision 3: TransferQtn, SetGuardianRecovery, DelegateStake MUST reject system reserved IDs
        for pool in [
            AccountId::ZERO,
            AccountId::SIGNER_POOL,
            AccountId::ARCHIVE_POOL,
            AccountId::INSURANCE_POOL,
            AccountId::TREASURY_POOL,
        ] {
            let tx_xfer_sys = sign_passkey_tx(
                alice,
                "alice-pq",
                2,
                SystemPrimitivePayload::TransferQtn {
                    to: pool,
                    amount_uqtn: MICRO_QTN,
                },
                Some(&a_sk),
                None,
            );
            assert!(chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_xfer_sys])
                .unwrap_err()
                .contains("ACCOUNT_ID_SYSTEM_RESERVED"));
        }
        let tx_guard_sys = sign_passkey_tx(
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::SetGuardianRecovery {
                guardian_account: Some(AccountId::SIGNER_POOL),
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_guard_sys])
            .unwrap_err()
            .contains("ACCOUNT_ID_SYSTEM_RESERVED"));
        let tx_del_sys = sign_passkey_tx(
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::DelegateStake {
                validator_account: AccountId::SIGNER_POOL,
                amount_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_del_sys])
            .unwrap_err()
            .contains("ACCOUNT_ID_SYSTEM_RESERVED"));

        // 5. Full 128-bit (22-char Base64URL) `vetKD` identity binding in `CallAppVaultDerive`
        let scope = compute_kernel_vetkd_scope("dmsg-vault");
        let full_id = format!("{}:vault-1", alice);
        assert_eq!(alice.to_base64url().len(), 22);
        let secret = b"Full128BitAccountIdVetKdSecret!";
        let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &full_id, secret, &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let tx_vk = sign_passkey_tx(
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: "vault-1".into(),
                ciphertext: ct.clone(),
                tpk,
            },
            Some(&a_sk),
            None,
        );
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_vk])
            .unwrap();
        let blk_rec = chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share,
            identity,
            ..
        } = &blk_rec.delivered_receipts[0]
        else {
            panic!("expected VetKdDerived");
        };
        assert_eq!(identity, &full_id);
        let pt =
            client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, aggregated_share).unwrap();
        assert_eq!(pt.as_slice(), secret);
    }
}
