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
        compute_kernel_vetkd_scope, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
        QuantumTrustChain, SystemPrimitivePayload, ThresholdSyscallReceipt,
        ACCOUNT_STAKE_BOND_UQTN, BASE_BLOCK_REWARD_UQTN, MICRO_QTN,
    };
    use crate::dkg::{proactive_refresh_shares, run_distributed_keygen};
    use crate::fast_plane::{FastConsensusPlane, PqIccsaCredential};
    use crate::p2p_node::{
        call_p2p_rpc, spawn_replica_tcp_daemon, P2pRpcRequest, P2pRpcResponse, WireNonceShare,
        WirePublicBundle,
    };
    use crate::pki_chain::{DAcmeReplicaAttestation, QuantumTrustPkiBlockchain};
    use crate::pq_vetkd::{
        aggregate_encrypted_vetkd_shares, client_decrypt_with_vetkd_share,
        generate_transport_keypair, pq_vetkd_encrypt, replica_derive_encrypted_vetkd_share,
        run_pq_vetkd_dkg,
    };
    use crate::ring::{PK_BYTES, SIG_BYTES};
    use crate::shamir::{setup_pairwise_prf_network, NodeId};
    use crate::signer::{
        aggregate_bundle_and_finalize, replica_create_sig_share_bundle, ThresholdSignError,
    };
    use crate::smt_ct::{
        cert_smt_key, CertLifecycleStatus, CompressedSmtProof, CtCertRecord, SparseMerklePkiTree,
    };
    use crate::stash::{NonceSamplingMode, PqPreSignatureStash};
    use crate::x509::{encode_spki_ml_dsa_65, DistinguishedName};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Verifier};
    use rand::seq::SliceRandom;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use sha2::{Digest, Sha256};

    fn keygen_ml_dsa_65(
        rng: &mut impl RngExt,
    ) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
        let mut xi = [0u8; 32];
        rng.fill(&mut xi);
        ml_dsa_65::KG::keygen_from_seed(&xi)
    }

    fn boot_test_sovereign_chain() -> QuantumTrustChain {
        let (_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", 19999);
        let mut st = shared_st.lock().unwrap();
        let dummy_cluster = crate::p2p_node::NetworkedP2pCluster {
            node_addrs: std::mem::take(&mut st.p2p_cluster.node_addrs),
            node_auth_pks: std::mem::take(&mut st.p2p_cluster.node_auth_pks),
        };
        let fast = FastConsensusPlane::bootstrap(43, 64, &mut ChaCha20Rng::seed_from_u64(909));
        let smt = std::mem::take(&mut st.smt_ct);
        let bundles = std::mem::take(&mut st.public_bundle_queue);
        QuantumTrustChain::new(
            6, // 6-bit Lattice-PoW difficulty (~64 short-vector hashes per block for fast unit tests)
            smt,
            fast,
            dummy_cluster,
            st.ica_transcript.clone(),
            st.ica_dn.clone(),
            st.ica_ski,
            st.root_cert_der.clone(),
            st.ica_cert_der.clone(),
            st.vetkd_mpk.clone(),
            bundles,
        )
    }

    #[test]
    fn test_9_of_13_threshold_mldsa65_verified_by_official_fips204() {
        let mut rng = ChaCha20Rng::seed_from_u64(20261206);
        let (transcript, replicas) =
            run_distributed_keygen("ica-apac-mldsa65-v1", 9, 13, &mut rng);
        assert_eq!(transcript.pk_bytes.len(), PK_BYTES);

        let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).unwrap();
        let mut stash = PqPreSignatureStash::new(13);
        let all_nodes: Vec<NodeId> = (1..=13).collect();

        for cert_serial in 0..5u64 {
            stash.replenish_bundle(
                &transcript,
                &replicas,
                18,
                NonceSamplingMode::BoundedDealerSum { num_dealers: 5 },
                &mut rng,
            );
            let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();

            let mut signer_set = all_nodes.clone();
            signer_set.shuffle(&mut rng);
            signer_set.truncate(9);
            signer_set.sort_unstable();

            let tbs_cert = format!("X509v3-TBS|serial={}|CN=api.dmsg.net", cert_serial);
            let ctx = b"qtn-pki/x509-tbs-v1";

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
                Some(&replicas),
                Some(&nonce_shares),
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

        proactive_refresh_shares(&mut transcript, &mut replicas, &mut rng);
        assert_eq!(transcript.pk_bytes, original_pk);
        assert_ne!(replicas[&1].s1_share, old_share_node1);
    }

    #[test]
    fn test_byzantine_share_corruption_triggers_identifiable_abort() {
        let mut rng = ChaCha20Rng::seed_from_u64(99999);
        let (transcript, replicas) =
            run_distributed_keygen("ica-byzantine-test", 9, 13, &mut rng);
        let mut stash = PqPreSignatureStash::new(13);
        stash.replenish_bundle(
            &transcript,
            &replicas,
            12,
            NonceSamplingMode::BoundedDealerSum { num_dealers: 5 },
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

        let err = aggregate_bundle_and_finalize(
            &transcript,
            &pub_bundle,
            &signer_set,
            &shares,
            Some(&replicas),
            Some(&nonce_shares),
            msg,
            b"",
        )
        .unwrap_err();

        assert_eq!(
            err,
            ThresholdSignError::MaliciousShareDetected {
                culprits: vec![4, 8]
            }
        );
    }

    #[test]
    fn test_p2p_replica_enforces_hardware_anti_nonce_reuse_tombstone() {
        let mut rng = ChaCha20Rng::seed_from_u64(515151);
        let (transcript, mut replicas) =
            run_distributed_keygen("p2p-tombstone-test", 3, 5, &mut rng);
        let mut stash = PqPreSignatureStash::new(5);
        stash.replenish_bundle(
            &transcript,
            &replicas,
            6,
            NonceSamplingMode::BoundedDealerSum { num_dealers: 3 },
            &mut rng,
        );
        let (pub_b, mut nonces) = stash.consume_bundle().unwrap();

        let rep1 = replicas.remove(&1).unwrap();
        let (addr1, _) = spawn_replica_tcp_daemon(transcript, rep1, None);

        let r_prov = call_p2p_rpc(
            addr1,
            &P2pRpcRequest::ProvisionNonceShare(WireNonceShare::from(&nonces.remove(&1).unwrap())),
        )
        .unwrap();
        assert!(matches!(r_prov, P2pRpcResponse::Ack));

        let sign_req = P2pRpcRequest::SignThresholdTbs {
            pub_bundle: WirePublicBundle::from(&pub_b),
            signer_set: vec![1, 2, 3],
            tbs_der: b"first-valid-tbs".to_vec(),
        };
        assert!(matches!(
            call_p2p_rpc(addr1, &sign_req).unwrap(),
            P2pRpcResponse::ThresholdSigShare(_)
        ));

        match call_p2p_rpc(addr1, &sign_req).unwrap() {
            P2pRpcResponse::Error(msg) => assert!(msg.contains("SECURITY_ABORT: duplicate bundle_id")),
            _ => panic!("Replica failed to block duplicate nonce bundle_id reuse!"),
        }
    }

    #[test]
    fn test_fast_plane_43_of_64_zero_abort_consensus_and_pq_iccsa() {
        let mut rng = ChaCha20Rng::seed_from_u64(64_43_2026);
        let fast_plane = FastConsensusPlane::bootstrap(43, 64, &mut rng);
        let mut smt = SparseMerklePkiTree::new();
        let all_validators: Vec<u32> = (1..=64).collect();

        for height in 1..=10u64 {
            let mut quorum = all_validators.clone();
            quorum.shuffle(&mut rng);
            quorum.truncate(43);
            quorum.sort_unstable();

            let serial = (height as u32).to_be_bytes().to_vec();
            let smt_key = cert_smt_key(&[0xAA; 20], &serial);
            let uri = format!("did:qtn:agent-{}", height);
            let spki_hash = [height as u8; 32];

            let root = smt.upsert_record(
                smt_key,
                CtCertRecord {
                    serial_bytes: serial.clone(),
                    subject_dn: uri.clone(),
                    spki_sha256: spki_hash,
                    logged_at_height: height,
                    updated_at_height: height,
                    status: CertLifecycleStatus::Active,
                },
                height,
            );
            let proof = smt.generate_proof(&smt_key);

            let r1 = fast_plane.preprocess_round1(&quorum, &mut rng);
            let blk_sig = fast_plane.certify_block_root(r1, height, root);
            assert!(blk_sig.verify(&fast_plane.pk));

            let cred = PqIccsaCredential {
                identity_uri: uri,
                record_serial_hex: hex::encode(&serial),
                spki_sha256_hex: hex::encode(spki_hash),
                logged_at_height: height,
                updated_at_height: height,
                is_active: true,
                smt_proof_hex: hex::encode(proof.to_bytes()),
                block_consensus_sig: blk_sig,
            };
            assert!(cred.verify_offline(&fast_plane.pk, &smt.empty_hashes));
        }
    }

    #[test]
    fn test_pq_vetkd_9_of_13_blinded_recovery_and_ind_cca_tamper_defense() {
        let mut rng = ChaCha20Rng::seed_from_u64(888_999_2026);
        let prf_books = setup_pairwise_prf_network(13, &mut rng);
        let (mpk, rep_shares) = run_pq_vetkd_dkg(9, 13, &prf_books, &mut rng);

        let secret_vault_key = b"dMsg-PQ-Recovery-Seed-2026-SGT!!";
        let ct = pq_vetkd_encrypt(
            &mpk,
            "dmsg-email-vault-v1",
            "mailto:alice@dmsg.net",
            secret_vault_key,
            &mut rng,
        );
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let signer_set: Vec<NodeId> = vec![1, 2, 4, 5, 7, 8, 10, 11, 13];

        let enc_shares: Vec<_> = signer_set
            .iter()
            .map(|&id| {
                replica_derive_encrypted_vetkd_share(
                    &rep_shares[&id],
                    &signer_set,
                    101,
                    "dmsg-email-vault-v1",
                    "mailto:alice@dmsg.net",
                    &ct.u_vec,
                    &tpk,
                    &mut rng,
                )
            })
            .collect();
        let agg = aggregate_encrypted_vetkd_shares(&enc_shares);

        let recovered = client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg).unwrap();
        assert_eq!(recovered.as_slice(), secret_vault_key);

        let mut tampered_ct = ct.clone();
        tampered_ct.encrypted_payload[0] ^= 0xFF;
        assert!(client_decrypt_with_vetkd_share(&mpk, &tsk, &tampered_ct, &agg).is_err());
    }

    #[test]
    fn test_rfc9881_spki_header_and_sparse_merkle_pki_lifecycle() {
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

        let valid_atts: Vec<_> = (1..=10)
            .map(|id| DAcmeReplicaAttestation {
                validator_id: id,
                domain: "mail.dmsg.net".to_string(),
                caa_authorized: true,
                challenge_verified: true,
                spki_sha256: leaf_spki_sha256,
            })
            .collect();

        let issued = chain
            .issue_end_entity_cert(
                vec![0x02, 0x00, 0x00, 0x01],
                DistinguishedName {
                    country: "SG".to_string(),
                    organization: "dMsg Encrypted Communications".to_string(),
                    common_name: "mail.dmsg.net".to_string(),
                },
                leaf_pk_bytes,
                vec!["mail.dmsg.net".to_string()],
                vec!["postmaster@dmsg.net".to_string()],
                &valid_atts,
                &mut rng,
            )
            .unwrap();

        let decoded_proof = CompressedSmtProof::from_bytes(&issued.smt_proof.to_bytes()).unwrap();
        let active_rec = chain.smt_ct.records.get(&issued.smt_key).unwrap().clone();
        assert_eq!(active_rec.status, CertLifecycleStatus::Active);
        assert!(decoded_proof.verify(Some(&active_rec), &chain.smt_ct.empty_hashes));
    }

    #[test]
    fn test_passkey_quantum_ratchet_pq_lock_blocks_classical_takeover() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_77);
        let mut chain = boot_test_sovereign_chain();
        let alice_acct = [0x11; 32];
        let miner_acct = [0x99; 32];
        let es256_secret = [0x42u8; 32];

        chain.register_passkey_account(
            alice_acct,
            PasskeyCredential {
                cred_id: "iphone-es256".into(),
                alg: CosePasskeyAlg::Es256Classical,
                public_key_bytes: es256_secret.to_vec(),
            },
            false,
            ACCOUNT_STAKE_BOND_UQTN,
            0, // Zero QTN liquid balance! Uses 1 Free Quota!
        );

        // Alice upgrades her account by adding a COSE -49 (ML-DSA-65) Passkey and locking `pq_lock = true`!
        let (pq_pk, pq_sk) = keygen_ml_dsa_65(&mut rng);
        let tx_upgrade = sign_passkey_tx(
            alice_acct,
            "iphone-es256",
            1,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "yubikey-cose49-mldsa65".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pq_pk.into_bytes().to_vec(),
                },
                enable_pq_lock: true,
            },
            None,
            Some(&es256_secret),
        );
        let blk = chain
            .mine_and_finalize_block(miner_acct, vec![tx_upgrade])
            .unwrap();
        assert_eq!(blk.quota_free_txs, 1);
        assert!(chain.accounts[&alice_acct].pq_lock);

        // Quantum attacker steals `es256_secret` and attempts to add an attacker key -> MUST FAIL!
        let tx_quantum_attack = sign_passkey_tx(
            alice_acct,
            "iphone-es256",
            2,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "attacker-key".into(),
                    alg: CosePasskeyAlg::Es256Classical,
                    public_key_bytes: [0xFF; 32].to_vec(),
                },
                enable_pq_lock: false,
            },
            None,
            Some(&es256_secret),
        );
        let err = chain
            .mine_and_finalize_block(miner_acct, vec![tx_quantum_attack])
            .unwrap_err();
        assert!(err.contains("QUANTUM_RATCHET_REJECTED"));

        // Legitimate COSE -49 (ML-DSA-65) Passkey succeeds cleanly using next block's 1 Free Quota!
        let (pq_pk2, _) = keygen_ml_dsa_65(&mut rng);
        let tx_pq_rotate = sign_passkey_tx(
            alice_acct,
            "yubikey-cose49-mldsa65",
            2,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "backup-cose49-mldsa65".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pq_pk2.into_bytes().to_vec(),
                },
                enable_pq_lock: true,
            },
            Some(&pq_sk),
            None,
        );
        assert!(chain
            .mine_and_finalize_block(miner_acct, vec![tx_pq_rotate])
            .is_ok());
    }

    #[test]
    fn test_dual_token_quota_free_slot_and_50pct_burn_conservation() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_88);
        let mut chain = boot_test_sovereign_chain();
        let cdn_acct = [0x22; 32];
        let miner_acct = [0x88; 32];
        let (cdn_pk, cdn_sk) = keygen_ml_dsa_65(&mut rng);

        chain.register_passkey_account(
            cdn_acct,
            PasskeyCredential {
                cred_id: "cdn-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: cdn_pk.into_bytes().to_vec(),
            },
            true,
            ACCOUNT_STAKE_BOND_UQTN,
            5 * MICRO_QTN, // 5.00 QTN liquid balance
        );

        let supply_before = chain.total_liquid_and_locked_supply_uqtn;

        // Submit 3 X.509 CSRs in the SAME block: #1 uses 1 Free Quota (0 QTN), #2 & #3 pay 2.00 QTN!
        let mut burst_txs = Vec::new();
        for idx in 1..=3u64 {
            let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
            burst_txs.push(sign_passkey_tx(
                cdn_acct,
                "cdn-cose49",
                idx,
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    common_name: format!("edge-{}.dmsg.net", idx),
                    dns_san: format!("edge-{}.dmsg.net", idx),
                    subject_pk: sub_pk.into_bytes(),
                },
                Some(&cdn_sk),
                None,
            ));
        }

        let blk_commit = chain
            .mine_and_finalize_block(miner_acct, burst_txs)
            .unwrap();
        assert_eq!(blk_commit.quota_free_txs, 1);
        assert_eq!(blk_commit.paid_burst_txs, 2);
        assert_eq!(blk_commit.burned_uqtn, 1 * MICRO_QTN); // 50% of 2.00 QTN burned!
        assert_eq!(chain.accounts[&cdn_acct].liquid_uqtn, 3 * MICRO_QTN);

        // Distributable pool = 8.00 base + 1.00 fee = 9.00 QTN -> 40% (3.60) Miner, 45% (4.05) Signers, 15% (1.35) Archive!
        assert_eq!(blk_commit.miner_reward_uqtn, 3_600_000);
        assert_eq!(blk_commit.signer_pool_uqtn, 4_050_000);
        assert_eq!(blk_commit.archive_pool_uqtn, 1_350_000);
        assert_eq!(
            chain.total_liquid_and_locked_supply_uqtn,
            supply_before + BASE_BLOCK_REWARD_UQTN - MICRO_QTN
        );

        // Mine next block (`h + 1`) to trigger post-finality 9-of-13 P2P threshold X.509 signing!
        let blk_exec = chain.mine_and_finalize_block(miner_acct, vec![]).unwrap();
        assert_eq!(blk_exec.delivered_receipts.len(), 3);
        for r in &blk_exec.delivered_receipts {
            assert!(matches!(
                r,
                ThresholdSyscallReceipt::X509CertificateIssued { .. }
            ));
        }
    }

    #[test]
    fn test_onchain_system_primitive_vetkd_module_isolation_and_timelock() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_99);
        let mut chain = boot_test_sovereign_chain(); // starts at height = 2
        let bidder_acct = [0x33; 32];
        let miner_acct = [0x77; 32];
        let (bid_pk, bid_sk) = keygen_ml_dsa_65(&mut rng);

        chain.register_passkey_account(
            bidder_acct,
            PasskeyCredential {
                cred_id: "bidder-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: bid_pk.into_bytes().to_vec(),
            },
            true,
            ACCOUNT_STAKE_BOND_UQTN,
            0,
        );

        // Encrypt a sealed bid offline to `unlock_height:4` under `sys:vetkd::timelock-seal`!
        let timelock_scope = compute_kernel_vetkd_scope("timelock-seal");
        let sealed_bid = b"SealedBid:1250000_QTN_for_RootDomain";
        let ct = pq_vetkd_encrypt(
            &chain.vetkd_mpk,
            &timelock_scope,
            "unlock_height:4",
            sealed_bid,
            &mut rng,
        );
        let (tpk, tsk) = generate_transport_keypair(&mut rng);

        // 1. Attempt to decrypt too early at Block #3 (`< 4`) -> MUST fail with `TIMELOCK_LOCKED`!
        let tx_early = sign_passkey_tx(
            bidder_acct,
            "bidder-cose49",
            1,
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height: 4,
                u_vec: ct.u_vec.clone(),
                tpk: tpk.clone(),
            },
            Some(&bid_sk),
            None,
        );
        let early_err = chain
            .mine_and_finalize_block(miner_acct, vec![tx_early])
            .unwrap_err();
        assert!(early_err.contains("TIMELOCK_LOCKED"));

        // 2. Cross-Module Attack at Block #3: Call `dmsg-vault` passing `timelock-seal`'s `u_vec`!
        let tx_cross_app = sign_passkey_tx(
            bidder_acct,
            "bidder-cose49",
            1,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: "unlock_height:4".into(),
                u_vec: ct.u_vec.clone(),
                tpk: tpk.clone(),
            },
            Some(&bid_sk),
            None,
        );
        let blk3 = chain
            .mine_and_finalize_block(miner_acct, vec![tx_cross_app])
            .unwrap();
        assert_eq!(blk3.height, 3);

        // At Block #4: `dmsg-vault` receipt arrives (scoped to `sys:vetkd::dmsg-vault` -> FO-CCA rejects cross-app decryption!),
        // AND legitimate `CallTimelockDerive` (`height == 4 >= 4`) is now accepted!
        let tx_legit_unlock = sign_passkey_tx(
            bidder_acct,
            "bidder-cose49",
            2,
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height: 4,
                u_vec: ct.u_vec.clone(),
                tpk,
            },
            Some(&bid_sk),
            None,
        );
        let blk4 = chain
            .mine_and_finalize_block(miner_acct, vec![tx_legit_unlock])
            .unwrap();
        assert_eq!(blk4.height, 4);
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share: wrong_scope_share,
            ..
        } = &blk4.delivered_receipts[0]
        else {
            panic!("expected VetKdDerived");
        };
        assert!(
            client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, wrong_scope_share).is_err(),
            "Cross-contract module scope isolation MUST block decryption!"
        );

        // At Block #5: legitimate `timelock-seal` receipt arrives and unlocks `sealed_bid`!
        let blk5 = chain.mine_and_finalize_block(miner_acct, vec![]).unwrap();
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share: valid_share,
            ..
        } = &blk5.delivered_receipts[0]
        else {
            panic!("expected VetKdDerived");
        };
        let opened =
            client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, valid_share).unwrap();
        assert_eq!(opened.as_slice(), sealed_bid);
    }

    #[test]
    fn test_chrome_cqrp_mtc_signed_tree_head_and_compact_proof_verification() {
        use crate::mtc_cqrp::{
            issue_threshold_mtc_tree_head, MtcTlsHandshakeBundle, CHROME_2027_MAX_VALIDITY_BLOCKS,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(2027_03_15);
        let mut chain = QuantumTrustPkiBlockchain::genesis(&mut rng);

        let (leaf_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
        let leaf_pk_bytes = leaf_pk_obj.into_bytes();
        let leaf_spki_sha256: [u8; 32] =
            Sha256::digest(encode_spki_ml_dsa_65(&leaf_pk_bytes)).into();

        let valid_atts: Vec<_> = (1..=10)
            .map(|id| DAcmeReplicaAttestation {
                validator_id: id,
                domain: "quantumtrust.network".to_string(),
                caa_authorized: true,
                challenge_verified: true,
                spki_sha256: leaf_spki_sha256,
            })
            .collect();

        let issued = chain
            .issue_end_entity_cert(
                vec![0x03, 0x00, 0x00, 0x77],
                DistinguishedName {
                    country: "SG".to_string(),
                    organization: "QuantumTrust Authority".to_string(),
                    common_name: "quantumtrust.network".to_string(),
                },
                leaf_pk_bytes,
                vec!["quantumtrust.network".to_string()],
                vec![],
                &valid_atts,
                &mut rng,
            )
            .unwrap();

        let root_quorum: Vec<NodeId> = (1..=11).collect();
        let tree_head = issue_threshold_mtc_tree_head(
            &mut chain.root_ca,
            &root_quorum,
            1,
            chain.height,
            &chain.smt_ct,
            &mut rng,
        );

        let fresh_proof = chain.smt_ct.generate_proof(&issued.smt_key);
        let bundle = MtcTlsHandshakeBundle {
            tree_head_window_id: 1,
            serial_hex: hex::encode(&issued.serial_be),
            subject_dn: issued.subject_dn.clone(),
            spki_sha256_hex: hex::encode(leaf_spki_sha256),
            logged_at_height: chain.height,
            expires_at_height: chain.height + CHROME_2027_MAX_VALIDITY_BLOCKS,
            compact_smt_proof_bytes: fresh_proof.to_bytes(),
        };
        assert!(
            bundle.compact_smt_proof_bytes.len() < 260,
            "Compact MTC Merkle proof must stay under 260 bytes!"
        );
        bundle
            .verify_for_chrome_cqrs(
                &chain.root_ca.transcript.pk_bytes,
                &tree_head,
                &chain.smt_ct.empty_hashes,
            )
            .expect("Chrome CQRP MTC handshake proof verification MUST succeed");

        // Enforce Chrome March 15, 2027 <= 100-day maximum lifetime!
        let mut overlong_bundle = bundle.clone();
        overlong_bundle.expires_at_height = chain.height + CHROME_2027_MAX_VALIDITY_BLOCKS + 1;
        assert!(overlong_bundle
            .verify_for_chrome_cqrs(
                &chain.root_ca.transcript.pk_bytes,
                &tree_head,
                &chain.smt_ct.empty_hashes,
            )
            .unwrap_err()
            .contains("CHROME_2027_VALIDITY_EXCEEDED"));
    }
}
