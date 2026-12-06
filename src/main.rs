use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use p256::ecdsa::SigningKey as P256SigningKey;
use qtn_core::acme_server::start_networked_qtn_acme_cluster;
use qtn_core::chain_kernel::{
    compute_kernel_vetkd_scope, sign_passkey_tx, verify_finalized_block, CosePasskeyAlg,
    PasskeyCredential, QuantumTrustChain, SystemPrimitivePayload, ThresholdSyscallReceipt,
    ACCOUNT_STAKE_BOND_UQTN, MICRO_QTN,
};
use qtn_core::fast_plane::FastConsensusPlane;
use qtn_core::mtc_cqrp::{issue_threshold_mtc_tree_head, MtcTlsHandshakeBundle};
use qtn_core::pki_chain::{DAcmeReplicaAttestation, QuantumTrustPkiBlockchain};
use qtn_core::pq_vetkd::{
    client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
};
use qtn_core::ring::os_seeded_rng;
use qtn_core::x509::{encode_spki_ml_dsa_65, to_pem, DistinguishedName};
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

fn keygen_ml_dsa_65(rng: &mut impl RngExt) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
    let mut xi = [0u8; 32];
    rng.fill(&mut xi);
    ml_dsa_65::KG::keygen_from_seed(&xi)
}

fn export_quantumtrust_webpki_and_mtc_artifacts() {
    let mut rng = os_seeded_rng();
    let mut pki = QuantumTrustPkiBlockchain::genesis(&mut rng);

    let (active_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
    let active_pk = active_pk_obj.into_bytes();
    let active_spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&active_pk)).into();

    // Sign cryptographic ML-DSA-65 dACME attestations for EVERY requested DNS SAN!
    let mut active_atts = Vec::new();
    for dom in ["mail.dmsg.net", "pki.quantumtrust.network"] {
        for id in 1..=11u32 {
            active_atts.push(pki.ica_apac.sign_dacme_attestation(id, dom, active_spki_hash));
        }
    }

    let leaf_active = pki
        .issue_end_entity_cert(
            None, // CA/B BR §7.1 126-bit random serial
            DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "mail.dmsg.net".into(),
            },
            active_pk,
            vec!["mail.dmsg.net".into(), "pki.quantumtrust.network".into()],
            &active_atts,
            &mut rng,
        )
        .unwrap();

    let (rev_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
    let rev_pk = rev_pk_obj.into_bytes();
    let rev_spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&rev_pk)).into();
    let rev_atts: Vec<_> = (1..=10u32)
        .map(|id| {
            pki.ica_apac
                .sign_dacme_attestation(id, "edge-old.dmsg.net", rev_spki_hash)
        })
        .collect();

    let leaf_revoked = pki
        .issue_end_entity_cert(
            None,
            DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "edge-old.dmsg.net".into(),
            },
            rev_pk,
            vec!["edge-old.dmsg.net".into()],
            &rev_atts,
            &mut rng,
        )
        .unwrap();

    let (_, crl_der) = pki
        .revoke_and_issue_crl(&leaf_revoked.serial_be, 1, "261206120000Z", &mut rng)
        .unwrap();

    // Issue Chrome 2027 CQRP MTC Signed Window Tree Head (`11-of-16` Root Quorum)
    // + 2 independent mirror/HSM standard ML-DSA-65 cosignatures!
    let root_quorum: Vec<u32> = (1..=11).collect();
    let mut mtc_th = issue_threshold_mtc_tree_head(
        &mut pki.root_ca,
        &root_quorum,
        1,
        pki.height,
        &pki.smt_ct,
        &mut rng,
    );
    let mut witness_pks = BTreeMap::new();
    for wid in ["mirror-eu-1.example", "mirror-us-1.example"] {
        let (wpk, wsk) = keygen_ml_dsa_65(&mut rng);
        mtc_th.add_mirror_cosignature(wid, &wsk).unwrap();
        witness_pks.insert(wid.to_string(), wpk.into_bytes());
    }
    mtc_th.verify_mirror_cosignatures(&witness_pks, 2).unwrap();
    let mtc_cbor = mtc_th.to_cbor_bytes().unwrap();

    let mtc_proof = pki.smt_ct.generate_proof(&leaf_active.smt_key);
    let mtc_bundle = MtcTlsHandshakeBundle {
        tree_head_window_id: 1,
        issuer_ski_hex: hex::encode(pki.ica_apac.ski),
        serial_hex: hex::encode(&leaf_active.serial_be),
        subject_dn: leaf_active.subject_dn.clone(),
        spki_sha256_hex: hex::encode(active_spki_hash),
        logged_at_height: leaf_active.logged_at_height,
        updated_at_height: leaf_active.logged_at_height,
        expires_at_height: leaf_active.expires_at_height,
        compact_smt_proof_bytes: mtc_proof.to_bytes(),
    };
    mtc_bundle
        .verify_for_chrome_cqrs(
            &pki.root_ca.transcript.pk_bytes,
            &mtc_th,
            &pki.smt_ct.empty_hashes,
        )
        .expect("MTC bundle self-check");

    fs::create_dir_all("certs_out").unwrap();
    fs::write("certs_out/root_ca.der", &pki.root_cert_der).unwrap();
    fs::write(
        "certs_out/root_ca.pem",
        to_pem("CERTIFICATE", &pki.root_cert_der),
    )
    .unwrap();
    fs::write("certs_out/ica_apac.der", &pki.ica_cert_der).unwrap();
    fs::write(
        "certs_out/ica_apac.pem",
        to_pem("CERTIFICATE", &pki.ica_cert_der),
    )
    .unwrap();
    fs::write("certs_out/leaf_dmsg.der", &leaf_active.cert_der).unwrap();
    fs::write(
        "certs_out/leaf_dmsg.pem",
        to_pem("CERTIFICATE", &leaf_active.cert_der),
    )
    .unwrap();
    fs::write("certs_out/leaf_revoked.der", &leaf_revoked.cert_der).unwrap();
    fs::write(
        "certs_out/leaf_revoked.pem",
        to_pem("CERTIFICATE", &leaf_revoked.cert_der),
    )
    .unwrap();
    fs::write("certs_out/ica_apac.crl.der", &crl_der).unwrap();
    fs::write("certs_out/ica_apac.crl.pem", to_pem("X509 CRL", &crl_der)).unwrap();
    fs::write(
        "certs_out/mtc_tree_head.json",
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": "0.3.0-research-prototype",
            "signedTreeHead": mtc_th,
            "sampleHandshakeBundle": mtc_bundle,
            "demoProofBytes": mtc_bundle.compact_smt_proof_bytes.len(),
            "estimatedProofBytesAt1MCerts": 748,
            "canonicalCborBytes": mtc_cbor.len(),
        }))
        .unwrap(),
    )
    .unwrap();

    println!(
        "[CQRP MTC Window #1 Certified]  Origin={} | DemoProof={} B (~748 B @ 1M certs) | CBOR={} B | Cosigs=2 | HSM={}",
        mtc_th.origin,
        mtc_bundle.compact_smt_proof_bytes.len(),
        mtc_cbor.len(),
        mtc_th.hsm_attestation_mode
    );
}

fn run_quantumtrust_v3_simulation() {
    println!("==========================================================================================");
    println!(" QuantumTrust Network (qtn-core v0.3.0 — Research Prototype, NOT for production)");
    println!(" Domain: quantumtrust.network · GitHub: github.com/quantumtrust-network/qtn-core");
    println!(" Features: PoS-BFT · CBOR/COSE (RFC 8949/9052/9964) · >=128b PQ · ZK-vetKD · Weighted Quota");
    println!("==========================================================================================\n");

    export_quantumtrust_webpki_and_mtc_artifacts();

    let mut rng = os_seeded_rng();
    let (_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", 18881);
    let mut chain = {
        let mut st = shared_st.lock().unwrap();
        let cluster = st.p2p_cluster.take_out();
        let fast = FastConsensusPlane::bootstrap(43, 64, &mut rng);
        QuantumTrustChain::new(
            std::mem::take(&mut st.smt_ct),
            fast,
            cluster,
            st.ica_transcript.clone(),
            st.ica_dn.clone(),
            st.ica_ski,
            st.root_cert_der.clone(),
            st.ica_cert_der.clone(),
            st.vetkd_mpk.clone(),
            std::mem::take(&mut st.public_bundle_queue),
        )
    };

    // Provision 13 L1 PoS multi-vantage dACME validator ML-DSA-65 signing keys
    let mut attestor_sks = BTreeMap::new();
    let mut attestor_pks = BTreeMap::new();
    for id in 1..=13u32 {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        attestor_pks.insert(id, pk.into_bytes());
        attestor_sks.insert(id, sk);
    }
    chain.dacme_attestor_pks = attestor_pks;

    let alice_id = [0xA1; 32];
    let enterprise_id = [0xB2; 32];
    let validator_id = [0xC3; 32];

    // Real NIST P-256 (COSE -7 / ES256) legacy Passkey for Alice
    let mut p256_bytes = [0u8; 32];
    rng.fill(&mut p256_bytes);
    let alice_p256_sk = P256SigningKey::from_slice(&p256_bytes).unwrap();
    let alice_p256_vk_sec1 = alice_p256_sk.verifying_key().to_sec1_bytes().to_vec();
    let (alice_pq_pk, alice_pq_sk) = keygen_ml_dsa_65(&mut rng);

    let alice_init_cred = PasskeyCredential {
        cred_id: "alice-iphone-es256".into(),
        alg: CosePasskeyAlg::Es256Classical,
        public_key_bytes: alice_p256_vk_sec1,
    };
    let alice_cose_key_len = alice_init_cred.to_cose_key_cbor().unwrap().len();
    chain
        .register_passkey_account(
            alice_id,
            alice_init_cred,
            false,
            25 * MICRO_QTN, // 50 weighted energy pts / 24h epoch
            1 * MICRO_QTN,  // Covers mandatory 0.05 QTN vetKD floor burn
        )
        .unwrap();

    let (ent_pk, ent_sk) = keygen_ml_dsa_65(&mut rng);
    chain
        .register_passkey_account(
            enterprise_id,
            PasskeyCredential {
                cred_id: "cdn-hsm-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ent_pk.into_bytes().to_vec(),
            },
            true,
            50 * MICRO_QTN, // 100 weighted energy pts / 24h epoch (= 1 X.509 issuance)
            10 * MICRO_QTN,
        )
        .unwrap();

    let (val_pk, _) = keygen_ml_dsa_65(&mut rng);
    chain
        .register_passkey_account(
            validator_id,
            PasskeyCredential {
                cred_id: "val-pos-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: val_pk.into_bytes().to_vec(),
            },
            true,
            1_000 * MICRO_QTN, // Active PoS validator bond
            0,
        )
        .unwrap();

    let sealed_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &compute_kernel_vetkd_scope("timelock-seal"),
        "unlock_height:5",
        b"WinningSealedBid:88800_QTN_for_quantumtrust.network",
        &mut rng,
    );
    let (alice_tpk, alice_tsk) = generate_transport_keypair(&mut rng);

    let mut b3_txs = vec![sign_passkey_tx(
        alice_id,
        "alice-iphone-es256",
        1,
        SystemPrimitivePayload::RotateOrAddPasskey {
            new_cred: PasskeyCredential {
                cred_id: "alice-passkey-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: alice_pq_pk.into_bytes().to_vec(),
            },
            enable_pq_lock: true,
        },
        None,
        Some(&alice_p256_sk),
    )];
    for k in 1..=3u64 {
        let dom = format!("node-{}.dmsg.net", k);
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let sub_pk_bytes = sub_pk.into_bytes();
        let spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_bytes)).into();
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
        b3_txs.push(sign_passkey_tx(
            enterprise_id,
            "cdn-hsm-cose49",
            k,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                common_name: dom.clone(),
                dns_sans: vec![dom],
                subject_pk: sub_pk_bytes,
                dacme_attestations: atts,
            },
            Some(&ent_sk),
            None,
        ));
    }

    let t_b3 = Instant::now();
    let blk3 = chain
        .produce_and_finalize_block(validator_id, b3_txs)
        .unwrap();
    let b3_ms = t_b3.elapsed().as_secs_f64() * 1000.0;
    verify_finalized_block(&blk3, None, &chain.fast_consensus.pk).unwrap();

    let t_b4 = Instant::now();
    let blk4 = chain
        .produce_and_finalize_block(validator_id, vec![])
        .unwrap();
    let b4_ms = t_b4.elapsed().as_secs_f64() * 1000.0;
    verify_finalized_block(&blk4, Some(&blk3), &chain.fast_consensus.pk).unwrap();

    let tx_unlock = sign_passkey_tx(
        alice_id,
        "alice-passkey-cose49",
        2,
        SystemPrimitivePayload::CallTimelockDerive {
            unlock_height: 5,
            ciphertext: sealed_ct.clone(),
            tpk: alice_tpk,
        },
        Some(&alice_pq_sk),
        None,
    );
    let t_b5 = Instant::now();
    let blk5 = chain
        .produce_and_finalize_block(validator_id, vec![tx_unlock])
        .unwrap();
    let b5_ms = t_b5.elapsed().as_secs_f64() * 1000.0;
    verify_finalized_block(&blk5, Some(&blk4), &chain.fast_consensus.pk).unwrap();

    let tx_xfer = sign_passkey_tx(
        enterprise_id,
        "cdn-hsm-cose49",
        4,
        SystemPrimitivePayload::TransferQtn {
            to: alice_id,
            amount_uqtn: 2 * MICRO_QTN,
        },
        Some(&ent_sk),
        None,
    );
    let t_b6 = Instant::now();
    let blk6 = chain
        .produce_and_finalize_block(validator_id, vec![tx_xfer])
        .unwrap();
    let b6_ms = t_b6.elapsed().as_secs_f64() * 1000.0;
    verify_finalized_block(&blk6, Some(&blk5), &chain.fast_consensus.pk).unwrap();

    for (blk, ms) in [
        (&blk3, b3_ms),
        (&blk4, b4_ms),
        (&blk5, b5_ms),
        (&blk6, b6_ms),
    ] {
        println!(
            "[Block #{}] PoS-BFT (stake={:.0} QTN, root={}..) + 43-of-64 (>=128b PQ) Finality in {:>6.1} ms",
            blk.height,
            blk.pos_seal.total_active_stake_uqtn as f64 / 1e6,
            &hex::encode(blk.block_state_root)[..10],
            ms
        );
        println!(
            "  Txs: {} (Energy: {}, Burst: {}, {} pts) | Burned: {:.2} QTN (floor={:.2}, burst={:.2}) | Val: +{:.2} | Signers: +{:.2} | Receipts: {}",
            blk.tx_count,
            blk.energy_covered_txs,
            blk.paid_burst_txs,
            blk.total_energy_consumed,
            blk.burned_uqtn as f64 / 1e6,
            blk.floor_burned_uqtn as f64 / 1e6,
            blk.burst_burned_uqtn as f64 / 1e6,
            blk.validator_pool_uqtn as f64 / 1e6,
            blk.signer_pool_uqtn as f64 / 1e6,
            blk.delivered_receipts.len()
        );
    }

    let ThresholdSyscallReceipt::VetKdDerived {
        enforced_scope,
        aggregated_share,
        ..
    } = &blk6.delivered_receipts[0]
    else {
        panic!("expected timelock receipt in Block #6");
    };
    let decrypted_bid =
        client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &alice_tsk, &sealed_ct, aggregated_share)
            .unwrap();

    println!("\n------------------------------------------------------------------------------------------");
    println!(" QuantumTrust v0.3.0 Sovereign PoS-BFT Ledger Audit (After Block #6)");
    println!("------------------------------------------------------------------------------------------");
    println!("  Alice ES256 COSE_Key CBOR     : {} B (RFC 9052 EC2 P-256)", alice_cose_key_len);
    println!("  Enforced System Syscall Scope : `{}` (ZK-proof verified)", enforced_scope);
    println!(
        "  Opened Block-#5 Sealed Bid    : \"{}\"",
        String::from_utf8_lossy(&decrypted_bid)
    );
    println!(
        "  Alice (`pq_lock=true`)        : Bond = {:.2} QTN | Liquid = {:.2} QTN | RemEnergy = {} pts",
        chain.accounts[&alice_id].locked_bond_uqtn as f64 / 1e6,
        chain.accounts[&alice_id].liquid_uqtn as f64 / 1e6,
        chain.accounts[&alice_id].available_energy_at(chain.height),
    );
    println!(
        "  PoS L1 Validator Reward Pool  : {:.2} QTN (0% PoW electricity bleed)",
        chain.accounts[&validator_id].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  L2 9-of-13 Signer Pool        : {:.2} QTN",
        chain.accounts[&chain.signer_pool_account].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  MTC-CT Archive & Cosign Pool  : {:.2} QTN",
        chain.accounts[&chain.archive_pool_account].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  Cumulative QTN Burned         : {:.2} QTN (50% burst + 100% floor)",
        chain.cumulative_burned_uqtn as f64 / 1e6
    );
    println!("  ZK-vetKD Ciphertext (packed)  : {} B | AggShare (packed): {} B", sealed_ct.compact_wire_bytes(), aggregated_share.compact_wire_bytes());
    println!("  Min Bond Check Reference      : {:.0} QTN = 20 energy pts / 24h epoch", ACCOUNT_STAKE_BOND_UQTN as f64 / 1e6);
    println!("==========================================================================================");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && args[1] == "--serve" {
        let acme_port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(18880);
        let http01_port: u16 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(18881);
        let bind = format!("127.0.0.1:{}", acme_port);
        let (bound_addr, _shared_state) = start_networked_qtn_acme_cluster(&bind, http01_port);
        println!(
            "QuantumTrust Network Cluster v0.3.0 (research prototype) listening on http://{}",
            bound_addr
        );
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }

    run_quantumtrust_v3_simulation();
}
