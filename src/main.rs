use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use qtn_core::acme_server::start_networked_qtn_acme_cluster;
use qtn_core::chain_kernel::{
    compute_kernel_vetkd_scope, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
    QuantumTrustChain, SystemPrimitivePayload, ThresholdSyscallReceipt, ACCOUNT_STAKE_BOND_UQTN,
    MICRO_QTN,
};
use qtn_core::fast_plane::FastConsensusPlane;
use qtn_core::mtc_cqrp::{
    issue_threshold_mtc_tree_head, MtcTlsHandshakeBundle, CHROME_2027_MAX_VALIDITY_BLOCKS,
};
use qtn_core::p2p_node::NetworkedP2pCluster;
use qtn_core::pki_chain::{DAcmeReplicaAttestation, QuantumTrustPkiBlockchain};
use qtn_core::pq_vetkd::{
    client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
};
use qtn_core::x509::{encode_spki_ml_dsa_65, to_pem, DistinguishedName};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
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
    let mut rng = ChaCha20Rng::seed_from_u64(2026_12_06_2215);
    let mut pki = QuantumTrustPkiBlockchain::genesis(&mut rng);

    let (active_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
    let active_pk = active_pk_obj.into_bytes();
    let active_spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&active_pk)).into();
    let active_atts: Vec<_> = (1..=11)
        .map(|id| DAcmeReplicaAttestation {
            validator_id: id,
            domain: "mail.dmsg.net".into(),
            caa_authorized: true,
            challenge_verified: true,
            spki_sha256: active_spki_hash,
        })
        .collect();

    let leaf_active = pki
        .issue_end_entity_cert(
            vec![0x02, 0x00, 0x00, 0x01],
            DistinguishedName {
                country: "SG".into(),
                organization: "dMsg Encrypted Communications".into(),
                common_name: "mail.dmsg.net".into(),
            },
            active_pk,
            vec!["mail.dmsg.net".into(), "pki.quantumtrust.network".into()],
            vec!["postmaster@dmsg.net".into()],
            &active_atts,
            &mut rng,
        )
        .unwrap();

    let (rev_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
    let rev_pk = rev_pk_obj.into_bytes();
    let rev_spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&rev_pk)).into();
    let rev_atts: Vec<_> = (1..=10)
        .map(|id| DAcmeReplicaAttestation {
            validator_id: id,
            domain: "edge-old.dmsg.net".into(),
            caa_authorized: true,
            challenge_verified: true,
            spki_sha256: rev_spki_hash,
        })
        .collect();

    let rev_serial = vec![0x02, 0x00, 0x00, 0x02];
    let leaf_revoked = pki
        .issue_end_entity_cert(
            rev_serial.clone(),
            DistinguishedName {
                country: "SG".into(),
                organization: "dMsg Encrypted Communications".into(),
                common_name: "edge-old.dmsg.net".into(),
            },
            rev_pk,
            vec!["edge-old.dmsg.net".into()],
            vec![],
            &rev_atts,
            &mut rng,
        )
        .unwrap();

    let (_, crl_der) = pki
        .revoke_and_issue_crl(&rev_serial, 1, "261206120000Z", &mut rng)
        .unwrap();

    // Issue Chrome 2027 CQRP Merkle Tree Certificate (MTC) Signed Window Tree Head (`11-of-16` Root Quorum)
    let root_quorum: Vec<u32> = (1..=11).collect();
    let mtc_th = issue_threshold_mtc_tree_head(
        &mut pki.root_ca,
        &root_quorum,
        1,
        pki.height,
        &pki.smt_ct,
        &mut rng,
    );
    let mtc_proof = pki.smt_ct.generate_proof(&leaf_active.smt_key);
    let mtc_bundle = MtcTlsHandshakeBundle {
        tree_head_window_id: 1,
        serial_hex: hex::encode(&leaf_active.serial_be),
        subject_dn: leaf_active.subject_dn.clone(),
        spki_sha256_hex: hex::encode(active_spki_hash),
        logged_at_height: 3,
        expires_at_height: 3 + CHROME_2027_MAX_VALIDITY_BLOCKS,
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
            "signedTreeHead": mtc_th,
            "sampleHandshakeBundle": mtc_bundle,
            "compactProofBytes": mtc_bundle.compact_smt_proof_bytes.len(),
        }))
        .unwrap(),
    )
    .unwrap();

    println!(
        "[CQRP MTC Window #1 Certified]  Origin={} | Proof={} B | Root CN={}",
        mtc_th.origin,
        mtc_bundle.compact_smt_proof_bytes.len(),
        pki.root_ca.dn.common_name
    );
}

fn run_quantumtrust_v2_simulation() {
    println!("==========================================================================================");
    println!(
        " QuantumTrust Network (qtn-core v0.2.1) — Public WebPKI CQRP MTC & Sovereign Chain Kernel"
    );
    println!(" Domain: quantumtrust.network · GitHub: github.com/quantumtrust-network/qtn-core");
    println!(
        " Features: Chrome 2027 MTC · Passkey COSE -7/-49 + pq_lock · Quota/QTN 50% Burn · BFT+PoW"
    );
    println!("==========================================================================================\n");

    export_quantumtrust_webpki_and_mtc_artifacts();

    let mut rng = ChaCha20Rng::seed_from_u64(2026_12_06_2055);
    let (_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", 18881);
    let mut chain = {
        let mut st = shared_st.lock().unwrap();
        let cluster = NetworkedP2pCluster {
            node_addrs: std::mem::take(&mut st.p2p_cluster.node_addrs),
            node_auth_pks: std::mem::take(&mut st.p2p_cluster.node_auth_pks),
        };
        let fast = FastConsensusPlane::bootstrap(43, 64, &mut rng);
        QuantumTrustChain::new(
            8,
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

    let alice_id = [0xA1; 32];
    let enterprise_id = [0xB2; 32];
    let miner_id = [0xC3; 32];

    let alice_es256_sec = [0x77u8; 32];
    let (alice_pq_pk, alice_pq_sk) = keygen_ml_dsa_65(&mut rng);
    chain.register_passkey_account(
        alice_id,
        PasskeyCredential {
            cred_id: "alice-iphone-es256".into(),
            alg: CosePasskeyAlg::Es256Classical,
            public_key_bytes: alice_es256_sec.to_vec(),
        },
        false,
        ACCOUNT_STAKE_BOND_UQTN,
        0,
    );

    let (ent_pk, ent_sk) = keygen_ml_dsa_65(&mut rng);
    chain.register_passkey_account(
        enterprise_id,
        PasskeyCredential {
            cred_id: "cdn-hsm-cose49".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: ent_pk.into_bytes().to_vec(),
        },
        true,
        ACCOUNT_STAKE_BOND_UQTN,
        10 * MICRO_QTN,
    );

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
        Some(&alice_es256_sec),
    )];
    for k in 1..=3u64 {
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        b3_txs.push(sign_passkey_tx(
            enterprise_id,
            "cdn-hsm-cose49",
            k,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                common_name: format!("node-{}.dmsg.net", k),
                dns_san: format!("node-{}.dmsg.net", k),
                subject_pk: sub_pk.into_bytes(),
            },
            Some(&ent_sk),
            None,
        ));
    }
    let t_b3 = Instant::now();
    let blk3 = chain.mine_and_finalize_block(miner_id, b3_txs).unwrap();
    let b3_ms = t_b3.elapsed().as_secs_f64() * 1000.0;

    let t_b4 = Instant::now();
    let blk4 = chain.mine_and_finalize_block(miner_id, vec![]).unwrap();
    let b4_ms = t_b4.elapsed().as_secs_f64() * 1000.0;

    let tx_unlock = sign_passkey_tx(
        alice_id,
        "alice-passkey-cose49",
        2,
        SystemPrimitivePayload::CallTimelockDerive {
            unlock_height: 5,
            u_vec: sealed_ct.u_vec.clone(),
            tpk: alice_tpk,
        },
        Some(&alice_pq_sk),
        None,
    );
    let t_b5 = Instant::now();
    let blk5 = chain
        .mine_and_finalize_block(miner_id, vec![tx_unlock])
        .unwrap();
    let b5_ms = t_b5.elapsed().as_secs_f64() * 1000.0;

    let tx_miner_xfer = sign_passkey_tx(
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
        .mine_and_finalize_block(miner_id, vec![tx_miner_xfer])
        .unwrap();
    let b6_ms = t_b6.elapsed().as_secs_f64() * 1000.0;

    for (blk, ms) in [
        (&blk3, b3_ms),
        (&blk4, b4_ms),
        (&blk5, b5_ms),
        (&blk6, b6_ms),
    ] {
        println!(
            "[Block #{}] Lattice-PoW ({} tries, hash={}..) + 43-of-64 Finality in {:>6.1} ms",
            blk.height,
            blk.pow_seal.hash_attempts,
            &hex::encode(blk.pow_seal.pow_hash)[..10],
            ms
        );
        println!(
            "  Txs: {} (Free Quota: {}, Paid Burst: {}) | Burned: {:.2} QTN | Miner: +{:.2} | Signers: +{:.2} | AsyncCallbacks: {}",
            blk.tx_count,
            blk.quota_free_txs,
            blk.paid_burst_txs,
            blk.burned_uqtn as f64 / 1e6,
            blk.miner_reward_uqtn as f64 / 1e6,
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
    println!(" QuantumTrust Sovereign Ledger & System Primitive Final Audit (After Block #6)");
    println!("------------------------------------------------------------------------------------------");
    println!("  Enforced System Syscall Scope : `{}`", enforced_scope);
    println!(
        "  Opened Block-#5 Sealed Bid    : \"{}\"",
        String::from_utf8_lossy(&decrypted_bid)
    );
    println!(
        "  Alice Account (`pq_lock=true`): Bond = {:.2} QTN | Liquid = {:.2} QTN (Spent 0 QTN on 2 ops!)",
        chain.accounts[&alice_id].locked_bond_uqtn as f64 / 1e6,
        chain.accounts[&alice_id].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  Lattice-PoW Miner Balance     : {:.2} QTN (Accumulated & Transferable!)",
        chain.accounts[&miner_id].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  9-of-13 Signer Pool Balance   : {:.2} QTN",
        chain.accounts[&chain.signer_pool_account].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  Cumulative EIP-1559 Fee Burn  : {:.2} QTN",
        chain.cumulative_burned_uqtn as f64 / 1e6
    );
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
            "QuantumTrust Network Cluster v0.2.1 listening on http://{}",
            bound_addr
        );
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }

    run_quantumtrust_v2_simulation();
}
