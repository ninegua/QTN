# QuantumTrust Network (`qtn-core` v0.3.0)

**[English](README.md) | [简体中文](README.zh-CN.md)**

> **Research Prototype Notice (`v0.3.0`)**: `qtn-core` is currently an **early-stage, single-host research prototype (PoC)** designed to validate cryptographic flows, protocol economics, and WebPKI/ACME interoperability. **Do NOT use in production or custody real assets.** Multi-host BFT networking (e.g., Malachite / CometBFT), interactive distributed MPC DKG/truncation, persistent disk storage, TLS transport confidentiality (mTLS / `X25519MLKEM768`), live multi-ASN DNS/CAA resolution, and FIPS 140-3 Level 3 HSM integration are tracked on the mainnet roadmap (see [Blueprint §5](docs/QUANTUMTRUST_BLUEPRINT.md)).

**Self-Sustaining Sovereign Post-Quantum PKI & Confidential Key-Derivation Public Blockchain**

- **Official Website & DNS `CAA` Identity**: `https://quantumtrust.network` (`0 issue "quantumtrust.network"`)
- **Official Repository**: `https://github.com/quantumtrust-network/qtn-core`
- **Authority Distinguished Names**: `O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **Consensus & Settlement Model**: Service-Staked **PoS-BFT** (zero PoW electricity bleed) + **`QTN`** + **Sybil-Invariant Proportional Weighted `Quota` Energy**
- **Wire & Auth Standards**: **NIST FIPS 204** (`ML-DSA-65`), **RFC 9881** (X.509 ML-DSA), **RFC 9964** (`COSE -49` / `AKP`), **RFC 9052 / 9053** (`COSE_Sign1` / `COSE_Key` via `cose2`), **RFC 8949** (canonical CBOR via `cbor2`), **RFC 8555** (ACME v2), **RFC 9773** (ARI stub)
- **License**: Apache-2.0

## Overview

`qtn-core` is the reference Rust prototype for **QuantumTrust Network** — a **self-sustaining decentralized post-quantum PKI public blockchain** (sovereign App-Chain). Unlike traditional centralized CAs or subsidy-only PKI tools, QuantumTrust combines:

1. **Dual-Root Architecture** (immediate revenue + long-term browser root inclusion):
   - **Track B — Sovereign Native Root (Launch First / Self-Sustaining Revenue)**: Serves AI Agent credentials (`PQ-ICCSA`), zero-trust multi-cloud mTLS, encrypted communications (`dMsg`), IoT, and Web3 node identities via lightweight offline-verifiable proofs — without waiting 2–5 years for CCADB approval.
   - **Track A — Public WebPKI Compliance Root (Chrome 2027 CQRP / CCADB)**: Aligns with **IETF PLANTS** Merkle Tree Certificates (MTC), independent third-party mirror cosignatures, ACME + ARI short-lived automation, and off-the-shelf **FIPS 140-3 Level 3 HSM** `t-of-n` cosigning during the transition to standardized threshold `ML-DSA`.
2. **Hardened Post-Quantum Cryptography Stack (`v0.3.0`)**:
   - **Threshold `ML-DSA-65` (`src/dkg.rs`, `src/stash.rs`, `src/signer.rs`)**: `f + 1` uniform mod-9 dealer summation (`5` for `9-of-13`, `6` for `11-of-16`, matching exact FIPS 204 `U[-4, 4]`, ~182-bit classical / ~165-bit quantum MLWE), provably invertible `6 × 6` full-rank Pedersen blinding (`ker(B^T) = {0}`), strict MPC truncation exposing only `w_1 = HighBits(A*y)` (never raw `w`), zeroized rejected slots, and ephemeral single-slot audit mask openings.
   - **Fast BFT Finality Plane (`src/fast_plane.rs`)**: `43-of-64` two-round flooding signature over a 52-bit NTT-friendly prime (`Q_C = 2^52 - 4095`, `K_C = L_C = 10`, `N = 2,560`, `FLOOD_BOUND = 2^40`, `f + 1 = 22` dealers) targeting **~146.6-bit classical / ~133.0-bit quantum MLWE** and **~144.0-bit classical / ~130.6-bit quantum MSIS**, with FROST-style Round-1 commitment binding and `(height, view_round, signer_set)` mask separation.
   - **Replica-Verified ZK-Bound `PQ-vetKD` (`src/pq_vetkd.rs`)**: `9-of-13` threshold MLWE-KEM over the same 52-bit NTT ring (`N = 2,560`, `SMUDGE_BOUND = 2^45`, `ID_TAG_WEIGHT = 60` → `257-bit` identity space / `128.5-bit` birthday resistance). Every replica verifies a Fiat-Shamir short-MLWE well-formedness proof **before** releasing any partial share, blocking chosen-`u` extraction and cross-contract linear combination attacks.
   - **Standard CBOR / COSE Framing (`cbor2` + `cose2`)**: Binary RFC 8949 CBOR TCP framing and `COSE_Sign1` (`alg = -49`) P2P RPC authentication (`src/p2p_node.rs`), canonical CBOR MTC tree heads (`src/mtc_cqrp.rs`), plus real `COSE_Sign1` / `COSE_Key` Passkey authentication for both **NIST P-256 ECDSA (`COSE -7`)** and **`ML-DSA-65` (`COSE -49`, RFC 9964)** (`src/chain_kernel.rs`).
3. **Self-Sustaining PoS-BFT Economics (`src/chain_kernel.rs`)**:
   - **Zero PoW Bleed**: Removed v0.2.1 PoW mining (which leaked 40% of rewards to electricity). Block rewards + 50% of burst fees split **40% L1 PoS Validators & Multi-Vantage dACME Attestors / 45% L2 Threshold-HSM Signers / 15% MTC-CT Archive & Mirror Cosigners**, plus validator **slashing** (50% burn / 50% PKI Misissuance Insurance Pool).
   - **Sybil-Invariant Proportional Weighted `Quota` Energy**: `2` energy points per whole bonded `QTN` per 24h epoch (`43,200` 2s blocks) — splitting `100 QTN` across 10 accounts produces the exact same `200` points (`1×`). Operations consume weighted costs (`1 / 5 / 10 / 50 / 100 pt`), unbonding carries a **14-day cooldown**, and heavy MPC syscalls carry a **mandatory 100% floor burn** (`0.05 QTN` `vetKD`, `0.10 QTN` X.509).
   - **Web2 Fiat/USDC Sponsor Buyback-and-Burn**: Supports frictionless ACME UX where sponsors settle Web2 billing by purchasing and permanently burning `QTN` on-chain.

## Repository Structure

```text
qtn-core/
├── src/
│   ├── ring.rs          # FIPS 204 R_q NTT, full-rank 6x6 matrix check, branchless mod_q, OS CSPRNG
│   ├── shamir.rs        # Shamir sharing over Z_q, signer-set-bound PRF masks, zeroize on drop
│   ├── dkg.rs           # Ideal-functionality DKG (f+1 mod-9 uniform dealers, 6x6 blinding) & refresh
│   ├── stash.rs         # Exact-uniform MPC PreSignatureStash (truncates to w_1 only, wipes raw w)
│   ├── signer.rs        # Rejection-gated threshold ML-DSA-65 signing & ephemeral slot-mask audit
│   ├── smt_ct.rs        # 256-level SHA3-256 SMT-CT tree with committed expiry & revocation dates
│   ├── mtc_cqrp.rs      # CQRP MTC tree head (cbor2 CBOR), independent mirror cosigs, strict verifier
│   ├── x509.rs          # RFC 9881 DER/PEM encoder, pure serverAuth EKU, 126-bit random serials
│   ├── csr.rs           # Strict minimal-DER reader, CSR PoP verifier & issuer-verified cert parser
│   ├── fast_plane.rs    # 43-of-64 52-bit NTT lattice BFT finality (N=2560, >=128b PQ) & PQ-ICCSA
│   ├── pq_vetkd.rs      # 9-of-13 ZK-bound threshold MLWE-KEM (N=2560, 2^45 flooding, >=128b PQ)
│   ├── p2p_node.rs      # 13-node CBOR + COSE_Sign1 authenticated TCP daemons & WAL tombstones
│   ├── acme_server.rs   # Hardened RFC 8555 ACME v2 + ARI stub + JWS-authenticated MTC/vetKD gateway
│   ├── pki_chain.rs     # Genesis 11-of-16 Root & 9-of-13 Issuing CA with multi-SAN signed dACME
│   ├── chain_kernel.rs  # PoS-BFT kernel: COSE_Sign1 Passkeys, pq_lock, proportional Quota/QTN
│   ├── lib.rs           # Library exports & cryptographic/security regression test suite
│   └── main.rs          # v0.3.0 sovereign chain simulation, artifact exporter & cluster daemon
├── docs/
│   ├── QUANTUMTRUST_BLUEPRINT.md                 # Protocol, Crypto & Tokenomics Spec (v0.3.0, EN)
│   ├── QUANTUMTRUST_BLUEPRINT.zh-CN.md           # Protocol, Crypto & Tokenomics Spec (v0.3.0, ZH)
│   ├── quantumtrust-network-blueprint.en.html    # Legacy visual HTML snapshot (pre-v0.3.0)
│   └── quantumtrust-network-blueprint.zh-CN.html # Legacy visual HTML snapshot (pre-v0.3.0)
├── verify_openssl.py    # Independent OpenSSL 4.1+ X.509v3 chain, EKU, serial & CRL verifier
└── e2e_acme_client.py   # Live ACME v2 + 13-node CBOR/COSE P2P + security regression E2E suite
```

## Quick Start & Verification

```bash
# 1. Run all unit & security regression tests
cargo test --release

# 2. Build & run v0.3.0 PoS-BFT simulation + export WebPKI & MTC artifacts
cargo build --release
./target/release/qtn-core

# 3. Run independent OpenSSL 4.1+ & live 13-node ACME v2 + security regression E2E suite
pip install "cryptography>=50.0"
python3 verify_openssl.py
python3 e2e_acme_client.py
```

## Key Changes in `v0.3.0`

- **Cryptography**: Eliminated `PQ-vetKD` 2-query cross-contract & 15-query chosen-`u` master key extraction via mandatory replica-side Fiat-Shamir ZK proofs (`TAU=60`); fixed threshold `ML-DSA-65` raw `w` exposure, `6 × 5` Pedersen left-kernel leak (`→ 6 × 6` invertible `B`), dealer count `< f + 1`, non-uniform `BoundedDealerSum`, and permanent PRF seed opening; upgraded `fast_plane` from ~41-bit classical (`N=1024`) to **~144–146-bit classical / ~130–133-bit quantum** (`Q_C=2^52-4095` NTT, `N=2560`); replaced hardcoded RNG seeds with OS CSPRNG.
- **CBOR / COSE & Passkeys**: Added `cbor2` (RFC 8949) and `cose2` (RFC 9052 / **RFC 9964**, correcting the prior `RFC 9864` typo); replaced simulated SHA-256 `ES256` with real `p256` ECDSA inside `COSE_Sign1`; completed `signing_digest()` over every payload field; hardened `pq_lock` to block **all** classical `COSE -7` transactions once locked.
- **WebPKI / ACME / P2P**: Added `COSE_Sign1` RPC authentication & anti-overwrite nonce protection on P2P replicas; authenticated `/pki/vetkd/derive` and `/pki/iccsa/register`; blocked cross-account and forged-cert revocation on `/acme/revoke-cert`; committed `expires_at_height` in `CtCertRecord` and verified non-expiration; separated pure `serverAuth` EKU; enforced 126-bit random serials, 90-day leaf validity, multi-SAN signed dACME, preserved CRL revocation dates, and bounded HTTP body/header parsing.
- **Economics**: Replaced PoW with Service-Staked PoS-BFT (`40/45/15` split + slashing/insurance pool) and replaced Sybil-exploitable fixed `1 Quota / block` with strictly linear weighted `Quota` energy + 14-day unbonding cooldown + mandatory floor burns.

## Bilingual Specifications

- **Markdown Specifications (`v0.3.0`)**: [English (`docs/QUANTUMTRUST_BLUEPRINT.md`)](docs/QUANTUMTRUST_BLUEPRINT.md) · [简体中文 (`docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md`)](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md)
