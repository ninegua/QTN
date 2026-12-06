# QuantumTrust Network (`qtn-core` v0.2.1)

**[English](README.md) | [简体中文](README.zh-CN.md)**

**Sovereign Post-Quantum Threshold WebPKI & Confidential Key-Derivation Public Blockchain**

- **Official Website & CAA Identity**: `https://quantumtrust.network` (`0 issue "quantumtrust.network"`)
- **Official Repository**: `https://github.com/quantumtrust-network/qtn-core`
- **Root Authority Distinguished Names**: `O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **Native Token & Bandwidth Credit**: **`QTN`** (transferable sovereign token) + **`Quota`** (`1 Quota / block` non-accumulating free slot unlocked by a refundable `10 QTN` state deposit)
- **License**: Apache-2.0

## Overview

`qtn-core` is the reference Rust implementation of **QuantumTrust Network** — a dual-plane post-quantum public blockchain engineered for direct inclusion and compliance with public browser root programs (specifically aligning with the **Chrome Quantum-resistant Root Program / CQRP** launching in 2027) while eliminating single-point-of-failure CA private keys through distributed threshold lattice cryptography.

### Architectural Pillars

1. **Upper Plane — Chrome 2027 CQRP Merkle Tree Certificates (`src/mtc_cqrp.rs`, `src/smt_ct.rs`, `src/fast_plane.rs`)**
   - **IETF PLANTS Signed Window Tree Heads**: An `11-of-16` threshold `ML-DSA-65` Root Quorum (`FIPS 140-3 Level 3 HSM` custody profile) signs a single `SignedMtcTreeHead` covering millions of active certificates in the 256-level SHA3-256 Sparse Merkle State Tree.
   - **Zero-Chain TLS 1.3 Handshake Proofs**: Servers transmit a compact `~174 B` `MtcTlsHandshakeBundle` instead of multi-kilobyte `ML-DSA` X.509 certificate chains, enforcing the March 15, 2027 `<= 100-day` maximum TLS certificate validity policy.
   - **Single-Slot Finality & Orphan-Block Safety**: `43-of-64` two-round rejection-free lattice BFT consensus locks block finality at height `h` before any external CA or MTC signature is released at height `h + 1`, eliminating orphan-block certificate leakage.

2. **Lower Plane — Threshold `ML-DSA-65` X.509v3, RFC 8555 ACME v2 & Universal `sys::pq_vetkd` (`src/signer.rs`, `src/x509.rs`, `src/acme_server.rs`, `src/pq_vetkd.rs`)**
   - **NIST FIPS 204 & IETF RFC 9881 X.509v3 / CRL**: `9-of-13` online Issuing CA using Parallel-Bundle (`B=18`) bounded-Flooding nonces (`ctx = b""`), independently verified against **OpenSSL 4.1+**.
   - **13-Node P2P TCP Cluster & Decentralized ACME (`dACME`)**: Multi-vantage HTTP-01 and DNS `CAA` validation (`0 issue "quantumtrust.network"`) backed by hardware-enforced anti-nonce-reuse tombstones (`src/p2p_node.rs`).
   - **Amber / BCHK+ On-Chain System Primitive (`sys::pq_vetkd_derive`)**: Two-component Module-Lattice threshold identity-based key derivation (`P_id = P^(0) + h_{scope||id} * P^(1) mod q`) with kernel-enforced `caller_module_id` namespace isolation (`IND-CCA` Fujisaki-Okamoto transform, `~4.39 KiB` aggregated encrypted share) enabling MEV-resistant encrypted mempools, confidential data/AI weight markets, and seedless Passkey vaults.

3. **Passkey Quantum Ratchet & `Quota / QTN` Dual-Track Tokenomics (`src/chain_kernel.rs`)**
   - **Crypto-Agile Passkeys**: Native support for WebAuthn `COSE -7 (ES256)` and post-quantum `COSE -49 (ML-DSA-65, RFC 9864)` with an irreversible one-way quantum ratchet (`pq_lock`).
   - **Sybil-Resistant Free `Quota` + Deflationary `QTN` Flywheel**: Locking a refundable `10 QTN` state deposit activates `1 Quota` per block (non-transferable, non-accumulating, consumed without minting miner tokens). High-concurrency enterprise bursts (2nd+ operation in the same block) pay liquid `QTN`, with **50% permanently burned** (EIP-1559 anti-self-dealing) and the remaining 50% + base `Module-SIS` Lattice-PoW emission distributed **40% Miners / 45% Threshold Signers / 15% MTC-CT Archive**.

## Repository Structure

```text
qtn-core/
├── src/
│   ├── ring.rs          # Cyclotomic ring R_q = Z_q[X]/(X^256 + 1), NTT & FIPS 204 packing
│   ├── shamir.rs        # Shamir secret sharing over Z_q & pairwise zero-sum PRF masks
│   ├── dkg.rs           # Distributed Key Generation & proactive zero-sum share refresh
│   ├── stash.rs         # Parallel-Bundle (B=18) pre-signature nonce commitment stash
│   ├── signer.rs        # Single-round threshold ML-DSA-65 signing & cheater identification
│   ├── smt_ct.rs        # 256-level SHA3-256 Sparse Merkle Certificate Transparency tree
│   ├── mtc_cqrp.rs      # Chrome 2027 CQRP / IETF PLANTS Merkle Tree Certificates engine
│   ├── x509.rs          # Deterministic ASN.1 DER/PEM X.509v3 & X.509v2 CRL encoder (RFC 9881)
│   ├── csr.rs           # PKCS#10 CSR parser & ML-DSA-65 proof-of-possession verifier
│   ├── fast_plane.rs    # 43-of-64 2-round zero-abort lattice BFT finality & PQ-ICCSA
│   ├── pq_vetkd.rs      # 9-of-13 Amber/BCHK+ transport-blinded threshold key derivation
│   ├── p2p_node.rs      # 13-node P2P TCP replica daemons with nonce-reuse tombstones
│   ├── acme_server.rs   # RFC 8555 ACME v2 HTTP server + CQRP MTC & PQ-vetKD gateway
│   ├── pki_chain.rs     # Genesis 11-of-16 Root CA & 9-of-13 Issuing CA state machine
│   ├── chain_kernel.rs  # Sovereign chain kernel: Passkey pq_lock, Quota/QTN & Lattice-PoW
│   ├── lib.rs           # Core library exports & 11-test cryptographic verification suite
│   └── main.rs          # Sovereign chain simulation, WebPKI/MTC artifact exporter & CLI daemon
├── docs/
│   ├── QUANTUMTRUST_BLUEPRINT.md            # Protocol & Compliance Specification (English)
│   ├── QUANTUMTRUST_BLUEPRINT.zh-CN.md      # Protocol & Compliance Specification (Chinese)
│   ├── quantumtrust-network-blueprint.en.html    # Visual Editorial Blueprint (English)
│   └── quantumtrust-network-blueprint.zh-CN.html # Visual Editorial Blueprint (Chinese)
├── verify_openssl.py    # Independent OpenSSL 4.1+ X.509v3 chain, CRL & SMT extension verifier
└── e2e_acme_client.py   # Live 12-stage networked ACME v2 + 13-node P2P + CQRP MTC test suite
```

## Quick Start & Verification

```bash
# 1. Run all 11 cryptographic, consensus & tokenomics unit tests
cargo test --release

# 2. Build & run sovereign chain simulation + export WebPKI & MTC artifacts
cargo build --release
./target/release/qtn-core

# 3. Run independent OpenSSL 4.1+ & live 13-node ACME v2 + CQRP MTC E2E verification
pip install "cryptography>=50.0"
python3 verify_openssl.py
python3 e2e_acme_client.py
```

## Bilingual Specifications

- **Markdown Specifications**: [English (`docs/QUANTUMTRUST_BLUEPRINT.md`)](docs/QUANTUMTRUST_BLUEPRINT.md) · [简体中文 (`docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md`)](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md)
- **Visual HTML Blueprints**: [English (`docs/quantumtrust-network-blueprint.en.html`)](docs/quantumtrust-network-blueprint.en.html) · [简体中文 (`docs/quantumtrust-network-blueprint.zh-CN.html`)](docs/quantumtrust-network-blueprint.zh-CN.html)
