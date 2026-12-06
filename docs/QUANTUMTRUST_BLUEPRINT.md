# QuantumTrust Network Protocol & Public WebPKI Compliance Specification (`v0.2.1`)

**[English](QUANTUMTRUST_BLUEPRINT.md) | [简体中文](QUANTUMTRUST_BLUEPRINT.zh-CN.md)**

- **Canonical Domain & DNS `CAA` Identity**: `quantumtrust.network` (`0 issue "quantumtrust.network"`)
- **Official Repository**: `https://github.com/quantumtrust-network/qtn-core`
- **Root & Issuing CA Distinguished Names**: `O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **Dual-Track Assets**: Sovereign Token **`QTN`** + Per-Block Non-Accumulating Bandwidth Credit **`Quota`**

## 1. Public WebPKI Root Store Strategy (Chrome 2027 CQRP & IETF PLANTS Alignment)

### 1.1 Why Dual-Plane Architecture Matches Chrome's Post-Quantum Root Store (CQRS)

On December 3, 2026, the Chrome Root Program announced the distrust of TLS server certificate chains containing ECDSA `P-256` CA keys effective March 15, 2027 (Chrome 164+), alongside Mozilla's accelerated post-quantum transition plan and the industry-wide CA/Browser Forum maximum TLS validity reduction (`200 days -> 100 days in March 2027 -> 47 days in March 2029`).

Under the **Chrome Quantum-resistant Root Program (CQRP)**, the public **Chrome Quantum-resistant Root Store (CQRS)** launching in 2027 rejects traditional multi-certificate `ML-DSA` X.509 chains for public HTTPS handshakes due to multi-kilobyte signature and CT proof bloat. Instead, CQRP mandates **Merkle Tree Certificates (MTCs)** standardized in the **IETF PLANTS** working group:

1. **Upper Plane (`src/mtc_cqrp.rs` + `src/smt_ct.rs`) — Native CQRP MTC Issuance Engine**:
   - An `11-of-16` threshold `ML-DSA-65` Root Quorum signs a single **`SignedMtcTreeHead`** (`origin = "quantumtrust.network/mtc/g1"`) over the 256-level SHA3-256 Sparse Merkle State Tree.
   - Relying TLS servers transmit a compact `~174-byte` **`MtcTlsHandshakeBundle`** rather than intermediate + leaf post-quantum signatures, while enforcing the mandatory `<= 100-day` (`4,320,000` blocks at 2s/block) lifetime cap.
2. **Lower Plane (`src/signer.rs` + `src/x509.rs` + `src/acme_server.rs`) — Standard X.509v3 Compatibility & S/MIME**:
   - A `9-of-13` online Issuing CA produces deterministic ASN.1 DER/PEM `ML-DSA-65` X.509v3 certificates and X.509v2 CRLs (`ctx = b""`, absent parameters per IETF RFC 9881), serving CQRP Phase-1 dual-backed fallback, Chrome 150+ private enterprise mTLS, code signing, and S/MIME encrypted email.

### 1.2 WebTrust / ETSI Hybrid Permissionless-PoW + Audited-HSM Governance

| Compliance Dimension             | Browser Root Program Requirement (CCADB / CQRP)                                                   | QuantumTrust Network Implementation                                                                                                                                                                      |
| :------------------------------- | :------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Legal Entity & Policy**        | Incorporated legal CA entity maintaining `CP/CPS` under annual WebTrust / ETSI EN 319 411-1 audit | Non-profit `QuantumTrust Authority` foundation serves as the audited legal wrapper for CCADB root inclusion                                                                                              |
| **Root Key Custody**             | Root & MTC Tree-Head signing shares must reside inside **FIPS 140-3 Level 3 HSMs**                | **Hybrid Admission**: `Module-SIS` Lattice-PoW block production is 100% permissionless globally, whereas `11-of-16` Root & `9-of-13` Issuing CA shares execute inside audited FIPS 140-3 L3 HSM enclaves |
| **Multi-Perspective Validation** | Multi-vantage DNS `CAA` (`0 issue "quantumtrust.network"`) & HTTP-01/DNS-01 validation            | 13 independent P2P validator nodes verify domain control before unlocking threshold signing                                                                                                              |
| **Emergency Revocation SLA**     | Mandatory revocation within 24 hours of key compromise or policy violation                        | High-priority revocation lane atomically flips Sparse Merkle leaf state and re-signs both X.509v2 CRLs and MTC Window Tree Heads                                                                         |

## 2. Game-Theoretic Audit & `Quota` / `QTN` Dual-Track Tokenomics

### 2.1 Three Structural Vulnerabilities Eliminated

1. **Miner Sybil Self-Dealing ("Infinite Money Printer")**: If free per-block account credits converted 1:1 into transferable miner tokens, miners would spin up 100,000 Sybil accounts to stuff dummy Passkey rotations into their own blocks and mint unlimited tokens. **Resolution**: Strict conservation boundary — free `Quota` is annihilated upon consumption and never mints `QTN`; miners earn base emission plus `50%` of paid `QTN` burst fees (with the other `50%` permanently burned per EIP-1559).
2. **PoW Orphan-Block Certificate Leakage**: Unlike ledger transfers that revert cleanly on chain reorgs, an X.509 signature leaked from an orphan PoW block remains valid to external browsers forever. **Resolution**: Single-slot `43-of-64` threshold BFT finality locks Block `h` irreversibly before Block `h + 1` triggers P2P threshold CA signing.
3. **Classical Passkey Quantum Takeover**: Legacy `ES256 (P-256, COSE -7)` WebAuthn keys are vulnerable to Shor's algorithm. **Resolution**: Accounts support both `COSE -7` and post-quantum `COSE -49 (ML-DSA-65, RFC 9864)` with a one-way irreversible **`pq_lock`** ratchet that permanently blocks classical keys from mutating account credentials once enabled.

### 2.2 Conservation Laws & Fee Matrix

- **Account Bond & Free `Quota` Reset**: Locking `B_lock = 10 QTN` (100% refundable upon account closure) grants `Quota_u(h) = 1` every block (non-transferable, non-accumulating). Hardware-attested mobile devices can alternatively onboard under a zero-deposit tier (`1 Quota / 300 blocks`).
- **Burst Pricing & Reward Split**: Within block `h`, an account's 1st operation consumes `1 Quota` (`0 QTN`). Its `2..m`-th concurrent operations pay liquid `QTN` (`0.05 QTN` light state / Passkey rotation, `0.10 QTN` MTC tree entry, `0.20 QTN` emergency revocation, `0.50 QTN` `sys::pq_vetkd_derive`, `1.00 QTN` standard `9-of-13` X.509 issuance).
  - **50% Burn**: `Burn(h) = 0.50 * F(h)` (reaching net supply deflation at `>= 16` paid X.509 bursts/block during the `8.0 QTN/block` genesis epoch, and at just `>= 2` bursts/block during the `1.0 QTN/block` tail emission epoch).
  - **Distributable Pool**: `Income(h) = R_base(h) + 0.50 * F(h)`, split **40% Lattice-PoW Miners**, **45% Threshold HSM Signers**, and **15% MTC/CT Archive Mirrors**.

## 3. Universal On-Chain Confidential Primitive (`Amber / BCHK+` `sys::pq_vetkd`)

`qtn-core` exposes `sys::pq_vetkd_derive` (`src/pq_vetkd.rs`, `src/chain_kernel.rs`) modeled on **Amber / BCHK+ (IACR ePrint 2026/021)**. To prevent cross-contract privilege escalation, the chain kernel forcibly prepends the executing smart contract's `caller_module_id` (`scope = "sys:vetkd::<caller_module_id>"`) when computing the two-component Module-Lattice identity polynomial `P_id = P^(0) + h_{scope||id} * P^(1) (mod q)`. This single primitive powers:

1. **MEV-Resistant Encrypted Mempools & Sealed-Bid Auctions** (`id = "unlock_height:<H>"`).
2. **Confidential Datasets & AI Model Weight Marketplaces** (`id = "asset:<digest>"`).
3. **Seedless Multi-Device Passkey Vaults, Dead-Man's-Switch Inheritance & Async DID/Email Inboxes**.
