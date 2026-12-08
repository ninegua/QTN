<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="brand/wordmark-light.svg">
    <img alt="QuantumTrust Network" src="brand/wordmark-dark.svg" width="460">
  </picture>
</p>

# QuantumTrust Network (`qtn` v0.5.0)

**[English](README.md) | [简体中文](README.zh-CN.md)** · [User Guide](docs/USER_GUIDE.md) · [API Reference](docs/API_REFERENCE.md) · [Blueprint Spec](docs/QUANTUMTRUST_BLUEPRINT.md) · [Brand Assets](brand/README.md) · [Landing Page](apps/web/README.md)

> **Devnet Prototype Notice (`v0.5.0`)**: `qtn-core` provides a complete, persistent **single-host Devnet prototype** implementing unified ACME v2 (`ML-DSA-65` + `ES256`, `HTTP-01` + `DNS-01` wildcards, `EAB` sponsor billing), Track B `mTLS` / `PQ-ICCSA` / `PQ-vetKD`, `COSE_Sign1` Passkey transactions, CBOR/WAL persistence, and `qtn-cli`. **Do NOT use in production or custody real assets.** Multi-host BFT networking (e.g., Malachite / CometBFT), interactive malicious-secure MPC DKG/truncation (the threshold signers currently use an in-process **trusted dealer**), encrypted P2P transport (mTLS / `X25519MLKEM768`), multi-vantage `CAA` checks, and FIPS 140-3 Level 3 HSM integration are tracked on the mainnet roadmap (see [Blueprint §3.1 and §5](docs/QUANTUMTRUST_BLUEPRINT.md)).

**Self-Sustaining Sovereign Post-Quantum PKI & Confidential Key-Derivation Public Blockchain**

- **Official Website & DNS `CAA` Identity**: `https://quantumtrust.network` (`0 issue "quantumtrust.network"`)
- **Official Repository**: `https://github.com/quantumtrust-network/qtn`
- **Authority Distinguished Names**: `O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **Consensus & Settlement Model**: Service-Staked **PoS-BFT** (zero PoW electricity bleed) + **`QTN`** + **Pure-BME Capacity-Anchored `Gas`**
- **Wire & Auth Standards**: **NIST FIPS 204** (`ML-DSA-65`), **RFC 9881** (X.509 ML-DSA), **RFC 9964** (`COSE -49` / `AKP`), **RFC 9052 / 9053** (`COSE_Sign1` / `COSE_Key` via `cose2`), **RFC 8949** (canonical CBOR via `cbor2`), **RFC 8555** (ACME v2 + `ES256` + `EAB` + `keyChange` + `dns-01`), **RFC 9773** (dynamic ARI)
- **License**: Apache-2.0

## Overview

`qtn` is the multi-language monorepo / workspace for **QuantumTrust Network** (housing the Rust core `crates/qtn-core`, CLI `crates/qtn-cli`, and future multi-language `sdks/` and client `apps/`) — a **self-sustaining decentralized post-quantum PKI public blockchain** (sovereign App-Chain). Unlike traditional centralized CAs or subsidy-only PKI tools, QuantumTrust combines:

1. **Dual-Root Architecture** (immediate revenue + long-term browser root inclusion):
   - **Track B — Sovereign Native Root (Launch First / Self-Sustaining Revenue)**: Serves AI Agent credentials (`PQ-ICCSA`), zero-trust multi-cloud mTLS, encrypted communications (`dMsg`), IoT, and Web3 node identities via lightweight offline-verifiable proofs — without waiting 2–5 years for CCADB approval.
   - **Track A — Public WebPKI Compliance Root (Chrome 2027 CQRP / CCADB)**: Aligns with **IETF PLANTS** Merkle Tree Certificates (MTC), independent third-party mirror cosignatures, ACME + ARI short-lived automation, and off-the-shelf **FIPS 140-3 Level 3 HSM** `t-of-n` cosigning during the transition to standardized threshold `ML-DSA`.
2. **Hardened Post-Quantum Cryptography Stack (`v0.3.0`)**:
   - **Threshold `ML-DSA-65` (`crates/qtn-core/src/{dkg,stash,signer}.rs`)**: `f + 1` uniform mod-9 dealer summation (`5` for `9-of-13`, `6` for `11-of-16`, matching exact FIPS 204 `U[-4, 4]`, ~182-bit classical / ~165-bit quantum MLWE), provably invertible `6 × 6` full-rank Pedersen blinding (`ker(B^T) = {0}`), strict truncation exposing only `w_1 = HighBits(A*y)` (never raw `w`), hedged nonces, zeroized rejected slots, and ephemeral single-slot audit mask openings. **Trust model:** key generation and nonce preprocessing run in one process (trusted dealer), the blinding commitments are not binding against a malicious dealer, and there is no identifiable abort — see Blueprint §3.1.
   - **Fast BFT Finality Plane (`crates/qtn-core/src/fast_plane.rs`)**: `43-of-64` two-round flooding signature over a 52-bit NTT-friendly prime (`Q_C = 2^52 - 4095`, `K_C = L_C = 10`, `N = 2,560`, `FLOOD_BOUND = 2^40`, `f + 1 = 22` dealers) targeting **~146.6-bit classical / ~133.0-bit quantum MLWE** and **~144.0-bit classical / ~130.6-bit quantum MSIS**, with Round-1 commitment binding and `(purpose, height, view_round, signer_set)` domain separation (block finality and SMT-root certification never share masks or challenges). Single-nonce scheme: resistance to ROS/Wagner-style concurrent attacks is not proven.
   - **Replica-Verified ZK-Bound `PQ-vetKD` (`crates/qtn-core/src/pq_vetkd.rs`)**: `9-of-13` threshold MLWE-KEM over the same 52-bit NTT ring (`N = 2,560`, `SMUDGE_BOUND = 2^45`, `ID_TAG_WEIGHT = 60` → `257-bit` identity space / `128.5-bit` birthday resistance). Every replica verifies a Fiat-Shamir short-MLWE well-formedness proof **before** releasing any partial share. The proof is *relaxed* (verifier bound `2^20` vs honest `‖r‖∞ ≤ 3`), so derivations are capped at `2^20` per key and a formal smudging / query-bound analysis is still pending (experimental).
   - **Standard CBOR / COSE Framing (`cbor2` + `cose2`)**: Binary RFC 8949 CBOR TCP framing and `COSE_Sign1` (`alg = -49`) P2P RPC authentication (`crates/qtn-core/src/p2p_node.rs`), canonical CBOR MTC tree heads (`crates/qtn-core/src/mtc_cqrp.rs`), plus real `COSE_Sign1` / `COSE_Key` Passkey authentication for both **NIST P-256 ECDSA (`COSE -7`)** and **`ML-DSA-65` (`COSE -49`, RFC 9964)** (`crates/qtn-core/src/chain_kernel.rs`).
3. **E-RoT (Equilibrium Root-of-Trust) PoS-BFT Economics (`crates/qtn-core/src/chain_kernel.rs`)**:
   - **Smooth Exponential Emission + Burn Recycling + Five-Pool Split**: Eliminates PoW bleed with mainnet reference genesis `100M QTN`, deterministic 30-day integer exponential decay (`1.50 → 0.25 QTN/block` perpetual tail, `T_½ ≈ 2.5 yr`, no hard cap — dynamically bounded by "burn vs low tail"), and **`α = 25%` × 30-day EMA burn recycling** (75% permanently net-burned). Emission is paid per elapsed **2 s wall-clock slot** and split **35% L1 Validators (`VALIDATOR_POOL`) / 40% L2 Threshold-HSM Signers (`SIGNER_POOL`) / 15% MTC-CT Archive / 7% `TREASURY_POOL` (`10%` hard cap) / 3% `INSURANCE_POOL` (`5%` supply cap, excess auto-burned)**; the validator and signer pools are distributed pro rata to bonded stake as claimable rewards (`ClaimStakingRewards`), plus **slashing** (50% burn / 50% insurance) and tiered unbonding (**14d L1 / 28d L2 signer**, no veToken bribery).
   - **Dual-Layer Zero-Oracle One-Hop `Gas`**: No free staking quotas; security-aligned costs (light `1` / MTC 7d `2` / MTC 90d `5` / **revocation `0` prepaid** / `PQ-vetKD` `50` / X.509 7d `80` / X.509 90d `120`) across symmetric **`minted_gas`** (1-hop transferable) and **`received_gas`** (0-hop, spent first). `GasRateState` pairs a **BFT stake-weighted 50% median validator reserve floor `r_reserve`** (24h epoch `±12.5%`, updated via Passkey-signed `SetReserveGasRateVote` transactions — no SSH/restart needed) with an **hourly Stock-Flow dual-pressure controller** (`10,000 Gas/h` target, `2×` mint cap, `>24×` unspent stock pressure defeating silent hoarding).
   - **Fiat / USDC Decoupling**: Zero fiat/USDC logic or privileged Sponsor roles on-chain — users either buy `QTN` on exchanges and self-mint `Gas`, or purchase `Gas` off-chain from any permissionless Web2 Sponsor (with refunds handled off-chain + optional 1-hop `TransferGas` return).

## Workspace Structure

```text
qtn/
├── Cargo.toml                          # Cargo virtual workspace & shared dependency versions
├── Cargo.lock                          # Unified Rust lockfile
├── crates/
│   ├── qtn-core/                       # Core blockchain, cryptography, ACME v2 & node binary (`qtn-core`)
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── account_id.rs           # 16B unified Base64URL AccountId, derivation & parallel vanity miner
│   │       ├── ring.rs                 # FIPS 204 R_q NTT, full-rank 6x6 matrix check, branchless mod_q
│   │       ├── shamir.rs               # Shamir sharing over Z_q, signer-set-bound PRF masks, zeroize
│   │       ├── dkg.rs                  # Ideal-functionality DKG (f+1 mod-9 uniform dealers) & refresh
│   │       ├── stash.rs                # Exact-uniform MPC PreSignatureStash (w_1 only, wipes raw w)
│   │       ├── signer.rs               # Rejection-gated threshold ML-DSA-65 signing & slot-mask audit
│   │       ├── smt_ct.rs               # 256-level SHA3-256 SMT-CT tree, snapshots, expiry & revocations
│   │       ├── mtc_cqrp.rs             # Rolling CQRP MTC tree head & bundle (cbor2 CBOR), mirror cosigs
│   │       ├── x509.rs                 # RFC 9881 DER/PEM encoder, EKU isolation, AIA/CDP, URI SANs
│   │       ├── csr.rs                  # Strict minimal-DER reader, CSR PoP & issuer-verified parser
│   │       ├── fast_plane.rs           # 43-of-64 52-bit NTT lattice BFT finality (N=2560, >=128b PQ)
│   │       ├── pq_vetkd.rs             # 9-of-13 ZK-bound threshold MLWE-KEM (N=2560, >=128b PQ)
│   │       ├── p2p_node.rs             # 13-node CBOR + COSE_Sign1 daemons, WAL, SSRF guard & DNS-01
│   │       ├── time_util.rs            # Zero-dependency exact UTC clock (UTCTime/RFC 3339/ARI)
│   │       ├── stable_codec.rs         # Compact integer-keyed CBOR Repr + 52-bit packed VetKD shares
│   │       ├── storage.rs              # Atomic RFC 8949 canonical CBOR persistence (state.cbor)
│   │       ├── acme_server.rs          # Unified ACME v2 (ML-DSA-65/ES256/EAB/DNS-01/CAA) + RPC + /metrics
│   │       ├── pki_chain.rs            # Genesis 11-of-16 Root & 9-of-13 Issuing CA with dACME
│   │       ├── chain_kernel.rs         # E-RoT PoS-BFT kernel: Passkeys, Gas, staking, pq_lock, replay
│   │       ├── block.rs                # Block layout, V7 state root & light-client block verifier
│   │       ├── system_ops.rs           # Journaled gateway system operations sealed into blocks
│   │       ├── clock.rs                # 2 s wall-clock slot heights & per-slot emission
│   │       ├── rewards.rs              # Staking reward ledger (validator / L2 signer pools)
│   │       ├── merkle.rs               # V7 accounts Merkle tree & inclusion proofs
│   │       ├── light_client.rs         # Account-proof verifier (leaf -> root -> finality signature)
│   │       ├── identity.rs             # On-chain identity registry rules (DNS / account / opaque URIs)
│   │       ├── lib.rs                  # Library exports & unit tests (48 workspace tests)
│   │       └── main.rs                 # v0.5.0 simulation, artifact exporter & configurable node daemon
│   └── qtn-cli/                        # Standalone CLI crate (`qtn-cli` binary)
│       ├── Cargo.toml
│       └── src/main.rs                 # Zero-dependency CLI (keygen/vanity/tx/iccsa/vetkd/verify)
├── brand/                              # HSM Monolith x Quorum Q brand kit (SVG/PNG/ICO, OG card, tokens.json)
├── sdks/                               # Multi-language SDKs (rust, ts, python, go, swift, kotlin)
├── apps/
│   └── web/                            # Zero-dependency bilingual static landing page (quantumtrust.network)
├── scripts/
│   ├── verify_openssl.py               # Independent OpenSSL 4.1+ X.509v3 chain, EKU, AIA/CDP & CRL verifier
│   └── e2e_acme_client.py              # 16-stage live ACME v2 + persistence + qtn-cli E2E suite
└── docs/
    ├── ACCOUNT_ID_DESIGN.md            # Unified 16B AccountId Specification (v0.5.0, EN)
    ├── ACCOUNT_ID_DESIGN.zh-CN.md      # Unified 16B AccountId Specification (v0.5.0, ZH)
    ├── USER_GUIDE.md                   # Complete User & Developer Guide (v0.5.0, EN)
    ├── USER_GUIDE.zh-CN.md             # Complete User & Developer Guide (v0.5.0, ZH)
    ├── API_REFERENCE.md                # 39-Route HTTP API & CBOR/COSE CDDL Reference (v0.5.0)
    ├── QUANTUMTRUST_BLUEPRINT.md       # Protocol, Crypto & Tokenomics Spec (v0.5.0, EN)
    └── QUANTUMTRUST_BLUEPRINT.zh-CN.md # Protocol, Crypto & Tokenomics Spec (v0.5.0, ZH)
```

## Quick Start & Verification

```bash
# 1. Run all 48 unit, security regression, replay, fuzz, DNS-01 & persistence tests
cargo test --release --workspace --all-targets

# 2. Build both workspace binaries (`qtn-core` node & `qtn-cli` user CLI)
cargo build --release --workspace --bins

# 3. Run simulation + export WebPKI & MTC artifacts (`certs_out/*`)
./target/release/qtn-core

# 4. Or launch a persistent node with secure defaults (public-DNS HTTP-01, CAA, no faucet) ...
./target/release/qtn-core --serve --data-dir ./my-qtn-devnet --dns-resolver 1.1.1.1:53
#    ... or a LOCAL-ONLY development node (loopback HTTP-01, faucet, welcome grant, devnet EAB key)
./target/release/qtn-core --serve --dev --data-dir ./my-qtn-devnet

# 5. Run independent OpenSSL 4.1+ & 16-stage live E2E + qtn-cli verification suite
pip install "cryptography>=50.0"
python3 -B scripts/verify_openssl.py
python3 -B scripts/e2e_acme_client.py
```

## Key Capabilities in `v0.5.0` (Unified AccountId, Compact CBOR & Pure-BME One-Hop `Gas`)

- **Unified Gateway & Chain Ledger**: `AcmeGatewayState` directly owns `QuantumTrustChain` — every ACME issuance, revocation, `PQ-ICCSA` operation, and `PQ-vetKD` derivation settles pure-BME capacity-anchored **`Gas`** or **Web2 EAB (`HS256`) Sponsor on-demand `QTN → Gas` burns** (100% permanently burned) and seals a `43-of-64` PQ-finalized block. The gateway never writes ledger state directly: faucet credits, account openings, certificate records, identity bindings and key changes are typed **system operations** sealed into blocks, so `replay_block` can re-execute every block from its parent state.
- **Dynamic UTC Clock, Auto-Replenishment & Rolling MTC**: Replaced all hardcoded timestamps (`crates/qtn-core/src/time_util.rs`), implemented **dynamic RFC 9773 ARI** (shifting immediately upon revocation), automatic pre-signature bundle replenishment (never stalls after 15 certs), and automatic **rolling `SignedMtcTreeHead`** updates with `?format=cbor` support.
- **Standard ACME Interoperability & Profiles**: Added **`ES256` (NIST P-256)** JWS account support alongside `ML-DSA-65`, **`POST /acme/key-change`** (`ES256 → ML-DSA-65` + optional `pqLock`), `POST /acme/acct/{id}` & `/orders`, pure-Rust RFC 1035 **`dns-01` UDP TXT queries** (enabling `*.example.com` wildcards), real DNS `--public-http01` with private-IP SSRF blocking, 4 profiles (`tls-server`, `shortlived`, `tls-client`, `mtls` + SPIFFE URI SANs), RFC 8659 **CAA** checks (8 h freshness at finalize), an on-chain **identity registry** for URI SANs / `PQ-ICCSA` (DNS identities need proof of domain control), plus RFC 5280 **AIA** (`/pki/ica.pem`) and **CDP** extensions (`/pki/crl.pem` for leaves, Root-signed `/pki/root-crl.pem` for the ICA).
- **Atomic CBOR Persistence & Chain Ops**: Added `--data-dir` atomic integer-keyed canonical CBOR snapshots (`state.cbor`, `schema_version = 7`, `devnet_keys.cbor` `0600`, persisted genesis certificates) and wired per-replica `fsync`ed `wal/replica-*.wal` tombstones; supports `BurnQtnForGas`, `TransferGas`, `SetReserveGasRateVote`, `BondStake`, `DelegateStake`, `UndelegateStake`, `RevokePasskey` (with lockout guards), `SetGuardianRecovery`, `RegisterAccount` (with mandatory `COSE_Sign1` PoP) and `ClaimStakingRewards`. The **V7 state root** commits a Merkle accounts tree, an auxiliary root (delegations, votes, certificate owners, identity registry, Gas/EMA/reward state), the system-operation journal, block time and proposer entropy; `GET /chain/account/{id}/proof` + `qtn-cli verify account-proof` give light clients verifiable balances.
- **Chain RPC, Metrics & `qtn-cli`**: Exposed 39 total HTTP routes (`/acme/*`, `/pki/*`, `/chain/*` supporting CBOR/JSON txs, the `/chain/reserve-votes` operator endpoint and account proofs, `/metrics`) and shipped zero-dependency **`qtn-cli`**, plus unified user & API documentation.

## Documentation

- **User & Developer Guide (`v0.5.0`)**: [English (`docs/USER_GUIDE.md`)](docs/USER_GUIDE.md) · [简体中文 (`docs/USER_GUIDE.zh-CN.md`)](docs/USER_GUIDE.zh-CN.md)
- **HTTP / CBOR / COSE API Reference**: [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) (39 endpoints + RFC 8610 CDDL)
- **Protocol, Crypto & Tokenomics Blueprint**: [English (`docs/QUANTUMTRUST_BLUEPRINT.md`)](docs/QUANTUMTRUST_BLUEPRINT.md) · [简体中文 (`docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md`)](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md)
