# QuantumTrust Network Protocol, Cryptography & Tokenomics Specification (`v0.4.0`)

**[English](QUANTUMTRUST_BLUEPRINT.md) | [简体中文](QUANTUMTRUST_BLUEPRINT.zh-CN.md)** · [User Guide](USER_GUIDE.md) · [API Reference](API_REFERENCE.md)

> **Maturity Status**: `qtn-core v0.4.0` is a **persistent single-host Devnet prototype**, NOT production mainnet software. Sections below explicitly distinguish between *(i) implemented in v0.4.0*, *(ii) simulated ideal-functionality boundaries*, and *(iii) mainnet launch prerequisites*.

- **Canonical Domain & DNS `CAA` Identity**: `quantumtrust.network` (`0 issue "quantumtrust.network"`)
- **Official Repository**: `https://github.com/quantumtrust-network/qtn-core`
- **Authority Distinguished Names**: `O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **Core Standards**: NIST **FIPS 204** (`ML-DSA-65`), IETF **RFC 9881** (X.509 ML-DSA), IETF **RFC 9964** (ML-DSA for JOSE/COSE, `COSE -49`, `kty: AKP`), IETF **RFC 9052 / 9053** (`COSE_Sign1` / `COSE_Key`), IETF **RFC 8949** (CBOR), IETF **RFC 8555** (ACME v2), IETF **RFC 9773** (ARI)
- **Native Assets**: Sovereign Token **`QTN`** + **Sybil-Invariant Proportional Weighted `Quota` Energy**

---

## 1. Positioning & Dual-Root Architecture

QuantumTrust Network is designed as a **self-sustaining, sovereign post-quantum PKI public blockchain (App-Chain)** — not a centralized CA or grant-dependent utility. Because public browser root store onboarding (CCADB / Chrome / Mozilla) takes 2–5 years and imposes strict legal/HSM rules, QuantumTrust decouples operations into **two parallel root tracks** secured by the same PoS-BFT chain:

| Dimension | Track A: Public WebPKI Compliance Root (CQRP / CCADB) | Track B: Sovereign Native Root (Immediate Revenue) |
| :--- | :--- | :--- |
| **Target Relying Parties** | Public browsers (Chrome 164+ / CQRS, Mozilla, Safari) | AI Agent meshes (`PQ-ICCSA`), zero-trust multi-cloud mTLS, encrypted email/chat (`dMsg`), IoT, Web3 RPCs & bridges |
| **Time to Market** | Multi-year WebTrust / ETSI + CCADB audit cycle | **Immediate** via light-client SDK / sidecar verifying `43-of-64` BFT finality & MTC proofs |
| **Key Custody** | Non-profit `QuantumTrust Authority` + **off-the-shelf FIPS 140-3 Level 3 HSM `t-of-n` independent `ML-DSA-65` cosigning** (no dependency on uncertified custom threshold HSM firmware) | Decentralized `9-of-13` / `11-of-16` threshold `ML-DSA-65` + high-stake `QTN` slashing bonds |
| **Certificate Format** | IETF PLANTS **append-only dense Merkle Tree Certificates** (short-lived 7-day profile + ACME ARI + independent third-party mirror cosignatures) + RFC 9881 X.509 fallback | Compact Merkle inclusion proofs + pure `serverAuth` / pure `emailProtection` RFC 9881 X.509v3 profiles |

### 1.1 WebPKI Compliance Alignment (Chrome 2027 CQRP & CA/B BR)

Following Chrome's December 2026 announcement distrusting ECDSA `P-256` CA keys effective March 15, 2027 (Chrome 164+) and CA/Browser Forum maximum TLS validity reductions (`200d → 100d in March 2027 → 47d in March 2029`), `qtn-core v0.3.0` enforces:
- **Pure EKU isolation**: Dedicated `CertProfile::EndEntityTlsServer` (`id-kp-serverAuth` only) and `CertProfile::EndEntitySmime` (`id-kp-emailProtection` only), rejecting mixed EKU leaf certs.
- **Unforgeable `<= 100-day` expiry**: Leaf certificates default to **90 days** (`3,888,000` 2s blocks; CQRP short-lived profile constant = 7 days). `expires_at_height` is committed inside `CtCertRecord::leaf_hash()`, and `verify_for_chrome_cqrs` checks both `lifetime <= 100d` and `tree_head.finalized_block_height <= expires_at_height`.
- **CA/B BR §7.1 serial entropy**: 16-byte positive CSPRNG serial numbers (**126 bits** of entropy, exceeding the 64-bit floor).
- **Independent Mirror Cosignatures**: `SignedMtcTreeHead` supports `t-of-n` independent standard `ML-DSA-65` witness cosignatures matching Chrome CQRP's third-party mirroring requirement.
- **Honest SMT Proof Scaling**: In `v0.3.0`'s prototype 256-level SHA3-256 Sparse Merkle Tree (`110 B` fixed header + `32 B` per non-empty sibling):

| Active Certificates (`N`) | Expected Non-Empty Siblings | Prototype `CompressedSmtProof` Size |
| :---: | :---: | :---: |
| `2–3` (unit tests) | `1–2` | `142–174 B` |
| `1,000` | `~10` | `~429 B` |
| `1,000,000` | `~20` | **`~748 B`** |
| `10,000,000` | `~23` | **`~854 B`** |
| `100,000,000` | `~27` | **`~960 B`** |

*(Mainnet Track A migrates from the prototype uncompacted Sparse Merkle Tree to an **append-only dense IETF PLANTS Merkle tree** with landmark subtrees and persistent radix storage.)*

---

## 2. Self-Sustaining PoS-BFT Tokenomics (`QTN` + Proportional `Quota`)

### 2.1 Core Self-Sustainability Principle

Token inflation is **subsidy, not revenue**. Long-term self-sustainability requires:

$$\text{External Paid Demand (Fiat / USDC} \rightarrow \text{QTN Buyback \& Burn)} > \text{Validator / HSM / Bandwidth / Audit Opex}$$

Ordinary public DV TLS certificates are commoditized to zero price by Let's Encrypt. QuantumTrust's external revenue therefore comes from **three layered sources** plus a frictionless Web2 billing gateway:

1. **High-Frequency Machine Identity & Anti-Censorship PKI**: AI Agent credentials (`PQ-ICCSA`), multi-cloud mTLS, code signing, S/MIME, IoT, Web3 infrastructure.
2. **Universal On-Chain Post-Quantum Confidentiality (`sys::pq_vetkd`)**: Seedless Passkey vault recovery, timelock / MEV-resistant mempools, sealed-bid auctions, confidential AI weights & data marketplaces — workloads a centralized CA/KMS **cannot** credibly serve due to single-point decryption risk.
3. **CQRP Witness / Cosigning-as-a-Service**: Providing independent decentralized post-quantum MTC transparency mirroring and cosigning for external CAs.
4. **Web2 Sponsor / Relayer UX**: Standard `certbot`/`caddy` clients pay via fiat/card/USDC (or developer gas sponsorship) with **zero manual crypto UX**; sponsors settle on-chain by buying and permanently burning `QTN` (`record_fiat_sponsor_burn`).

### 2.2 Removing PoW Bleed → Service-Staked PoS-BFT

In `v0.2.1`, a PoW seal siphoned **40%** of block rewards to miners who neither ran HSMs, performed dACME domain validation, nor archived the MTC tree — creating pure structural sell pressure. `v0.3.0` removes PoW completely in favor of **Service-Staked PoS-BFT**:

- **Base Emission Schedule**: `R_base(0) = 8.0 QTN/block`, halving every `31,536,000` blocks (~2 years at 2s/block) down to a perpetual tail floor of **`1.0 QTN/block`**.
- **Fee Burn**:
  - **50%** of all paid burst fees (`F_burst`) are permanently burned (EIP-1559 anti-self-dealing).
  - **100%** of mandatory heavy-syscall floor burns (`F_floor`) are permanently burned.
  - Conservation invariant per block: `Supply(h) = Supply(h - 1) + R_base(h) - (0.5 * F_burst(h) + F_floor(h))`.
- **Distributable Pool Split** (`R_base(h) + 0.5 * F_burst(h)`):
  - **40% — L1 PoS Validators & Multi-Vantage dACME Attestors** (block finality + global multi-ASN HTTP-01/DNS-01/CAA verification).
  - **45% — L2 Threshold / HSM Signer Pool** (Root/Issuing CA signing + `PQ-vetKD` share derivation).
  - **15% — MTC-CT Archive & Independent Mirror Cosigner Pool** (state availability, proofs, cosignatures).
- **Crypto-Economic Slashing & Insurance Pool**: Equivocation, unauthorized issuance, or malicious threshold shares slash bonded `QTN`: **50% permanently burned**, **50% credited to the on-chain PKI Misissuance Insurance Pool**.

### 2.3 Sybil-Invariant Proportional Weighted `Quota` Energy

`v0.2.1`'s fixed `1 Quota / block` per `10 QTN` bond was exploitable (splitting `1,000 QTN` into `100` accounts yielded `100` free `ML-DSA-65` X.509 signatures *every 2 seconds*, driving `QTN` fee burns to zero). `v0.3.0` replaces it with a **strictly linear, resource-weighted energy pool**:

$$E_{\max}(u) = \left\lfloor \frac{B_{\text{bond}}(u)}{1\text{ QTN}} \right\rfloor \times 2 \quad \text{points per 24h epoch } (43{,}200 \text{ blocks})$$

- **1× Sybil Invariance**: Splitting `100 QTN` into `10 × 10 QTN` accounts produces `10 × 20 = 200` points — identical to a single `100 QTN` account (`200` points).
- **14-Day Unbonding Cooldown** (`604,800` blocks): Initiating unbond immediately stops energy accrual; funds remain locked for 14 days so "free" energy reflects real capital opportunity cost.
- **Weighted Cost Matrix**:

| Operation | Energy Cost (`pt`) | Burst Fee (`QTN`, 50% burn) | Mandatory Floor Burn (`QTN`, 100% burn) |
| :--- | :---: | :---: | :---: |
| Light state (`TransferQtn`, Passkey rotation, unbond) | `1` | `0.05` | `0.00` |
| MTC leaf registration (`RegisterMtcCert`) | `5` | `0.10` | `0.00` |
| Emergency revocation (`RevokeCert`) | `10` | `0.20` | `0.00` |
| `sys::pq_vetkd_derive` (`CallAppVaultDerive` / `CallTimelockDerive`) | `50` | `0.50` | **`0.05`** |
| `9-of-13` Threshold X.509 issuance (`RequestThresholdX509Cert`) | `100` | `1.00` | **`0.10`** |

*(Note: Production mainnet may further scale `E_max(u)` dynamically against a capped global epoch budget `E_global * B(u) / sum(B)` tied to actual HSM pre-signature throughput.)*

---

## 3. Cryptographic Parameters & Security Estimates (`v0.3.0`)

Estimates below use the standard core-SVP BKZ primal uSVP / SIS methodology (`0.292b` classical, `0.265b` quantum):

| Subsystem | Ring / Modulus | Dimension `N` | Secret / Error | Dealers | Classical / Quantum Security | Status & Caveats |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| **Threshold `ML-DSA-65`** (`dkg`/`stash`/`signer`) | `q = 8,380,417` (`23-bit` NTT) | `K=6, L=5` (`1280`) | Exact `U[-4, 4]` (`σ = 2.58`) | `f + 1` (`5` or `6`) | **~182b / ~165b** MLWE (FIPS 204 L3) | Full-rank `6 × 6` Pedersen blinding (`ker(B^T)={0}`); raw `w` never leaves MPC boundary. Offline mod-9 / mod-`2γ₁` DKG & truncation are ideal-functionality simulated in-process. |
| **Fast BFT Plane** (`fast_plane.rs`) | `Q_C = 2^52 - 4095` (`52-bit` NTT) | `K=L=10` (`2560`) | Exact `U[-4, 4]`, flood `2^40` | `f + 1 = 22` | **~146.6b / ~133.0b** MLWE · **~144.0b / ~130.6b** MSIS | Up from ~41b classical in v0.2.1. Includes FROST-style Round-1 commit binding & `(height, view_round, signer_set)` mask isolation. |
| **ZK-Bound `PQ-vetKD`** (`pq_vetkd.rs`) | `Q_C = 2^52 - 4095` (`52-bit` NTT) | `K_IBE = 10` (`2560`) | Master `U[-4,4]`, enc `U[-3,3]`, smudge `2^45` | `f + 1 = 5` | **~144b / ~130b** MLWE · `257-bit` tag (`128.5b` birthday) | Mandatory replica-side Fiat-Shamir ZK proof blocks chosen-`u` & linear-combination attacks. Note: ciphertext-specific KEM; reusable identity keys require Phase-2 MP12 trapdoor sampling (Amber/BCHK+, ePrint 2026/021). |
| **Passkey Auth (`cose2`)** | `COSE -7` (`ES256` P-256) + `COSE -49` (`ML-DSA-65`, **RFC 9964**) | — | OS CSPRNG | — | Real NIST P-256 (classical) + FIPS 204 L3 (PQ) | Irreversible `pq_lock` disables `COSE -7` for **ALL** state-mutating transactions once enabled. |

---

## 4. Wire Formats: CBOR (`cbor2`) & COSE (`cose2`)

- **P2P Replica TCP RPC (`src/p2p_node.rs`)**: Encoded as compact **RFC 8949 binary CBOR** (`cbor2::to_vec`) wrapped in **RFC 9052 / RFC 9964 `COSE_Sign1`** (`alg = -49` `ML-DSA-65`, `external_aad = "QTN-P2P-COSE-V3|" || rpc_nonce`). Replayed `rpc_nonce`s and unauthenticated callers are rejected.
- **Passkey Credentials & Transactions (`src/chain_kernel.rs`)**: Credentials export/import canonical **`COSE_Key`** CBOR (`kty = 2 / EC2 / P-256` for `-7`; `kty = 7 / AKP` for `-49` per RFC 9964). Every transaction signature is a verified **`COSE_Sign1`** covering the complete, length-prefixed transaction digest and `external_aad = (chain_id, sender, nonce)`.
- **MTC Tree Heads (`src/mtc_cqrp.rs`)**: Support deterministic RFC 8949 canonical CBOR (`to_cbor_bytes` / `from_cbor_bytes`) alongside JSON gateway output.

---

## 5. Honest Prototype Boundaries & Mainnet Roadmap

| Component | `v0.4.0` Prototype State | Mainnet Prerequisite |
| :--- | :--- | :--- |
| **BFT Consensus Engine** | In-process `FastConsensusPlane` (43-of-64, unified with ACME gateway & `/chain/*` RPC) | Integrate Malachite / CometBFT / Commonware with independent validator processes & gossip |
| **DKG & Nonce Truncation** | Single-process ideal-functionality mod-9 / `mpc_extract_w1_only` with automatic pool refill | Interactive distributed MPC (RSS/garbled circuits + SPDZ MACs / ZK range proofs) |
| **Transport Confidentiality** | Authenticated CBOR/`COSE_Sign1` on `127.0.0.1` | mTLS 1.3 with `X25519MLKEM768` / Noise_PQ across hosts |
| **Persistence & Tombstones** | `--data-dir` atomic canonical CBOR snapshot (`state.cbor`) + per-replica `fsync`ed WAL tombstones | Persistent KV/Merkle DB (RocksDB/MDBX) + HSM monotonic counters |
| **MTC Tree Structure** | 256-level SHA3-256 Sparse Merkle Tree + automatic rolling `SignedMtcTreeHead` (JSON & CBOR) | IETF PLANTS append-only dense Merkle tree + TLS `TrustAnchorIdentifier` wire encoding |
| **dACME Domain Validation** | Loopback & real DNS `--public-http01` (private-IP SSRF blocked) + pure-Rust RFC 1035 `dns-01` (wildcards) | Multi-ASN authoritative DNS A/AAAA, `TLS-ALPN-01`, and strict `CAA 0 issue "quantumtrust.network"` |
| **Reusable-Key IBE** | ZK-bound ciphertext-specific threshold MLWE-KEM | Full distributed MP12 Gaussian-trapdoor sampling (`Amber / BCHK+`, ePrint 2026/021) |
| **HSM Custody & Audit** | Software prototype (`fips_140_3_l3_hsm_attested = false`) | PKCS#11 / FIPS 140-3 Level 3 HSMs + independent cryptographic & WebTrust / ETSI audits |
