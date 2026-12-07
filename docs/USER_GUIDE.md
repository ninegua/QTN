# QuantumTrust Network User & Developer Guide (`v0.5.0`)

**[English](USER_GUIDE.md) | [简体中文](USER_GUIDE.zh-CN.md)** · [AccountId Spec](ACCOUNT_ID_DESIGN.md) · [HTTP / CBOR / COSE API Reference](API_REFERENCE.md) · [Protocol & Crypto Blueprint](QUANTUMTRUST_BLUEPRINT.md)

> **Maturity & Safety Notice (`v0.5.0` — Devnet Prototype)**
> `qtn-core v0.5.0` delivers a complete, persistent **single-host Devnet minimum usable loop** featuring unified 16-byte `AccountId`s, ACME v2 (`ML-DSA-65` + `ES256`, `HTTP-01` + `DNS-01` wildcards, `EAB` sponsor billing), Track B `mTLS` / `PQ-ICCSA` / `PQ-vetKD`, `COSE_Sign1` Passkey transactions, and `qtn-cli`.
> **It is NOT production software — do NOT use it as a production TLS trust anchor or hold real funds.** Multi-host BFT consensus, interactive malicious-secure MPC DKG, encrypted P2P transport (mTLS / `X25519MLKEM768`), and FIPS 140-3 Level 3 HSM integration are tracked on the mainnet roadmap ([§7.3](#73-prototype-boundaries--mainnet-roadmap)).

---

## Contents

1. [5-Minute Quickstart](#1-5-minute-quickstart)
2. [Core Concepts & Self-Sustaining Economics](#2-core-concepts--self-sustaining-economics)
3. [Running a Node & HTTPS Reverse Proxy](#3-running-a-node--https-reverse-proxy)
4. [ACME v2 Certificate Automation](#4-acme-v2-certificate-automation)
5. [Track B Developer Workflows (Agents, mTLS, MTC, PQ-vetKD)](#5-track-b-developer-workflows-agents-mtls-mtc-pq-vetkd)
6. [`qtn-cli` & Passkey Account Reference](#6-qtn-cli--passkey-account-reference)
7. [Persistence, Monitoring & Prototype Boundaries](#7-persistence-monitoring--prototype-boundaries)

---

## 1. 5-Minute Quickstart

### 1.1 Prerequisites

- **Rust toolchain**: `rustc` / `cargo` (edition 2021; verified on `rustc 1.99.1`)
- **Python verification (optional)**: Python 3.10+ with `cryptography>=50.0` (bundling **OpenSSL 4.1+** with native `ML-DSA-65`)

### 1.2 Build & Verify

```bash
git clone https://github.com/quantumtrust-network/qtn.git
cd qtn

# 1. Run all 27 cryptography, tokenomics, DNS-01, and persistence unit tests
cargo test --release --workspace

# 2. Build both binaries: `qtn-core` (node) and `qtn-cli` (user CLI)
cargo build --release --workspace --bins

# 3. (Optional) Run local PoS-BFT simulation and export certs_out/*
./target/release/qtn-core

# 4. (Optional) Run external OpenSSL 4.1+ validator & 16-stage live E2E suite
pip install "cryptography>=50.0"
python3 -B scripts/verify_openssl.py
python3 -B scripts/e2e_acme_client.py
```

Outputs:
- `./target/release/qtn-core` — Unified node (PoS-BFT kernel + ACME v2 gateway + Chain RPC + 13-node `COSE_Sign1` CBOR P2P cluster)
- `./target/release/qtn-cli` — Zero-dependency CLI (keygen, faucet, staking, transfers, ICCSA, offline MTC/X.509 verification, `PQ-vetKD`)

### 1.3 Run a Persistent Local Devnet

Terminal 1 — start the node with `--data-dir`:

```bash
./target/release/qtn-core --serve \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-qtn-devnet
```

Terminal 2 — generate post-quantum keys, fund from devnet faucet, bond stake, and transfer `QTN` using compact binary CBOR:

```bash
./target/release/qtn-cli keygen --alg mldsa65 --out ./alice.json
./target/release/qtn-cli keygen --alg mldsa65 --out ./bob.json

./target/release/qtn-cli faucet --key ./alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli faucet --key ./bob.json   --liquid 1  --bond 10 --pq-lock

# Permanently burn QTN to mint 200 1-hop minted_gas (works even at 0 Gas balance!)
./target/release/qtn-cli tx burn-gas --key ./alice.json --gas 200 --cbor

# Bond 10 more QTN (secures PoS consensus & R_base rewards; does not mint free Gas)
./target/release/qtn-cli tx bond --key ./alice.json --amount 10 --cbor

# Send 5 QTN encoded in RFC 8949 canonical CBOR with RFC 9052 COSE_Sign1 (-49)
BOB_ID=$(python3 -c 'import json; print(json.load(open("bob.json"))["account_id"])')
./target/release/qtn-cli tx transfer --key ./alice.json --to "$BOB_ID" --amount 5 --cbor

./target/release/qtn-cli account --key ./alice.json
./target/release/qtn-cli status
```

Press `Ctrl+C` and restart `qtn-core --serve` with the same `--data-dir ./my-qtn-devnet`: the exact same Root/Issuing CA, balances, ACME accounts, issued certificates, CRL, rolling MTC window, and per-replica WAL tombstones are restored cleanly.

---

## 2. Core Concepts & Self-Sustaining Economics

### 2.1 Dual-Root Architecture

| Track | Target Relying Parties | Typical Profiles | Requires Browser Root Store? |
| :--- | :--- | :--- | :---: |
| **Track A (Public WebPKI Root)** | Public browsers (Chrome 2027 CQRP, Mozilla, Safari) | `tls-server` (90d, pure `serverAuth`), `shortlived` (7d, pure `serverAuth`) | Yes (CCADB review) |
| **Track B (Sovereign Native Root)** | **Ready immediately**: AI Agents (`PQ-ICCSA`), zero-trust mTLS (SPIFFE), `dMsg`, IoT, Web3 RPCs | `tls-client` (pure `clientAuth`), `mtls` (dual EKU + `uri` SAN), `PQ-ICCSA` | No (offline MTC / SDK verification) |

### 2.2 E-RoT PoS-BFT & Dual-Layer Pure-BME `Gas`

QuantumTrust removes PoW electricity bleed in favor of the **E-RoT (Equilibrium Root-of-Trust) Service-Staked PoS-BFT + Pure-BME `Gas`** model (mainnet reference genesis supply `100M QTN`; full schedule in [Blueprint §2](QUANTUMTRUST_BLUEPRINT.md)):
- **Smooth exponential emission & 30d EMA burn recycling (no hard cap)**: Replaces cliff halvings with deterministic 30-day integer exponential decay from `1.50 QTN/block` ($T_{1/2} \approx 2.5$ yr) down to a perpetual **`0.25 QTN/block`** (`3.942M QTN/yr`) tail floor, plus **`α = 25%` × 30-day EMA daily `Gas`-mint burn recycling** (**75% permanently net-burned** — strictly anti-self-dealing). Long-run supply is dynamically bounded by "burn vs low tail".
- **Five-pool Proof-of-Service split** (distributing `R_base(h) + burn_recycled(h)`, zero direct fee splits):
  - `35%` → L1 PoS validators & multi-vantage dACME attestors
  - `40%` → L2 `9-of-13` threshold / HSM signer & `PQ-vetKD` pool
  - `15%` → MTC-CT archive & independent mirror cosigner pool
  - `7%` → Compliance & Audit Treasury (`TREASURY_POOL`, `10%` hard cap, for Track A WebTrust/ETSI audits & HSMs)
  - `3%` → PKI Misissuance Insurance Pool (`INSURANCE_POOL`, capped at **`5%` of total supply**; **excess is auto-burned** and excluded from EMA recycling)
- **Risk-symmetric tiered staking & slashing (no veToken bribery)**: Bonded/delegated stake secures consensus & five-pool rewards — it does **not** mint free `Gas`. Unbonding takes **14 days (`604,800` blocks)** for L1 validators/delegators and **28 days (`1,209,600` blocks)** for L2 threshold-HSM signers (`is_l2_signer = true`). Slashing permanently burns `50%` and routes `50%` to `INSURANCE_POOL`.

Every operation consumes **prepaid, non-redeemable, one-hop `Gas`** anchored to **signing capacity** (zero external fiat oracle, zero privileged `Sponsor` role):
- **Protocol-level fiat decoupling & one-hop transfer (`minted_gas` + `received_gas`)**: Users may buy `QTN` with USDC on exchanges and self-mint, or pay any off-chain Web2 Sponsor in fiat. `tx burn-gas` (`BurnQtnForGas`) **100% permanently burns `QTN`** into `recipient.minted_gas` (no reverse `Gas → QTN` redemption). `tx transfer-gas` (`TransferGas`) transfers `minted_gas` **once** into `to.received_gas` (consume-only, non-retransferable — blocking DEX/CEX pools while supporting voluntary refunds back to a Sponsor and account migration). All operations spend **`received_gas` before `minted_gas`**. Calling `burn-gas` at `0 Gas` automatically mints and consumes the `1 Gas` tx fee inline so accounts never soft-lock.
- **Dual-layer dynamic rate controller**:
  - **Lower floor `r_reserve`**: Active validators (`effective_stake > 0`) submit Passkey-signed `SetReserveGasRateVote` (`tx set-reserve-rate`) on-chain votes. The **BFT stake-weighted 50% median** updates once per 24h epoch (`43,200` blocks) clamped **`±12.5%`** (genesis `0.01 QTN/Gas`), preventing cold-start floor collapse. **Mobile operator app ready**: operators inspect `/chain/status` and `/chain/reserve-votes` and tune `r_reserve` with FaceID/TouchID — zero SSH, zero daemon restart.
  - **Upper Stock-Flow dual-pressure**: Every `1,800` blocks (~1h), `mint_rate_uqtn` (bounds `[0.0001, 10.0] QTN/Gas`, floored at `r_reserve`) adjusts by up to **`±12.5%`** against `target_gas_per_window` (`10,000 Gas/h`, **`2×` mint cap = `20,000 Gas`**) using $D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$ (`> 24×` unspent `Gas` freezes downward decay and adds positive stock pressure to defeat silent hoarding).

| Operation | `Gas` Cost | Genesis Rate Ref (`0.01 QTN/Gas`) |
| :--- | :---: | :---: |
| Light state (transfer, `burn-gas`, `transfer-gas`, `set-reserve-rate`, bond, delegate, key rotate/revoke, register account, guardian) | **`1`** | `0.01 QTN` |
| MTC 7-day short-lived registration (`shortlived: true`) | **`2`** | `0.02 QTN` |
| MTC 90-day / `PQ-ICCSA` register or rotate | **`5`** | `0.05 QTN` |
| **Certificate / ACME / `PQ-ICCSA` revocation *(prepaid at issuance — never blocked)*** | **`0`** | `0.00 QTN` |
| `PQ-vetKD` threshold key derivation | **`50`** | `0.50 QTN` |
| `9-of-13` threshold X.509 7-day short-lived (`shortlived` profile) | **`80`** | `0.80 QTN` |
| `9-of-13` threshold X.509 90-day (`tls-server` / `tls-client` / `mtls`) | **`120`** | `1.20 QTN` |

- **Zero-Token Web2 UX (EAB Sponsor)**: Attach RFC 8555 `externalAccountBinding` (`HS256`) on `/acme/new-account` so a Sponsor account pays `Gas` (or burns `QTN` on demand, `100%` permanently destroyed) on the user's behalf.

### 2.3 Irreversible Quantum Ratchet (`pq_lock`) & Lockout Guards

- Accounts may onboard with legacy **`ES256` (NIST P-256, `COSE -7`)**.
- Once an **`ML-DSA-65` (`COSE -49`, RFC 9964)** key is added and `pq_lock = true` is set, `ES256` is **permanently blocked from all state-mutating operations**.
- **Lockout guards (`v0.5.0`)**: `RevokePasskey` forbids removing the account's last credential or its last `ML-DSA-65` credential while `pq_lock` is active. Add a backup post-quantum key and set a recovery guardian (`tx set-guardian`) before enabling `pq_lock`.

---

## 3. Running a Node & HTTPS Reverse Proxy

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--bind <IP:PORT>` | `127.0.0.1:18880` | HTTP listen address |
| `--public-url <URL>` | `http://<bind>` | External base URL behind TLS proxy (used for JWS `url` verification & X.509 AIA/CDP) |
| `--http01-port <PORT>` | `18881` | Loopback `http-01` test port |
| `--public-http01` | off | Resolve real public DNS port 80 and **block private/loopback/CGNAT/IPv4-mapped IPv6 IPs** |
| `--dns-resolver <IP:PORT>` | off | Enable RFC 8555 `dns-01` UDP TXT queries (e.g. `1.1.1.1:53`), enabling `*.example.com` wildcards |
| `--data-dir <PATH>` | in-memory | Enable atomic CBOR persistence (`state.cbor`, `devnet_keys.cbor`, `wal/replica-*.wal`) |
| `--strict-billing` | off | Disable devnet ACME welcome grant (require funded account or `EAB` sponsor) |
| `--no-faucet` | off | Disable `POST /chain/faucet` |
| `--sponsor-eab <KID:SECRET>` | built-in `devnet-sponsor-1` | Register extra HS256 Sponsor EAB credentials (repeatable) |

> Built-in devnet demo sponsor: `kid = devnet-sponsor-1`, `secret = qtn-devnet-sponsor-hmac-secret-v4` (`10,000 QTN`). Always use custom secrets and `--no-faucet` on shared testnets.

**HTTPS reverse proxy example (Caddy)** — required by RFC 8555 for external ACME clients:

```bash
./target/release/qtn-core --serve \
  --bind 127.0.0.1:18880 \
  --public-url https://acme.example.org \
  --public-http01 \
  --dns-resolver 1.1.1.1:53 \
  --data-dir /var/lib/qtn-devnet \
  --strict-billing --no-faucet
```

```caddyfile
acme.example.org {
    reverse_proxy 127.0.0.1:18880
}
```

---

## 4. ACME v2 Certificate Automation

### 4.1 Algorithms, Challenges & Extensions

- **Account JWS**: **`ML-DSA-65`** (RFC 9964 `kty: AKP`) **and standard `ES256`** (NIST P-256 `kty: EC`) for Certbot / Caddy / Lego onboarding. Upgrade `ES256 → ML-DSA-65` anytime via **`POST /acme/key-change`** (add `"pqLock": true` in the inner payload to lock out classical keys).
- **CSR Public Key**: `ML-DSA-65` (RFC 9881 OID `2.16.840.1.101.3.4.3.18`, absent parameters) — generate with OpenSSL 4.1+ / `cryptography>=50.0`.
- **Challenges**: `http-01` and `dns-01` (wildcards `*.example.com` expose `dns-01` exclusively). Requires **overlapping `≥ 9-of-13` signed validator quorum across all SANs**.
- **Pre-signature pool**: Automatically replenished when `< 2` bundles remain (no stalling after 15 certs).
- **X.509v3 extensions**: 126-bit random serial (CA/B BR §7.1), dynamic real UTC timestamps (backdated 5 min for clock skew), strict EKU isolation, **CDP** (`<base>/pki/crl.pem`), **AIA `caIssuers`** (`<base>/pki/ica.pem`), and embedded SMT-CT proof (`1.3.6.1.4.1.56555.1.1`). Unverified `O`/`C` fields are stripped; unverified email SANs are rejected.

### 4.2 Certificate Profiles (`profile` field on `POST /acme/new-order`)

| `profile` | Validity | EKU | Allows `uri` SANs | Intended Track |
| :--- | :---: | :--- | :---: | :--- |
| `tls-server` *(default)* | 90 days | pure `serverAuth` | No | Track A / B HTTPS server |
| `shortlived` | 7 days | pure `serverAuth` | No | Track A Chrome CQRP short-lived |
| `tls-client` | 90 days | pure `clientAuth` | **Yes** | Track B client / Agent auth |
| `mtls` | 90 days | `serverAuth` + `clientAuth` | **Yes** | Track B sovereign mutual TLS (SPIFFE) |

### 4.3 Dynamic RFC 9773 ARI & Verification

- Query `GET /acme/renewal-info/{qtnAriCertId}` (or serial hex). Active certs return a window centered at 2/3 lifetime with `Retry-After: 21600`. **Once revoked, the window shifts immediately to `[now, now + 1h]`.**
- See [`scripts/e2e_acme_client.py`](../scripts/e2e_acme_client.py) for a complete end-to-end client covering `ML-DSA-65`, `ES256`, `EAB`, `DNS-01` wildcards, `keyChange`, `mtls`, ARI, and revocation.

```bash
./target/release/qtn-cli verify cert --cert certs_out/leaf_dmsg.pem --issuer certs_out/ica_apac.pem
python3 -B scripts/verify_openssl.py
```

---

## 5. Track B Developer Workflows (Agents, mTLS, MTC, PQ-vetKD)

### 5.1 AI Agent `PQ-ICCSA` Credentials

Reserved `dns:` URIs require dACME domain validation; non-`dns:` URIs (`agent://`, `spiffe://`, `did:qtn:`) support instant `43-of-64` consensus certification:

```bash
./target/release/qtn-cli iccsa register --key ./alice.json --uri "agent://planner.dmsg.net/v1" --spki-hash "$(printf '11%.0s' {1..32})"
./target/release/qtn-cli iccsa get      --uri "agent://planner.dmsg.net/v1"
./target/release/qtn-cli iccsa rotate   --key ./alice.json --uri "agent://planner.dmsg.net/v1" --spki-hash "$(printf '22%.0s' {1..32})"
./target/release/qtn-cli iccsa revoke   --key ./alice.json --uri "agent://planner.dmsg.net/v1" --reason 1
```

### 5.2 Rolling MTC Tree Head & Offline CBOR Verification

```bash
./target/release/qtn-cli mtc tree-head --out ./tree_head.json
./target/release/qtn-cli mtc bundle --serial <SERIAL_HEX> --cbor --out ./bundle.cbor
./target/release/qtn-cli verify mtc --tree-head ./tree_head.json --bundle ./bundle.cbor --min-cosigs 2
```

### 5.3 ZK-Bound `PQ-vetKD` Encryption & Threshold Decryption

Every ciphertext carries a Fiat-Shamir short-MLWE ZK proof verified independently by each replica **before** computing any partial share (gateway holds zero shares; shares are blinded under an ephemeral client transport key `tpk`):

```bash
./target/release/qtn-cli vetkd encrypt --key ./alice.json --suffix "vault-2026" --message "top-secret" --out ./vault.ct.json
./target/release/qtn-cli vetkd derive  --key ./alice.json --ct ./vault.ct.json
```

---

## 6. `qtn-cli` & Passkey Account Reference

Global option: `--url <URL>` (default `http://127.0.0.1:18880`). Generated key files receive Unix mode `0600` and embed canonical RFC 9052 / RFC 9964 `COSE_Key` CBOR.

- **Keys & Inspection**: `keygen`, `vanity`, `status`, `reserve-votes`, `faucet`, `account`, `blocks`, `audit-smt`
- **Signed `COSE_Sign1` Transactions** (`qtn-cli tx <subcmd> --key <file> [--cbor]`):
  - `burn-gas --gas <UNITS> [--to <22-b64url>] [--max-qtn <QTN>] [--slippage-bps 1250]`
  - `transfer-gas --to <22-b64url> --gas <UNITS>`
  - `set-reserve-rate --rate <QTN>` *(validator Passkey vote on next 24h epoch `r_reserve` floor; mobile-app friendly, zero SSH/restart)*
  - `transfer --to <22-b64url> --amount <QTN>`
  - `bond --amount <QTN>` / `unbond --amount <QTN>` *(14d L1 / 28d L2 signer)* / `claim`
  - `delegate --validator <22-b64url> --amount <QTN>` / `undelegate --validator <22-b64url> --amount <QTN>`
  - `add-key --new-key <file> [--enable-pq-lock]` / `revoke-key --cred-id <id>`
  - `set-guardian --guardian <22-b64url|none>`
  - `register-account --new-key <file> [--bond <QTN>] [--liquid <QTN>] [--pq-lock]`
- **PKI & Confidential Primitives**: `iccsa`, `mtc`, `vetkd`, `verify`

Run `./target/release/qtn-cli --help` for full option details.

---

## 7. Persistence, Monitoring & Prototype Boundaries

### 7.1 `--data-dir` Layout

```text
<data-dir>/
├── devnet_keys.cbor      # mode 0600; single-host Devnet 32B genesis seed (NOT for production!)
├── state.cbor            # atomic (.tmp + fsync + rename) RFC 8949 canonical CBOR snapshot
└── wal/replica-1..13.wal # per-replica fsynced append-only nonce/session tombstone logs
```

On restart, SMT-CT integrity is verified by deterministically rebuilding the 256-level tree and checking its root hash against `expected_root`. Consumed `bundle_id` (`B:...`) and `vetkd_session_id` (`V:...`) entries loaded from WAL can never be overwritten or reused.

### 7.2 Prometheus Metrics (`GET /metrics`)

Exports `qtn_block_height`, `qtn_mtc_window_id`, `qtn_active_certificates`, `qtn_revoked_certificates`, `qtn_presig_bundles_available`, `qtn_presig_refills_total`, `qtn_total_supply_uqtn`, `qtn_cumulative_burned_uqtn`, `qtn_gas_mint_rate_uqtn`, `qtn_gas_reserve_rate_uqtn`, `qtn_base_block_reward_uqtn`, `qtn_burn_recycled_per_block_uqtn`, `qtn_ema_daily_burned_uqtn`, `qtn_gas_supply_total`, `qtn_gas_minted_total`, `qtn_gas_consumed_total`, `qtn_active_stake_uqtn`, `qtn_accounts_total`, `qtn_http_requests_total`, `qtn_certs_issued_total`, `qtn_certs_revoked_total`, and `qtn_vetkd_derived_total`.

### 7.3 Prototype Boundaries & Mainnet Roadmap

1. **Multi-host consensus & P2P**: Integrate an external BFT engine (Malachite / CometBFT) and deploy replicas on isolated hosts.
2. **Interactive malicious-secure MPC DKG / nonce preprocessing**: Replace single-host ideal-functionality mod-9 / mod-`2γ₁` & `HighBits(A*y)` sampling.
3. **Encrypted P2P transport**: Wrap CBOR/`COSE_Sign1` RPC inside mTLS / `X25519MLKEM768`.
4. **Track A HSM & WebPKI**: Integrate PKCS#11 / KMIP FIPS 140-3 Level 3 HSMs, multi-ASN DNS `CAA` validation, `TLS-ALPN-01`, IETF PLANTS append-only dense Merkle trees, and WebTrust / ETSI audits.
5. **Programmable `PQ-vetKD` & MP12 trapdoor IBE**: Add programmable policy modules and Phase-2 reusable identity private keys (Amber/BCHK+, `ePrint 2026/021`).
6. **WebAuthn & Guardian recovery**: Add `authenticatorData || SHA256(clientDataJSON)` verifier wrapper, timelocked guardian recovery tx, and standalone Rust / TS / Python light-client SDKs.
