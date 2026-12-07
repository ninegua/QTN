# AGENTS.md — QuantumTrust Network (`qtn`)

> This codebase is yours: what it's for and how it's built are your call, and you'll keep building on it.
> **Status**: Single-host Devnet prototype (`v0.5.0`, `STORAGE_SCHEMA_VERSION = 6`). Keep prototype caveats honest in docs and code comments — never claim production HSM custody, multi-host BFT consensus, or interactive malicious-secure MPC DKG until implemented.

---

## 1. Workspace Layout

```text
qtn/
├── Cargo.toml                 # Cargo virtual workspace (resolver = "2"), shared version & deps
├── Cargo.lock                 # Unified Rust lockfile (keep committed)
├── crates/
│   ├── qtn-core/              # Core protocol lib + unified node daemon binary (`qtn-core`)
│   │   └── src/
│   │       ├── account_id.rs  # 16B unified Base64URL AccountId, derivation, vanity miner
│   │       ├── chain_kernel.rs# E-RoT PoS-BFT state machine, Passkey COSE_Sign1, Gas controller
│   │       ├── stable_codec.rs# Compact integer-keyed CBOR *Repr codecs (RFC 8949)
│   │       ├── storage.rs     # Atomic state.cbor + 0600 devnet_keys.cbor persistence
│   │       ├── acme_server.rs # 37-route HTTP gateway (ACME v2, PKI/MTC, Chain RPC, /metrics)
│   │       ├── p2p_node.rs    # 13-node CBOR + COSE_Sign1 TCP daemons, WAL tombstones, DNS-01
│   │       ├── dkg.rs / stash.rs / signer.rs / ring.rs / shamir.rs
│   │       ├── fast_plane.rs  # 43-of-64 52-bit NTT lattice BFT finality & PQ-ICCSA
│   │       ├── pq_vetkd.rs    # 9-of-13 ZK-bound threshold MLWE-KEM
│   │       ├── smt_ct.rs / mtc_cqrp.rs / x509.rs / csr.rs / pki_chain.rs / time_util.rs
│   │       ├── lib.rs         # Public module exports & unit test suite (27 tests)
│   │       └── main.rs        # Simulation exporter & `--serve` node entrypoint
│   └── qtn-cli/               # Standalone zero-runtime-dependency CLI binary (`qtn-cli`)
│       └── src/main.rs        # Uses only `qtn_core::*` public APIs
├── sdks/                      # Multi-language SDKs (rust, ts, python, go, swift, kotlin)
├── apps/                      # First-party clients (mobile/PWA operator app, explorer, wallet)
├── scripts/
│   ├── e2e_acme_client.py     # 16-stage live ACME v2 + Chain RPC + CLI + cold-restart E2E
│   └── verify_openssl.py      # External OpenSSL 4.1+ X.509v3 / AIA / CDP / CRL verifier
└── docs/                      # Bilingual specs, AccountId design, API reference & user guides
```

- Declare shared Rust versions and third-party crates in root `Cargo.toml` (`[workspace.package]` / `[workspace.dependencies]`), and inherit them via `.workspace = true` in member crates.
- Keep `crates/qtn-cli` strictly decoupled via `qtn_core` public APIs and minimal dependencies.

---

## 2. Build, Test & Verification Commands

Run commands from the repository root (`qtn/`):

```bash
# Full release test suite (always pass with 0 warnings before finishing Rust changes)
cargo test --release --workspace --all-targets

# Build both workspace binaries into ./target/release/{qtn-core,qtn-cli}
cargo build --release --workspace --bins

# 16-stage live E2E test (requires `cryptography>=50.0` with OpenSSL 4.1+)
python3 -B scripts/e2e_acme_client.py

# External X.509v3 + CRL check (only after exporting certs_out/* via `./target/release/qtn-core`)
python3 -B scripts/verify_openssl.py
```

**Operational caveats:**
- Prefer `--release` when running lattice / threshold ML-DSA-65 tests (debug builds are much slower).
- Always run Python with **`python3 -B`** to avoid leaving `__pycache__/` in the working tree.
- Do **not** run `./target/release/qtn-core` without `--serve` unless you specifically need to regenerate `certs_out/` artifacts.
- `scripts/e2e_acme_client.py` auto-resolves binaries relative to repo root (`CARGO_TARGET_DIR` respected if set) and asserts that `/acme/directory` reports the workspace version (`0.5.0`). Keep version bumps synchronized across root `Cargo.toml`, `acme_server.rs`, and `e2e_acme_client.py`.

---

## 3. Protocol & Engineering Invariants

1. **Deterministic integer consensus math**: Never use floating-point (`f32`/`f64`) inside consensus state transitions, `block_base_emission_uqtn`, `EmissionEmaState`, `GasRateState`, or reward splits. Use checked `u64` / `u128` arithmetic only (`f64` is permitted exclusively for human-readable CLI/log display).
2. **E-RoT pure-BME `Gas` model** (do not break or reintroduce removed legacy concepts):
   - No renewable `Quota` energy pool, no `F_burst`/`F_floor`, no external fiat oracle, no reverse `Gas -> QTN` redemption, and no privileged on-chain `Sponsor` role (`SponsorEabFeeBurn` is intentionally removed; fiat billing stays off-chain).
   - Every `AccountId` holds symmetric `minted_gas` (1-hop transferable via `TransferGas`) and `received_gas` (0-hop consume-only, **always spent before `minted_gas`**).
   - `BurnQtnForGas` at `total_gas() == 0` must inline-mint and consume its `1 Gas` tx fee (checked against `max_burn_uqtn`) so funded accounts cannot soft-lock.
   - Revocation (`GAS_COST_REVOCATION`) is **`0 Gas`** (prepaid at issuance) and must never be blocked.
   - Five-pool Proof-of-Service split is **`35 / 40 / 15 / 7 / 3`** (`validator / signer / archive / treasury / insurance`). `INSURANCE_POOL` overflow above `5%` of total supply is auto-burned (`insurance_overflow_burned_uqtn`) and **excluded** from `EmissionEmaState` burn recycling.
   - Dual-layer `GasRateState`: `mint_rate_uqtn >= reserve_rate_uqtn` always; both are committed into `block_state_root` (`QTN-BLOCK-STATE-ROOT-V6|`).
   - Tiered unbonding: L1/delegation = `14 days`, L2 signer (`is_l2_signer = true`) = `28 days`; never allow a shorter cooldown tx to reduce an already-longer `unbond_unlock_height`.
3. **Single source of truth & `AccountId` safety**:
   - `AcmeGatewayState` reads authoritative `credentials` and `pq_lock` directly from `QuantumTrustChain.accounts` — never duplicate keys or ratchet state in off-chain maps.
   - System reserved IDs `0..=u32::MAX` (`AccountId::is_system_reserved()`) must remain rejected as tx senders, registration targets, transfer/mint recipients, guardians, and delegation targets.
   - Once `pq_lock = true`, classical `COSE -7` (`ES256`) must remain rejected across **all** state-mutating paths. Preserve lockout guards preventing revocation of the last credential (or last `ML-DSA-65` credential under `pq_lock`).
4. **Compact CBOR & `StableCodec` (`crates/qtn-core/src/stable_codec.rs`)**:
   - Key `0` is reserved; use positive integer CBOR keys (`cbor2::Cbor`) matching between domain structs and `*Repr`.
   - With `cbor2::Cbor` on enums (`SystemPrimitivePayload`), reusing an integer key across two variants requires the **exact same Rust field name** in both variants (e.g., `shortlived` uses key `35` in both `RegisterMtcCert` and `RequestThresholdX509Cert`).
   - Encode binary fields strictly with `serde_bytes::ByteBuf` / `serde_bytes::ByteArray<N>` (never raw `Vec<u8>` or `[u8; N]`).
   - Bump `STORAGE_SCHEMA_VERSION` in `crates/qtn-core/src/storage.rs` whenever making an incompatible change to persisted CBOR schemas.
   - When adding many fields to `serde_json::json!({ ... })` in `acme_server.rs`, split nested objects into local `let *_json = json!({ ... });` bindings instead of raising `#![recursion_limit]`.
5. **Security & zero-dependency discipline**:
   - Zeroize secret keys, nonces, rejected signing slots, and loaded genesis seeds on drop (`zeroize`).
   - Preserve per-replica `fsync`ed WAL tombstones, private-IP SSRF blocking on `--public-http01`, minimal-DER CSR validation, and pure `serverAuth` EKU isolation on Track A profiles.
   - Avoid adding new external dependencies unless strictly justified.
   - Keep `stack` usage small in lattice code (heap-allocate large NTT matrices so unit tests pass under the default 2 MiB Rust thread stack).

---

## 4. Documentation

- **Keep bilingual docs synchronized** whenever modifying tokenomics, CLI subcommands, HTTP routes, or CBOR keys:
  - `README.md` & `README.zh-CN.md` (route count, unit test count, directory tree)
  - `docs/QUANTUMTRUST_BLUEPRINT.md` & `docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md`
  - `docs/USER_GUIDE.md` & `docs/USER_GUIDE.zh-CN.md`
  - `docs/API_REFERENCE.md` (endpoint table, payload examples, RFC 8610 CDDL, error codes)
  - `docs/ACCOUNT_ID_DESIGN.md` & `docs/ACCOUNT_ID_DESIGN.zh-CN.md` (if `AccountId` / `AccountState` changes)
- **Multi-language expansion**: Place new client libraries under `sdks/<lang>/` and end-user/operator applications under `apps/<app>/` with their own language-native manifests and READMEs, referencing `docs/API_REFERENCE.md` as the wire contract.
