# QuantumTrust Network Client Applications (`apps/`)

This directory hosts first-party end-user and validator operator applications built on top of the QuantumTrust HTTP / CBOR / `COSE_Sign1` APIs (`docs/API_REFERENCE.md`).

## Current & Planned Layout

- `apps/web/` — Zero-dependency bilingual (**EN / 简体中文**) static landing page for `https://quantumtrust.network` (implemented in the **HSM Monolith × Quorum `Q`** brand style; includes interactive `11-of-16` Quorum lattice, RFC 8659 DNS `CAA` builder, Track A/B tabs, `pq_lock` ratchet, and pure-integer E-RoT BME simulator).
- `apps/operator/` *(planned)* — Mobile / PWA **Validator Operator App** for monitoring node & cluster health (`GET /chain/status`, `GET /pki/status`, `GET /chain/reserve-votes`) and signing on-chain `SetReserveGasRateVote` (`r_reserve`) adjustments with zero SSH or daemon restarts. Today these votes are signed with a `qtn-cli` key file (`tx set-reserve-rate`); signing with a platform Passkey (Face ID / Touch ID via WebAuthn) needs the planned WebAuthn wrapper and a chain-side `authenticatorData || SHA256(clientDataJSON)` verification path (see [`docs/USER_GUIDE.md` §6](../docs/USER_GUIDE.md#6-qtn-cli--passkey-account-reference)).
- `apps/explorer/` *(planned)* — Public PoS-BFT block, E-RoT `Gas` rate, five-pool emission, and SMT-CT / MTC transparency explorer.
- `apps/wallet/` *(planned)* — Passkey-native `QTN` & one-hop `Gas` account management app.
