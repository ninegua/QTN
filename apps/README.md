# QuantumTrust Network Client Applications (`apps/`)

This directory hosts first-party end-user and validator operator applications built on top of the QuantumTrust HTTP / CBOR / `COSE_Sign1` APIs (`docs/API_REFERENCE.md`).

## Planned Layout

- `apps/operator/` — Mobile / PWA **Validator Operator App** for monitoring node & cluster health (`GET /chain/status`, `GET /pki/status`, `GET /chain/reserve-votes`) and signing on-chain `SetReserveGasRateVote` (`r_reserve`) adjustments with zero SSH or daemon restarts. Today these votes are signed with a `qtn-cli` key file (`tx set-reserve-rate`); signing with a platform Passkey (Face ID / Touch ID via WebAuthn) needs the planned WebAuthn wrapper and a chain-side `authenticatorData || SHA256(clientDataJSON)` verification path (see [`docs/USER_GUIDE.md` §6](../docs/USER_GUIDE.md#6-qtn-cli--passkey-account-reference)).
- `apps/explorer/` — Public PoS-BFT block, E-RoT `Gas` rate, five-pool emission, and SMT-CT / MTC transparency explorer.
- `apps/wallet/` — Passkey-native `QTN` & one-hop `Gas` account management app.
