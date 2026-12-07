# QuantumTrust Network Client Applications (`apps/`)

This directory hosts first-party end-user and validator operator applications built on top of the QuantumTrust HTTP / CBOR / `COSE_Sign1` APIs (`docs/API_REFERENCE.md`).

## Planned Layout

- `apps/operator/` — Mobile / PWA **Validator Operator App** for monitoring node & cluster health (`GET /chain/status`, `GET /pki/status`, `GET /chain/reserve-votes`) and signing on-chain `SetReserveGasRateVote` (`r_reserve`) adjustments via Passkey (FaceID / TouchID) with zero SSH or daemon restarts.
- `apps/explorer/` — Public PoS-BFT block, E-RoT `Gas` rate, five-pool emission, and SMT-CT / MTC transparency explorer.
- `apps/wallet/` — Passkey-native `QTN` & one-hop `Gas` account management app.
