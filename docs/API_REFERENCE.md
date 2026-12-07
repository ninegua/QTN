# QuantumTrust Network API & Wire Format Reference (`v0.5.0`)

[User Guide (EN)](USER_GUIDE.md) · [用户指南 (中文)](USER_GUIDE.zh-CN.md) · [Protocol Blueprint](QUANTUMTRUST_BLUEPRINT.md) · [Unified AccountId Spec](ACCOUNT_ID_DESIGN.md)

Default base URL: `http://127.0.0.1:18880` (override externally with `--public-url`).
HTTP limits: max body **`2 MiB`** (`413 Payload Too Large`), max **64** headers, max **8 KiB** header line, **10 s** I/O timeouts, **128** concurrent connections, **`10,000`** active FIFO `Replay-Nonce`s.

---

## 1. Endpoint Summary (37 Routes)

### 1.1 RFC 8555 ACME v2 & RFC 9773 ARI (14 Routes)

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/acme/directory` | Public | Directory discovery (`newNonce`, `newAccount`, `newOrder`, `revokeCert`, `keyChange`, `renewalInfo`, `meta.profiles`, `meta.supportedAccountJwsAlgs`) |
| `HEAD` / `GET` | `/acme/new-nonce` | Public | Returns fresh anti-replay `Replay-Nonce` header (`200` for HEAD, `204` for GET) |
| `GET` | `/acme/renewal-info/{certID}` | Public | Dynamic RFC 9773 ARI (`b64url(AKI).b64url(serial)` or serial hex); includes `Retry-After: 21600`. Shifts immediately to `[now, now+1h]` when revoked |
| `POST` | `/acme/new-account` | JWS (`jwk`) | Create or fetch unified account (`ML-DSA-65` or `ES256`). Optional `accountNonce` (base-10 `u128` string, default `"0"`) & `accountId` assertion for vanity IDs; optional `externalAccountBinding` (`HS256`) for Web2 Sponsor billing. `Location: .../acme/acct/{22-b64url}` |
| `POST` | `/acme/key-change` | JWS (`kid`) + inner JWS (`jwk`) | Rotate account key (`ES256 → ML-DSA-65` supported). Optional inner `"pqLock": true` enables irreversible quantum ratchet; optional `"revokeOldChainKey": true` also removes previous credential from on-chain `AccountState` |
| `POST` | `/acme/acct/{id}` | JWS (`kid`) | Fetch account state (`{id}` is the 22-char canonical Base64URL `AccountId`), update `contact`, or set `"status": "deactivated"` (ACME-only; does not freeze on-chain `QTN`) |
| `POST` | `/acme/acct/{id}/orders` | JWS (`kid`) | List order URLs owned by `{id}` |
| `POST` | `/acme/new-order` | JWS (`kid`) | Create order with `identifiers` (`dns`, plus `uri` on `tls-client`/`mtls`) and optional `profile` (`tls-server`, `shortlived`, `tls-client`, `mtls`) |
| `POST` | `/acme/authz/{id}` | JWS (`kid`, POST-as-GET) | Fetch authorization status and challenges (`http-01` + `dns-01`; wildcards `*.domain` expose `dns-01` only) |
| `POST` | `/acme/chall/{id}` | JWS (`kid`) | Trigger 13-node dACME validation (`http-01` or `dns-01`). In loopback devnet mode optional `{"http01Port": <configured_port>}` is accepted; arbitrary ports return `403` |
| `POST` | `/acme/finalize/{id}` | JWS (`kid`) | Submit `{"csr": "<b64url DER ML-DSA-65 CSR>"}`. Settles pure-BME **`120 Gas`** (`80 Gas` for `shortlived` 7d profile; prepaid or Sponsor on-demand `QTN -> Gas` burn), auto-replenishes pre-sig pool, threshold-signs, rolls MTC head |
| `POST` | `/acme/order/{id}` | JWS (`kid`, POST-as-GET) | Fetch order status (owner-only; cross-account returns `403`) |
| `POST` | `/acme/cert/{id}` | JWS (`kid`, POST-as-GET) | Download 3-cert `application/pem-certificate-chain` (leaf + ICA + root; owner-only) |
| `POST` | `/acme/revoke-cert` | JWS (`kid` or cert `jwk`) | Revoke certificate `{"certificate": "<b64url DER>", "reason": 0..10}` (**`0 Gas`**, prepaid at issuance). Verifies Issuing CA `ML-DSA-65` sig + ownership, rebuilds CRL, flips ARI, rolls MTC head |

### 1.2 Public PKI, Rolling MTC & Track B Primitives (13 Routes)

| Method | Path | Auth | Content-Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/pki/mtc/tree-head` | Public | JSON or `application/cbor` (`?format=cbor` / `Accept`) | Latest rolling `SignedMtcTreeHead` + `rootPublicKeyHex` + `mirrorWitnessPublicKeysHex` |
| `GET` | `/pki/mtc/bundle/{serial_hex}` | Public | JSON or `application/cbor` | Fresh `MtcTlsHandshakeBundle` aligned with current `SignedMtcTreeHead` |
| `GET` | `/pki/root.pem` | Public | `application/x-pem-file` | Root CA X.509v3 PEM (`ML-DSA-65`) |
| `GET` | `/pki/ica.pem` | Public | `application/x-pem-file` | Issuing CA X.509v3 PEM (AIA `caIssuers` target) |
| `GET` | `/pki/crl.pem` | Public | `application/pkix-crl` | Latest threshold-signed X.509v2 CRL PEM (CDP target) |
| `GET` | `/pki/consensus-pk` | Public | `application/json` | `43-of-64` 52-bit NTT consensus public key (`ConsensusPublicKey`) |
| `GET` | `/pki/vetkd/mpk` | Public | `application/json` | `9-of-13` ZK-bound `PQ-vetKD` master public key (`PqVetKdMasterPublicKey`) |
| `GET` | `/pki/iccsa/credential/{hex_uri}` | Public | `application/json` | Fetch `PqIccsaCredential` (`hex_uri = hex(utf8(identity_uri))`) |
| `GET` | `/pki/status` | Public | `application/json` | Cluster health, 13 P2P node states, WAL status, bundle queue depth, MTC window |
| `POST` | `/pki/iccsa/register` | JWS (`kid`) | `application/jose+json` | Register Track B `identity_uri` (rejects reserved `dns:` prefix; `5 Gas`) |
| `POST` | `/pki/iccsa/rotate` | JWS (`kid`) | `application/jose+json` | Rotate `spki_sha256_hex` for an owned `identity_uri` (`5 Gas`) |
| `POST` | `/pki/iccsa/revoke` | JWS (`kid`) | `application/jose+json` | Revoke an owned `identity_uri` (**`0 Gas`**, prepaid at registration; rolls MTC head) |
| `POST` | `/pki/vetkd/derive` | JWS (`kid`) | `application/jose+json` | Pre-verifies ZK proof, collects `9-of-13` transport-blinded shares (`50 Gas`). Scope forced to `"sys:vetkd::acme-gateway"`, identity forced to `"{account_id}:{identity_suffix}"` |

### 1.3 Sovereign PoS-BFT Chain Ledger RPC & Metrics (10 Routes)

| Method | Path | Auth | Content-Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/chain/status` | Public | `application/json` | `chainId`, `height`, `smtCtRootHex`, `totalSupplyUqtn`, `cumulativeBurnedUqtn`, `cumulativeSlashedUqtn`, `totalActiveStakeUqtn`, `gas` (`mintRateUqtn`, `nextBlockMintRateUqtn`, `projectedNextWindowRateUqtn`, `reserveRateUqtn`, `currentVoteMedianUqtn`, `projectedNextReserveRateUqtn`, `reserveEpoch`, `nextReserveEpochHeight`, `reserveVoteCount`, `overhangPressureGas`, window capacity metrics, `totalGasSupply`, fixed `costs`), `emission` (smooth exponential base reward, `burnRecycledPerBlockUqtn`, 30d EMA burns, `poolSharesBps`, `treasuryMaxBps`, `insuranceCapBps`), 5 reward `pools` (incl. `insurancePoolCapUqtn`), config |
| `GET` | `/chain/reserve-votes` | Public | `application/json` | Mobile operator app endpoint: active `reserveRateUqtn`, `reserveEpoch`, `nextReserveEpochHeight`, `currentVoteMedianUqtn`, `projectedNextReserveRateUqtn`, `minMintRateUqtn`, `maxMintRateUqtn`, `voteCount`, and `votes: [{ validator, voteUqtn, effectiveStakeUqtn }]` |
| `GET` | `/chain/account/{22-b64url}` | Public | `application/json` | Account balances (`accountId`, `isSystemReserved`, `systemId`), `liquidUqtn`, `lockedBondUqtn`, `delegatedUqtn`, `unbondingUqtn`, `mintedGas`, `receivedGas`, `totalGas`, `txNonce`, `pqLock`, `isL2Signer`, `guardianAccount`, `reserveRateVoteUqtn`, credentials (with `coseKeyCborHex`), delegations (`validator`, `amountUqtn`) |
| `GET` | `/chain/blocks?from=H&limit=N` | Public | `application/json` | Paginated `FinalizedBlockSummary` list (`limit <= 200`) |
| `GET` | `/chain/block/{height}` | Public | `application/json` | Single `FinalizedBlockSummary` |
| `GET` | `/chain/receipt/{call_id}` | Public | `application/json` | Async post-finality threshold syscall receipt (`VetKdDerived` / `X509CertificateIssued`) |
| `GET` | `/chain/audit/smt` | Public | `application/json` | Full SMT-CT leaf audit listing (status, expiry heights, historical `revocationDateUtc`) |
| `POST` | `/chain/faucet` | Devnet flag | `application/json` | Disabled by `--no-faucet`. Creates or tops up a Passkey account with `add_bond_uqtn` / `add_liquid_uqtn` / optional `add_gas` |
| `POST` | `/chain/tx` | `COSE_Sign1` | `application/cbor` **or** `application/json` | Atomically executes a `SignedPasskeyTx`, seals a PoS-BFT block, rolls MTC head on SMT change, persists `state.cbor`. Responds in CBOR if `?format=cbor` or `Accept: application/cbor` |
| `GET` | `/metrics` | Public | `text/plain; version=0.0.4` | Prometheus metrics exposition |

---

## 2. Authentication Formats

### 2.1 ACME JWS (`application/jose+json`)

Flattened JSON Serialization:
```json
{
  "protected": "<base64url JSON>",
  "payload": "<base64url JSON or empty string for POST-as-GET>",
  "signature": "<base64url raw signature>"
}
```
Supported `protected.alg` values:
- **`"ML-DSA-65"`** (IETF **RFC 9964**): `3,309`-byte raw FIPS 204 signature (`ctx = b""`); JWK: `{"kty":"AKP","alg":"ML-DSA-65","pub":"<b64url 1952 B>"}`.
- **`"ES256"`** (RFC 7518): `64`-byte raw IEEE P1363 `(r || s)` NIST P-256 ECDSA signature; JWK: `{"kty":"EC","crv":"P-256","x":"<b64url 32 B>","y":"<b64url 32 B>"}`.

### 2.2 RFC 8555 §7.3.4 External Account Binding (`HS256`)

Inside `POST /acme/new-account` payload:
```json
{
  "termsOfServiceAgreed": true,
  "externalAccountBinding": {
    "protected": "<b64url {\"alg\":\"HS256\",\"kid\":\"<sponsor_kid>\",\"url\":\"<base>/acme/new-account\"}>",
    "payload": "<b64url outer account JWK JSON>",
    "signature": "<b64url HMAC-SHA256(secret, protected + '.' + payload)>"
  }
}
```

### 2.3 On-Chain Passkey `COSE_Sign1` (`cose2`, RFC 9052 / RFC 9964)

`SignedPasskeyTx.signature` is a tagged/untagged RFC 9052 `COSE_Sign1` byte string:
- **Protected header**: `alg = -49` (`ML-DSA-65`, `ctx = b"webauthn-cose-49-mldsa65-rfc9964"`) or `alg = -7` (`ES256`, 64-byte raw `r || s`, RFC 9053).
- **Unprotected/header `kid`**: UTF-8 bytes of `tx.cred_id`.
- **Payload**: 32-byte `SHA3-256` length-prefixed `SignedPasskeyTx::signing_digest()`.
- **External AAD**: `"QTN-COSE-TX-V5|" || u32be(len(chain_id)) || chain_id || sender[16] || u64be(nonce)`.
- **`RegisterAccount` PoP**: Mandatory `COSE_Sign1` signed by `initial_cred` over `SHA3-256("QTN-ACCOUNT-POP-V5|" || hash_str(chain_id) || new_account_id[16] || u128be(derivation_nonce) || hash_str(cred_id) || pq_lock_u8)` with AAD `"QTN-COSE-POP-V5|" || u32be(len(chain_id)) || chain_id || new_account_id[16] || u128be(derivation_nonce)`.

---

## 3. Selected Payload Examples

### `POST /chain/faucet`
```json
{
  "account_id": "<22-char canonical Base64URL AccountId>",
  "derivation_nonce": "0",
  "cred_id": "pq-key-1",
  "alg": "ML-DSA-65",
  "public_key_hex": "<3904-hex 1952B ML-DSA-65 PK>",
  "pq_lock": true,
  "add_bond_uqtn": 20000000,
  "add_liquid_uqtn": 50000000,
  "add_gas": 0
}
```

### `POST /acme/finalize/{order_id}` Response (excerpt)
```json
{
  "status": "valid",
  "profile": "tls-server",
  "certificate": "http://127.0.0.1:18880/acme/cert/cert-...",
  "qtnSerialHex": "771f7f98122583a4fc4f65b7e8260d8d",
  "qtnMtcBundleUrl": "http://127.0.0.1:18880/pki/mtc/bundle/771f...",
  "qtnAriCertId": "<b64url AKI>.<b64url serial>",
  "qtnMtcWindowId": 2,
  "qtnFeeReceipt": {
    "payer_account": "<22-char canonical Base64URL AccountId>",
    "sponsored": false,
    "sponsor_id": null,
    "gas_consumed": 120,
    "gas_minted": 0,
    "gas_mint_rate_uqtn": 10000,
    "total_burned_uqtn": 0,
    "block_height": 3
  }
}
```

### `POST /pki/iccsa/register` / `rotate` & `revoke` (JWS inner payload)
```json
{ "identity_uri": "agent://planner.dmsg.net/v1", "spki_sha256_hex": "<64-hex>" }
{ "identity_uri": "agent://planner.dmsg.net/v1", "reason_code": 1 }
```

---

## 4. CBOR / COSE Wire Format Schema (CDDL, RFC 8610)

```cddl
; Passkey COSE_Key (RFC 9052 / RFC 9964, encoded via cose2::Key)
qtn-cose-key-mldsa65 = {
  1 => 7,               ; kty: AKP (Algorithm Key Pair, RFC 9964)
  2 => bstr,            ; kid: UTF-8 cred_id
  3 => -49,             ; alg: ML-DSA-65
  -1 => bstr .size 1952 ; pub: raw FIPS 204 public key
}

qtn-cose-key-es256 = {
  1 => 2,               ; kty: EC2
  2 => bstr,            ; kid: UTF-8 cred_id
  3 => -7,              ; alg: ES256 (NIST P-256)
  -1 => 1,              ; crv: P-256
  -2 => bstr .size 32,  ; x coordinate
  -3 => bstr .size 32   ; y coordinate
}

; P2P Replica TCP RPC Frame (4-byte big-endian length prefix + RFC 8949 integer-keyed CBOR)
p2p-rpc-envelope = {
  1 => uint,            ; rpc_nonce
  2 => bstr             ; cose_sign1_bytes: COSE_Sign1(alg = -49, aad = "QTN-P2P-COSE-V3|" || u64be(rpc_nonce), payload = CBOR(P2pRpcRequest))
}

; SignedPasskeyTx (POST /chain/tx, Content-Type: application/cbor)
signed-passkey-tx = {
  1 => tstr,            ; chain_id
  2 => bstr .size 16,   ; sender (AccountId)
  3 => tstr,            ; cred_id
  4 => uint,            ; nonce
  5 => any,             ; payload (SystemPrimitivePayload, struct-variant fields use integer keys 1..=35; BurnQtnForGas uses 30..=32, TransferGas uses 12 & 33, SetReserveGasRateVote uses 34, shortlived uses 35)
  6 => bstr             ; signature (COSE_Sign1 bytes)
}

; SignedMtcTreeHead (GET /pki/mtc/tree-head?format=cbor & state.cbor, SignedMtcTreeHeadRepr)
signed-mtc-tree-head = {
  1 => tstr,            ; origin
  2 => uint,            ; window_id
  3 => uint,            ; finalized_block_height
  ? 4 => uint,          ; active_cert_count (omitted if 0)
  5 => bstr .size 32,   ; smt_root (raw 32-byte digest)
  ? 6 => bool,          ; fips_140_3_l3_hsm_attested (omitted if false)
  7 => tstr,            ; hsm_attestation_mode
  8 => bstr .size 3309, ; threshold_mldsa65_sig (raw ML-DSA-65 signature)
  ? 9 => [ * {          ; mirror_cosignatures (omitted if empty)
    1 => tstr,          ; witness_id
    2 => bstr .size 3309; signature (raw ML-DSA-65 signature)
  } ]
}

; MtcTlsHandshakeBundle (GET /pki/mtc/bundle/{serial_hex}?format=cbor, MtcTlsHandshakeBundleRepr)
mtc-handshake-bundle = {
  1 => uint,            ; tree_head_window_id
  2 => bstr .size 20,   ; issuer_ski
  3 => bstr,            ; serial
  4 => tstr,            ; subject_dn
  5 => bstr .size 32,   ; spki_sha256
  6 => uint,            ; logged_at_height
  7 => uint,            ; updated_at_height
  8 => uint,            ; expires_at_height
  9 => bstr             ; compact_smt_proof_bytes ("QTCT" magic + 110B header + 32B * non_empty_siblings)
}

; Persistent Devnet Keystore (<data-dir>/devnet_keys.cbor, DevnetKeystoreRepr)
devnet-keys-file = {
  1 => 6,               ; schema_version (STORAGE_SCHEMA_VERSION = 6)
  2 => tstr,            ; warning
  3 => bstr .size 32    ; genesis_seed
}

; Persistent Devnet Snapshot (<data-dir>/state.cbor, GatewaySnapshotRepr in crates/qtn-core/src/stable_codec.rs)
; Uses integer CBOR map keys (1..=19), raw bstr (ByteBuf / ByteArray<N>) for all binary/hash/sig fields,
; leaf-only X.509 DER for issued certificates (key 16), 52-bit packed VetKD shares, omitted zero/empty
; defaults, AccountStateRepr keys 1..=14 (is_l2_signer = 14), GasRateStateRepr keys 1..=7
; (reserve_epoch = 6, reserve_rate_uqtn = 7), FinalizedBlockSummaryRepr keys 1..=27, and
; ChainLedgerSnapshotRepr keys 1..=21 (pending_syscalls = 15, total_gas_supply = 16,
; cumulative_gas_minted = 17, cumulative_gas_consumed = 18, gas_rate = 19,
; emission_ema = 20, reserve_rate_votes = 21).
```

---

## 5. Standard Error Codes (`application/problem+json`)

| HTTP | `type` | Common Cause |
| :---: | :--- | :--- |
| `400` | `urn:ietf:params:acme:error:badNonce` | Missing, expired, or replayed `Replay-Nonce` |
| `400` | `urn:ietf:params:acme:error:badSignatureAlgorithm` | Unsupported `alg` or `alg`/JWK mismatch |
| `400` | `urn:ietf:params:acme:error:invalidProfile` | Profile not in `{tls-server, shortlived, tls-client, mtls}` |
| `400` | `urn:ietf:params:acme:error:rejectedIdentifier` | Invalid DNS/URI SAN, or wildcard requested without `--dns-resolver` |
| `400` | `urn:ietf:params:acme:error:alreadyRevoked` | Certificate or `PQ-ICCSA` URI already revoked |
| `403` | `urn:ietf:params:acme:error:badCSR` | Invalid `ML-DSA-65` PoP, mismatched SANs/CN, or forbidden email/URI SAN |
| `403` | `urn:ietf:params:acme:error:unauthorized` | Invalid signature, cross-account access, SSRF port override, `pq_lock` rejection, forged cert revocation, invalid `PQ-vetKD` ZK proof, invalid EAB, `INSUFFICIENT_GAS`, `INSUFFICIENT_MINTED_GAS`, `GAS_WINDOW_MINT_CAP_EXCEEDED`, `INSUFFICIENT_LIQUID_QTN`, `INVALID_RESERVE_RATE_VOTE`, or `INSUFFICIENT_VALIDATOR_STAKE` |
| `409` | `urn:ietf:params:acme:error:conflict` | `keyChange` target key already belongs to another account |
| `413` | `urn:ietf:params:acme:error:malformed` | HTTP body exceeds `2 MiB` |
| `503` | *(empty body)* | Concurrency limit (`128` active connections) exceeded |
