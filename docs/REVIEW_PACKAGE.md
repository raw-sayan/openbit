# OpenBit External Security Review Package

> **Review Status: NOT DONE** — This document prepares code scope, threat model, trust assumptions, build/verification commands, known limitations, and targeted questions for an **independent human security reviewer**. Automated self-tests are not a substitute for independent cryptographic and protocol review.

---

## 1. Review Scope

### Cryptography & Protocol (Node.js & Kotlin)
- `bin/crypto.mjs` — `v4` Argon2id + HKDF-SHA256 key hierarchy, `v2`/`v3` legacy compatibility, canonical `v3` signed envelope (`PayloadV2` / `v3`), AES-256-GCM sealing/opening with `epochAad`, fixed-bucket ciphertext padding (`1024`/`4096`/`14400`), `canonicalBlockSeedV2` / `verifyBlockHashV2`.
- `tests/vectors/protocol-v4.json` — cross-platform vectors shared by Node (`tests/core.test.mjs`) and Kotlin (`android/app/src/test/kotlin/io/openbit/CryptoParityTest.kt`).
- `bin/terminal-pay.mjs` & `bin/nwc.mjs` — Bech32/Bech32m mainnet address validation, BOLT-11 invoice validation, Bitcoin Core JSON-RPC / `mempool.space` verification, `verifyPeerFingerprint` / `/verifypeer` safety numbers, NWC NIP-47 + NIP-44 v2 / NIP-04 + `@noble/curves` BIP-340 Schnorr, and `~/.openbit/wallet.enc` vault (`saveNwcVault` / `loadNwcVault` / `migrateNwcVault`).
- `bin/transport.mjs` — TLS enforcement (`https://` except loopback or `.onion` + proxy), SOCKS5h header/domain validation, fail-closed `--tor`.

### Self-Hosted Blind Relay
- `relay/server.mjs` — unauthenticated append-only room/block storage, gate claim/probe/duress RPCs, PoW replay map, per-IP / per-room / global rate limits & byte/block quotas, trusted-proxy handling, atomic snapshot persistence (`0600`), and TTL shredding.

### Supabase / PostgreSQL Schema & RPCs
- `supabase/migrations/` (in filename order):
  1. `20260806081225_4aad04c4-2b30-4e4c-8b44-b2654a6b2636.sql`
  2. `20261216_v2_hardening.sql`
  3. `20261217_room_passcode_gate.sql`
  4. `20261219_opaque_gate_and_decoy.sql`
  5. `20261221_security_remediation.sql`
- Automated verification script: `tests/sql/run.sh`.

### Android Client (`android/`)
- `android/app/src/main/kotlin/io/openbit/crypto/CryptoEngine.kt` — Argon2id (`bouncycastle`), HKDF-SHA256, `canonicalEnvelopeV3`, P-256 ECDSA, AES-256-GCM.
- `android/app/src/main/kotlin/io/openbit/btc/BtcEngine.kt`, `NwcClient.kt`, `WalletVault.kt` — BTC/BOLT-11 parsing, BIP-340 Schnorr / NIP-44 v2 / NIP-04 / WebSocket client, `AndroidKeyStore` AES-256-GCM vault.
- `android/app/src/main/kotlin/io/openbit/state/ChainState.kt`, `net/TransportClient.kt`, `MainViewModel.kt`, `ui/ChatScreen.kt`, `SecretCodeReceiver.kt`.

---

## 2. Threat Model & Assets Protected

### Assets
1. **Message confidentiality & room passcode privacy**: adversaries with full read/write DB or relay access (cloud DB host, relay operator, network MITM).
2. **Sender authenticity & ledger integrity**: compromised room peers attempting to forge other peers' messages, spoof settlement proofs, hijack `@alias -> bc1...` bindings, inject forged control blocks, or replay blocks across epochs/rooms.
3. **Local NWC wallet secret & durable identity credentials** at rest on disk / Android device.

### Out-of-Scope Adversaries
- Compromised client OS kernel / root malware / physical memory extraction while unlocked.
- Compromise of the user's external NWC wallet custody provider or Bitcoin Core node itself.
- Global passive traffic-correlation adversaries (OpenBit uses a single relay/Supabase endpoint and does not build a mixnet).

---

## 3. Trust Assumptions

1. **Relay / Supabase availability & ordering**: Single untrusted append-only store; **can drop, delay, withhold, or censor blocks** (clients verify local `prev_hash`, `height`, and `v2` block hashes, and cannot be tricked into trusting an injected fork without failing verification, but availability is single-operator).
2. **Bitcoin settlement source**:
   - With default `mempool.space`, all confirmations and outputs are **provider-reported** (`authoritative: false`). Non-authoritative 404s cannot trigger `REORGED` downgrades.
   - With `OPENBIT_BTC_RPC_URL`, the operator trusts their configured Bitcoin Core node (`-txindex=1` or caller-supplied `blockHash`).
3. **NWC custodial/node wallet**: User authorizes NWC capability URI (`nostr+walletconnect://`) directly with their chosen Lightning node/hub; OpenBit never handles on-chain spending seeds.
4. **Peer identity authenticity**: Ephemeral session ECDSA keys rotate on restart; peers must verify `XXXX-YYYY-ZZZZ` safety numbers out-of-band via `/verifypeer` (and `--durable-id` on both peers is required if trust must persist across restarts).

---

## 4. Build & Test Instructions

```sh
# Node.js CLI, crypto, relay & transport suite (tested on Node 22 & Node 24)
npm ci
npm test
npm run lint
npm run format:check
npm run audit:deps

# Bitcoin Core regtest integration suite (skips cleanly if bitcoind absent)
node tests/regtest/run.mjs

# PostgreSQL 15+ migration, RLS & anon-privilege verification
bash tests/sql/run.sh

# Android unit tests, lint, and debug APK
cd android
./gradlew testDebugUnitTest lintDebug assembleDebug --no-daemon
```

---

## 5. Known Limitations (Synchronized with `SECURITY.md`)

- **Low-entropy 4-digit dial codes**: Provide only 10,000 discovery slots; secrecy relies on pairing with an 8–64 char passcode (`v4` Argon2id) or high-entropy room phrase.
- **No forward secrecy or post-compromise security on `/rekey`**: `/rekey` performs **symmetric PSK epoch rotation** (`HMAC-SHA256`), isolating epoch ciphertexts by AAD, **not MLS (RFC 9420) TreeKEM**. Any member/observer capturing an earlier epoch key can derive subsequent `/rekey` epoch keys. Migration to audited cross-platform MLS libraries is planned.
- **In-memory per-session replay cache (`seenSenderSeq`)**: Clears when session locks/exits and reconstructs on rejoin from fetched history; pruned history + offline truncation limits depend on relay history.
- **Ephemeral vs durable `/verifypeer` persistence**: Session-only by default because ephemeral ECDSA keys change every launch; persisted (`verified_peers.json`) only when `--durable-id` is set.
- **On-chain payment attribution**: On-chain UTXO inspection verifies receipt at the destination *address*, **not** which room member sent the transaction (`txIdFirstClaim` stops cross-claim txid reuse, but a room peer who observes a public split txid in mempool can front-run the `settle` event). Use unique per-payer addresses or Lightning/NWC preimages when strict sender attribution is needed.
- **Android Keystore `setUserAuthenticationRequired(false)`**: Trade-off so NWC pay does not fail with `UserNotAuthenticatedException` inside `ComponentActivity` (no `BiometricPrompt` UI); StrongBox is omitted so devices without Secure Elements work. Release R8/minification is currently disabled (`isMinifyEnabled = false`).
- **TTL / Shredding is best-effort**: Column overwrite (`__shredded__` / `''`) removes active DB/JSON values, not historical WAL, backups, RAM, or prior client caches.
- **Server-visible metadata**: Relays observe client IP (unless over Tor), timing, padded bucket sizes (`1024`/`4096`/`14400`), `gate_id`, and `code_hash`.

---

## 6. Specific Questions for the Independent Reviewer

1. **Cryptographic protocol (`bin/crypto.mjs`, `CryptoEngine.kt`, `supabase/migrations/20261221_security_remediation.sql`)**:
   - Are there any canonicalization ambiguities between Node (`JSON.stringify` of sorted meta keys) and Kotlin (`kotlinx.serialization` `canonicalEnvelopeV3`) for nested objects, numbers (`-0`, large floats, scientific notation), or escaped Unicode?
   - Does `claim_gate_and_join` / `probe_gate` in `20261219` + `20261221` allow timing or enumeration side-channels on primary vs decoy verifiers?
   - Is `openbit_internal` privilege boundary airtight under Supabase roles (`anon`, `authenticated`, `service_role`) across future migrations?
2. **NWC & Wallet Vault (`bin/nwc.mjs`, `NwcClient.kt`, `WalletVault.kt`)**:
   - Does custom RFC 6455 WebSocket parsing on Android (`NwcClient.kt`) still have edge-case parser discrepancies or decompression/continuation bugs under malformed relay frames?
   - Are there any flaws in NIP-44 v2 padding/unpadding, HKDF-expand key schedule, or constant-time MAC comparisons across Node and Kotlin?
3. **Relay DoS & Persistence (`relay/server.mjs`)**:
   - Under concurrent commit flooding with trusted proxy headers, can in-memory rate-limit/PoW maps grow beyond bounded caps or evict legitimate active rooms unfairly?
4. **On-Chain & Split Flows (`bin/terminal-pay.mjs`, `ChainState.kt`, `TransportClient.kt`)**:
   - Can any combination of `--min-conf`, reorgs returning 0-conf txs on `-txindex=1` vs non-indexed `bitcoind`, or split participant snapshot mutations cause stuck/misattributed settlements?
   - Should Android release builds enable R8 (`isMinifyEnabled = true`) after authoring full `proguard-rules.pro` keep rules for `kotlinx.serialization`, `bouncyCastle`, and Jetpack Compose?
