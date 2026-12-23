# Master Plan: Unstoppable Decentralization for OpenBit (Zero Central Server, Kid-Simple UX)

> **Execution Self-Prompt (Locked Across All Phases)**
> Keep the frontend effortless (`openbit` / disguised Dialer + Passcode — usable by a kid without setup). Perform all decentralization, privacy wrapping, relay redundancy, Merkle-DAG merging, P2P mesh routing, and multi-node Bitcoin verification silently in the backend. Never hardcode a mandatory founder server or central database. Match every design decision against real-world attacks (metadata correlation, relay eclipse/withholding, `/drop` resurrection, compromised-key `/rekey`, clearnet IP leaks, offline splits). Prove every phase with deterministic cross-platform Node + Kotlin protocol vectors, adversarial unit/integration tests, ESLint, Prettier, and Android builds before advancing.

---

## Goal Description

Eliminate every single central dependency in **OpenBit** (no mandatory Supabase project, no single `mempool.space` endpoint, no founder server required to stay alive, and no single Git host able to kill updates) while preserving today's **1-command terminal UX (`openbit`)** and **1-tap Android Dialer UX**.

| Layer Today (`3f721f5`) | Central Point of Failure | Unstoppable Target Architecture |
| --- | --- | --- |
| **Default Sync** | Single Supabase (`ysibtufnczfizyxwdkzt.supabase.co`) | **Phase 1:** Parallel **Multi-Relay Nostr Mesh** (6–10 diverse clearnet + `.onion` relays via built-in Tor, ephemeral outer keys + rotated room tags) |
| **Ordering & Access** | Server-stamped `height` & server `probe_gate` lockouts | **Phase 2:** **Merkle-DAG (`parentHashes[]`)** merging + **Self-Certifying Invites** + **PCS Per-Peer `/rekey`** + anti-`/drop`-resurrection |
| **Offline & Chain Checks** | Requires internet + defaults to `mempool.space` | **Phase 3:** **Android BLE Multi-Hop Mesh** + **Tor Snowflake/Bridges** + **Multi-Electrum / Bitcoin Core / Esplora** failover over Tor |
| **Code & APK Releases** | Single GitHub repo / single signer | **Phase 4:** **Deterministic Reproducible APK/CLI Builds** + multi-maintainer signatures mirrored on **GitHub, Codeberg, Radicle & Obtainium** |

---

## Design Decisions & Guardrails

1. **Short 4-Digit Codes (`4829`) vs. Zero-Server Cryptography:**
   - With **no central server** counting bad guesses, a short 4-digit code alone (`0000`–`9999`) *cannot* stop an attacker from testing guesses offline.
   - **Kid-Simple Solution:**
     1. **Zero-Server Mode (Default):** Pressing `Enter` / tapping **New Private Room** generates an unguessable room invite (QR + copyable string) directly on decentralized relays — **zero central server**, mathematically impossible to brute-force or squat.
     2. **Custom Relay Mode (`--relay`):** Users running their own private server keep full 4-digit `openbit 4829` + server lockout rate limits.
2. **Public Nostr Relay Privacy & Retention:**
   - Public Nostr relays do not promise infinite history storage, and naive Nostr leaks social graphs via `pubkey` and `created_at`. Phase 1 solves privacy via **ephemeral random per-message outer keys + timestamp jitter + HMAC-rotated channel tags**, and Phase 2 solves retention via **multi-relay quorum pull + peer DAG backfill** (strictly never restoring burned TTL `/drop` payloads).
3. **Android BLE Offline Permissions:**
   - Keep runtime `BLUETOOTH_SCAN` / `BLUETOOTH_ADVERTISE` / `BLUETOOTH_CONNECT` behind an **opt-in toggle** inside Dialer Options / Chat (`Offline Bluetooth Mode`) so default Dialer startup requires **zero** extra permissions.
4. **Ship Safely Phase-by-Phase:**
   - Existing Supabase and self-hosted [relay/server.mjs](relay/server.mjs) remain 100% functional as optional transports (`--relay <url>`). Each phase is independently verified before moving forward.

---

## Proposed Changes

### Phase 1: Privacy-Preserving Multi-Relay Nostr Backend (Kills Single-Server Dependency)

```mermaid
flowchart LR
    CLI["CLI (openbit)"] --> Tor["Built-in Tor SOCKS5h"]
    APK["Android APK"] --> Tor
    Tor --> R1["Nostr Relay 1 (.onion)"]
    Tor --> R2["Nostr Relay 2 (wss://)"]
    Tor --> R3["Nostr Relay 3 (wss://)"]
    Tor --> RN["Nostr Relays 4..8"]
    R1 & R2 & R3 & RN -. "Ephemeral outer pubkey + Jittered timestamp + Blinded HMAC #d tag" .- Env["Inner Encrypted OpenBit PayloadV3 (Argon2id + AES-256-GCM + ECDSA P-256)"]
```

#### [NEW] [bin/nostr-transport.mjs](bin/nostr-transport.mjs)
- Pure ESM adapter reusing existing BIP-340 Schnorr (`secp256k1`) and NIP-13 PoW primitives alongside Tor-routed WebSockets (`ws` + `openSocks5Socket` from [bin/transport.mjs](bin/transport.mjs)):
  - **Bootstrap relay pool:** Default diverse set of community + `.onion` Nostr relays (overridable via `--nostr-relays`, `OPENBIT_NOSTR_RELAYS`, or `~/.openbit/relays.json`), health-scored dynamically.
  - **Zero-metadata outer wrapper (`kind: 20004` / custom ephemeral + stored encrypted note):**
    - Every outbound block uses a **brand-new CSPRNG `secp256k1` ephemeral private key** for outer Nostr signing (immediately wiped from memory after signing).
    - Adds `±300s` random `created_at` jitter to defeat timing correlation across peers.
    - Derives blinded `#d` lookup tag via `HMAC-SHA256(tagKey, "openbit:nostr:tag:v1:<dayBucket>")` (subscribing to today + yesterday buckets around UTC midnight so relays cannot correlate room lifetimes).
  - **Quorum Broadcast & Deduplication:** Publishes every block concurrently to `>= 5` relays; succeeds as soon as `K >= 2` independent relays `OK`-acknowledge; fetches from all healthy relays in parallel and deduplicates identically by inner payload hash.

#### [MODIFY] [bin/transport.mjs](bin/transport.mjs) & [bin/openbit.mjs](bin/openbit.mjs)
- Add `mode: "nostr-mesh"` (`nostr+tor`) alongside `"relay"` and `"supabase"`.
- Enforce fail-closed Tor routing for **every** Nostr WebSocket unless user explicitly runs `--direct`.

#### [NEW] [NostrMeshTransport.kt](android/app/src/main/kotlin/io/openbit/net/NostrMeshTransport.kt)
- Wire-identical Kotlin transport reusing [NwcClient.kt](android/app/src/main/kotlin/io/openbit/btc/NwcClient.kt) WebSocket-over-SOCKS5 (`EmbeddedTorManager`) and `secp256k1-kmp` Schnorr signing so **CLI and Android talk peer-to-peer over public Nostr relays with zero Supabase**.

#### [MODIFY] [TransportClient.kt](android/app/src/main/kotlin/io/openbit/net/TransportClient.kt) & [DialerScreen.kt](android/app/src/main/kotlin/io/openbit/ui/DialerScreen.kt)
- Add seamless Nostr Mesh mode in `TransportClient` without adding extra required fields to the main Dialer keypad.

---

### Phase 2: Serverless Merkle-DAG, Cryptographic Invites & PCS `/rekey`

#### [MODIFY] [bin/crypto.mjs](bin/crypto.mjs), [CryptoEngine.kt](android/app/src/main/kotlin/io/openbit/crypto/CryptoEngine.kt), & [ChainState.kt](android/app/src/main/kotlin/io/openbit/state/ChainState.kt)
- **Self-Certifying Room Invites (`v4-invite`):**
  - Generate `256`-bit CSPRNG room secret + salt encoded cleanly as compact copy/QR invite (`openbit://<base64url>` or human-readable 8-word recovery phrase), requiring **zero server `claim_gate` or `probe_gate` calls**.
- **Merkle-DAG Causal Ledger (`PayloadV4`):**
  - Replace single-server sequential `height` assumption with `parentHashes: string[]` (up to 4 current DAG tip hashes) + topological/PoW tie-breaker deterministic sort across relays and peers.
  - Content-addressed `blockId = sha256(canonicalPayloadV4)` rejects forged/modified replays cleanly across any transport.
- **Anti-`/drop`-Resurrection & Peer Gossip Sync:**
  - Attach signed `expiresAtMs` (`ttl`) cleanly; peers **refuse** to accept, gossip, or merge any block past `expiresAtMs` (storing only a 32-byte `burnedHashes` tombstone until expiry window closes).
- **Post-Compromise Security (PCS) `/rekey`:**
  - When rotating epochs, encrypt the new 32-byte `epochSeed` **individually to each `/verifypeer`-trusted peer's ECDSA/X25519 key** (NIP-44 / ECIES wrap), rather than under the old shared room key — permanently locking out revoked or compromised devices.
- **Zeroizable Byte Buffers:** Hold raw room keys, passcodes, and NWC secrets in `Uint8Array` / `ByteArray` and zero on `/lock` & `/nuke`.

---

### Phase 3: Offline Android BLE Mesh, Censorship-Resistant Tor & Multi-Node Bitcoin Checks

#### [NEW] [BleMeshTransport.kt](android/app/src/main/kotlin/io/openbit/net/BleMeshTransport.kt) & [MODIFY] [AndroidManifest.xml](android/app/src/main/AndroidManifest.xml)
- Opt-in **Android BLE Multi-Hop Gossip Mesh**:
  - Splits encrypted `PayloadV4` / `PayloadV3` DAG blocks into MTU-safe signed chunks (`<= 512` bytes), advertises encrypted ephemeral mesh service UUIDs, and relays packets up to `maxHops = 5` with duplicate bloom/hash caches.
  - Bridges automatically between BLE peers and Tor/Nostr relays when any one phone regains internet (strictly respecting `/drop` expiry).

#### [MODIFY] [bin/transport.mjs](bin/transport.mjs) & [EmbeddedTorManager.kt](android/app/src/main/kotlin/io/openbit/net/EmbeddedTorManager.kt)
- Add configurable **Tor Bridges (`obfs4` / `Snowflake`)** in Tor config for environments where standard Tor relays are firewall-blocked, plus optional direct Tor v3 `.onion`-to-`.onion` peer rendezvous.

#### [MODIFY] [bin/terminal-pay.mjs](bin/terminal-pay.mjs) & [BtcEngine.kt](android/app/src/main/kotlin/io/openbit/btc/BtcEngine.kt)
- Decentralize `/verifytx` and BTC price feeds:
  - Query a **randomized pool of independent Esplora / Mempool mirrors + optional Electrum / user Bitcoin Core RPC** strictly over Tor (`--direct` blocked unless user opted out), requiring multi-source header/block-hash sanity checks before marking `CONFIRMED`.

---

### Phase 4: Founder-Proof Distribution & Reproducible Builds

#### [MODIFY] [.github/workflows/release-apk.yml](.github/workflows/release-apk.yml) & [NEW] docs/REPRODUCIBLE_BUILDS.md
- Pin exact toolchains (Java, Gradle, NDK, Node 22, `npm ci`), strip non-deterministic timestamps in Android packaging so independent builders produce identical APK SHA-256 hashes.
- Document multi-mirror sync (**GitHub + Codeberg + Radicle**) and F-Droid / Obtainium metadata (`fastlane/metadata/android/`) so anyone can verify and distribute OpenBit permanently even if GitHub goes down.

---

## Verification Plan

Each phase requires **100% passing checks** before moving to the next phase:

### Automated Tests (Every Phase)
1. **Shared Cross-Platform Vectors:** Extend [tests/vectors/protocol-v4.json](tests/vectors/protocol-v4.json) with Nostr tag rotation, DAG merge ordering, PCS peer-wrapped `/rekey`, and BLE chunk reassembly vectors verified identically in both Node (`npm test`) and Kotlin (`CryptoParityTest.kt`, `NwcCryptoTest.kt`).
2. **Adversarial Simulations ([tests/core.test.mjs](tests/core.test.mjs)):**
   - Spawn multi-relay local WebSocket test clusters: drop 2 of 3 relays mid-chat and verify zero message loss, outer `pubkey` un-linkability (`new Set(pubkeys).size === msgCount`), and timestamp jitter bounds.
   - Offline partition & DAG fork test: two peers produce concurrent blocks while disconnected, reconnect via different relays, and deterministically merge to identical DAG tips.
   - Burned `/drop` anti-resurrection test: peer holding an expired block tries gossiping it post-TTL → rejected cleanly.
   - Compromised device `/rekey` test: revoked key fails to open new epoch seed wrapped only for verified peers.
   - Tor fail-closed & multi-Esplora failover test.
3. **Full Repo Quality Gates:**
   ```sh
   npm run lint
   npm run format:check
   npm test
   cd android && ./gradlew testDebugUnitTest lintDebug assembleDebug --no-daemon -Dorg.gradle.jvmargs="-Xmx1024m -XX:MaxMetaspaceSize=384m"
   ```

### Manual Verification (Kid-Simple UX Check)
1. Start `openbit` with **zero `.env` / zero custom server** on PC and **fresh Android APK** on phone → create a room in 1 click/Enter → send text + `/pay` + `/drop` between PC and Android purely via decentralized Tor-wrapped Nostr relays.
2. Disconnect Wi-Fi/Cellular on Android in Phase 3 → test BLE local message relay between two nearby phones → verify messages sync cleanly when internet returns.
