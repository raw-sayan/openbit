# openbit (Open Bit)

**End-to-end encrypted sidegroup ledger & Bitcoin-only settlement CLI + Stealth Android APK.**  
MIT Licensed. No public website. No app store. Distributed directly via GitHub source & signed GitHub Releases.

Every PC terminal (`bin/openbit.mjs`) and native Android phone (`android/`) speaks the exact same wire-level **PayloadV3 / PayloadV2** cryptography so terminals and phones communicate and settle BTC seamlessly.

---

## 1. PC / Mac / Linux / Termux Terminal App

Requires **Node.js 22+**.

```sh
git clone https://github.com/raw-sayan/openbit.git
cd openbit
npm install
npm link
```

### Quick Start

```sh
# Interactive launcher
openbit

# Join an encrypted channel straight in your terminal (built-in Tor starts automatically)
openbit 4829

# Connect directly without Tor for this session (exposes IP — explicit kill switch off)
openbit 4829 --direct

# Require Tor strictly even if config was set to direct
openbit 4829 --tor

# Use a self-hosted blind relay (including Tor .onion hidden services)
openbit 4829 --relay http://yourhiddenservice.onion:8787

# Toggle default Tor kill switch or check status
openbit tor status
openbit tor off
openbit tor on

# Optional durable identity (default is ephemeral per-session identity)
openbit 4829 --durable-id

# Configure custom relay or Tor mode in ~/.openbit/config.json (mode 0600)
openbit setup
```

- **Creator Passcode Gate (`v4` Argon2id)**: Starting a fresh room (`openbit 4982`) prompts the creator to set and confirm an 8–64 character case-sensitive passcode; subsequent peers must match it (exponential rate-limited cooldown after 5 wrong tries).
- **1-Click NWC Wallet Linking**: Pair your external Lightning wallet (`Alby Hub`, `Phoenixd`, `Zeus`, `Mutiny`, `Umbrel`) via `/wallet connect nostr+walletconnect://...` (by default encrypted with an Argon2id passphrase >=10 chars in `~/.openbit/wallet.enc`, atomic writes mode `0600`; legacy device-key mode `--allow-device-key-wallet` stores raw AES key in `~/.openbit/wallet.key` and should only be used on disposable hosts, upgradable via `/wallet migrate`), or launch `bitcoin:` desktop wallet URIs.

---

## 2. Native Android Stealth APK (`android/`)

- **Direct Download (Signed APK):** [Download openbit-stealth.apk](https://github.com/raw-sayan/openbit/raw/main/apk/openbit-stealth.apk) (or browse [`apk/openbit-stealth.apk`](apk/openbit-stealth.apk) — tap and install on Android 8+; zero Server/Relay setup needed)
- **Release Checksum:** [SHA256SUMS.txt](apk/SHA256SUMS.txt) (or build from source with `./gradlew assembleDebug`)

### Stealth & Hardening Features
- **Disguised Dialer Launcher**: Appears as a clean dark `Dialer` app with a monochrome keypad icon. Dialing a 4–12 digit channel code (e.g., `4829` + Call) derives keys and enters the encrypted ledger; short or carrier test codes (`*#06#`) display `"Connection problem or invalid MMI code."`
- **Stock Dialer Secret Code**: Registers `android.provider.Telephony.SECRET_CODE` (`*#*#2482#*#*`) on ROMs that permit broadcast activity launches.
- **Built-in Tor by Default + Kill Switch**: Embeds Guardian Project `tor-android` directly inside the APK so Tor starts automatically on launch with **zero external apps (no Orbot required)** and fails closed while Tor is active. Long-press `*` (or tap `⋮`) in the Dialer or tap the `TOR` pill (or `/tor off` / `/tor on`) inside Chat to toggle the Kill Switch / Direct Mode or point to a custom proxy. `.onion` relays always fail closed without Tor.
- **Screenshot & Background Auto-Lock**: Enforces `WindowManager.LayoutParams.FLAG_SECURE` across the entire app, sets `android:allowBackup="false"`, and auto-locks active sessions after backgrounding.
- **Instant Panic Lock & `/nuke`**: `/lock` wipes in-memory keys and returns to the disguised Dialer; `/nuke` also deletes the `AndroidKeyStore` NWC alias and local preferences.
- **Zero Dangerous Permissions**: Requests only `android.permission.INTERNET`.

### Verify APK Checksum

```sh
(cd apk && sha256sum -c SHA256SUMS.txt)
```

### App Screenshots

| Dialer Keypad | Room & Tor Settings | Passcode Gate | Encrypted Ledger |
| :---: | :---: | :---: | :---: |
| <img src="docs/screenshots/01-dialer.png" width="210" alt="Dialer Keypad" /> | <img src="docs/screenshots/02-options-tor.png" width="210" alt="Room and Tor Settings" /> | <img src="docs/screenshots/03-passcode-gate.png" width="210" alt="Passcode Gate" /> | <img src="docs/screenshots/04-chat-ledger.png" width="210" alt="Encrypted Ledger" /> |

| Bitcoin /pay Sheet | NWC 1-Click Wallet | Payment QR |
| :---: | :---: | :---: |
| <img src="docs/screenshots/05-pay-sheet.png" width="210" alt="Bitcoin Pay Sheet" /> | <img src="docs/screenshots/06-wallet-nwc.png" width="210" alt="NWC Wallet" /> | <img src="docs/screenshots/07-payment-qr.png" width="210" alt="Payment QR" /> |

### Build Android APK from Source

```sh
cd android
./gradlew testDebugUnitTest assembleDebug
# Output: android/app/build/outputs/apk/debug/app-debug.apk
```

For deterministic unsigned release builds, signature/ZIP-entry verification against `apk/openbit-stealth.apk`, multi-mirror sync (**GitHub + Codeberg + Radicle**), and **F-Droid / Obtainium** metadata (`fastlane/metadata/android/`), see [docs/REPRODUCIBLE_BUILDS.md](docs/REPRODUCIBLE_BUILDS.md).

---

## 3. Self-Hosted Blind Relay (`relay/server.mjs`)

Run a zero-dependency blind append-only storage relay on any VPS or Tor Hidden Service (`.onion`) with zero cloud accounts:

```sh
# RAM-only ephemeral mode (zero disk writes)
node relay/server.mjs --host 127.0.0.1 --port 8787 --ephemeral

# Or with atomic JSON persistence (mode 0600)
node relay/server.mjs --host 127.0.0.1 --port 8787 --data ./openbit-relay.json
```

The relay is a single untrusted append-only store (not a decentralized consensus system) holding **only** opaque 64-hex room fingerprints, unlinkable `nd_<14hex>` per-block aliases, and padded AES-256-GCM ciphertexts.

---

## 4. Cryptographic Architecture & Bitcoin `/pay` Parity

- **Key Derivation (`v4` / `v3` / `v2`)**: New gated rooms use **Argon2id** (`m=32768 KiB, t=2, p=1`) with a random 128-bit per-room salt + `HKDF-SHA256` domain separation (`openbit:v4:auth`, `cipher`, `presence`, `tag`, `ratchet`, `gate-verifier`). Legacy `v3` (`PBKDF2 600k`) and `v2` (`PBKDF2 310k`) rooms remain compatible.
- **Authenticated Encryption**: `AES-256-GCM` with `epochAad` (`<fingerprint>` / `<fingerprint>:e<N>`) and fixed-bucket RFC 8259 trailing-space padding (`1024`, `4096`, `14400` bytes).
- **Sender Authentication (`v3`)**: `ECDSA P-256` (`secp256r1`) keypair (`64-byte IEEE P1363` wire signatures), full 256-bit `pubFp` derived independently from received pubkey, deterministic canonical signed envelopes covering version/kind/alias/pubFp/seq/text/meta/ttl/epoch/roomFp, and per-session in-memory `(pubFp, clientSeq)` replay tracking (`seenSenderSeq`, cleared when a session locks or ends). Legacy `v2` envelopes are rejected in `v4` rooms and disabled by default everywhere (opt in explicitly via `--allow-legacy-v2` / Android settings for legacy `v2/v3` rooms only).
- **Epoch Key Rotation (`/rekey`)**: Symmetric `HMAC-SHA256` PSK epoch rotation without post-compromise security (isolates epoch ciphertexts by AAD; see [SECURITY.md](SECURITY.md)).
- **Bitcoin-Only Settlement**:
  - Mainnet Bech32/Bech32m (`bc1q` / `bc1p`) and full BOLT-11 (`lnbc...` with signature, expiry, `payment_hash`, and amount checks) — testnet, regtest, legacy `1.../3...`, and non-BTC tickers are blocked.
  - Explicit settlement states (`REQUESTED` → `MEMPOOL_SEEN` → `CONFIRMING` → `CONFIRMED` → `FINAL` / `REORGED` / `INVALID` / `UNVERIFIED`), confirmation policy (`--min-conf`, default 1), immutable split participant snapshots, TxID replay protection, NIP-44 v2 NWC with explicit NIP-04 fallback, and unconditional `SHA-256(preimage) == payment_hash` verification.
  - When verifying via Bitcoin Core JSON-RPC (`OPENBIT_BTC_RPC_URL`), the node must run with `-txindex=1` (unless a block hash is supplied via `/verifytx [block#] <txid> [blockHash]`) to look up confirmed transactions via `getrawtransaction`. Auth errors, timeouts, missing `-txindex`, or transient network/HTTP errors return `UNVERIFIED` and never downgrade a previously confirmed settlement. Non-authoritative `mempool.space` 404 responses also keep prior confirmations `UNVERIFIED` rather than `REORGED`. On-chain UTXO verification proves receipt at the target address, not who funded the transaction; use per-payer addresses or Lightning/NWC preimage proofs when sender attribution is required.

---

## 5. Development & Verification

```sh
npm test
npm run lint
npm run format:check
cd android && ./gradlew testDebugUnitTest lintDebug assembleDebug
```

## 6. License & Security

- Licensed under the [MIT License](LICENSE).
- See [SECURITY.md](SECURITY.md) for responsible disclosure and threat model details.
