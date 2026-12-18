# openbit (Open Bit)

**Zero-knowledge encrypted sidegroup ledger & Bitcoin-only settlement CLI + Stealth Android APK.**  
MIT Licensed. No public website. No app store. Distributed directly via GitHub source & signed GitHub Releases.

Every PC terminal (`bin/openbit.mjs`) and native Android phone (`android/`) speaks the exact same wire-level **PayloadV2** cryptography so terminals and phones communicate and settle BTC seamlessly.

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

# Join an encrypted channel straight in your terminal (prompts for creator passcode)
openbit 4829

# Route all ledger traffic & Mempool txid checks through Tor (socks5h://127.0.0.1:9050)
openbit 4829 --tor

# Use a self-hosted blind relay (including Tor .onion hidden services)
openbit 4829 --relay http://yourhiddenservice.onion:8787 --tor

# Configure default Tor proxy / custom relay in ~/.openbit/config.json (mode 0600)
openbit setup
```

- **Creator Passcode Gate**: Starting a fresh room (`openbit 4982`) prompts the creator to set and confirm a 4–32 character case-sensitive passcode; subsequent peers must match it (5 wrong tries lock for 60s).
- **1-Click NWC Wallet Linking**: Pair your external Lightning wallet (`Alby Hub`, `Phoenixd`, `Zeus`, `Mutiny`, `Umbrel`) via `/wallet connect nostr+walletconnect://...` (stored AES-256-GCM encrypted in `~/.openbit/wallet.enc`, mode `0600`), or launch `bitcoin:` desktop wallet URIs.

---

## 2. Native Android Stealth APK (`android/`)

Distributed strictly via **GitHub Releases** (or built from source with `./gradlew assembleDebug`).

### Stealth & Hardening Features
- **Disguised Dialer Launcher**: Appears as a clean dark `Dialer` app with a monochrome keypad icon. Dialing a 4–12 digit channel code (e.g., `4829` + Call) derives keys and enters the encrypted ledger; short or carrier test codes (`*#06#`) display `"Connection problem or invalid MMI code."`
- **Stock Dialer Secret Code**: Registers `android.provider.Telephony.SECRET_CODE` (`*#*#2482#*#*`) on ROMs that permit broadcast activity launches.
- **Channel & Tor Options**: Long-press `*` (or tap `⋮`) in the Dialer for optional 2FA PIN, custom passphrase, custom blind relay URL, and **Tor SOCKS5h (`127.0.0.1:9050` via Orbot)**.
- **Screenshot & Recording Block**: Enforces `WindowManager.LayoutParams.FLAG_SECURE` on the active chat/wallet screen and sets `android:allowBackup="false"`.
- **Instant Panic Lock**: One-tap lock or `/lock` / `/nuke` zeros in-memory AES/HMAC key bytes and returns immediately to the disguised Dialer.
- **Zero Dangerous Permissions**: Requests only `android.permission.INTERNET`.

### Verify APK Checksum

```sh
sha256sum -c SHA256SUMS.txt
```

### Build Android APK from Source

```sh
cd android
./gradlew testDebugUnitTest assembleDebug
# Output: android/app/build/outputs/apk/debug/app-debug.apk
```

---

## 3. Self-Hosted Blind Relay (`relay/server.mjs`)

Run a zero-dependency blind append-only relay on any VPS or Tor Hidden Service (`.onion`) with zero cloud accounts:

```sh
# RAM-only ephemeral mode (zero disk writes)
node relay/server.mjs --host 127.0.0.1 --port 8787 --ephemeral

# Or with JSON persistence (mode 0600)
node relay/server.mjs --host 127.0.0.1 --port 8787 --data ./openbit-relay.json
```

The relay stores **only** opaque 64-hex room fingerprints, unlinkable `nd_<14hex>` per-block aliases, and padded AES-256-GCM ciphertexts.

---

## 4. Cryptographic Architecture & Bitcoin `/pay` Parity

- **Key Derivation (`v2`)**: `PBKDF2-HMAC-SHA256` (310,000 iterations) + `HKDF-SHA256` domain separation (`bitchain:v2:auth`, `cipher`, `presence`, `tag`, `ratchet`). Room phrases and PINs never leave the client.
- **Authenticated Encryption**: `AES-256-GCM` with `epochAad` (`<fingerprint>` / `<fingerprint>:e<N>`) and fixed-bucket RFC 8259 trailing-space padding (`1024`, `4096`, `14400` bytes).
- **Sender Authentication**: Ephemeral `ECDSA P-256` (`secp256r1`) keypair per session (`64-byte IEEE P1363` wire signatures, converted cleanly via `derToP1363` / `p1363ToDer` on Android) + client PoW (`00` prefix).
- **Forward-Secret Ratchet (`/rekey`)**: One-way `HMAC-SHA256` epoch key ratcheting with a 30-second grace key for in-flight blocks.
- **Bitcoin-Only Settlement**:
  - Mainnet Bech32/Bech32m (`bc1q` / `bc1p`) and BOLT-11 (`lnbc...`) validation — testnet, regtest, legacy `1.../3...`, and non-BTC tickers are blocked.
  - Exact integer satoshi math (`1 BTC = 100,000,000 sats`), visual edge highlighting (`first 8 · middle · last 6`), BIP-21 QR & native wallet intent (`bitcoin:...` / `lightning:...`), Mempool `txid` verification (`/verifytx`), and anti-replay protection.

---

## 5. Development & Verification

```sh
npm test
npm run lint
cd android && ./gradlew testDebugUnitTest assembleDebug
```

## 6. License & Security

- Licensed under the [MIT License](LICENSE).
- See [SECURITY.md](SECURITY.md) for responsible disclosure.
