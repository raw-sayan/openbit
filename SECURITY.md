# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for sensitive cryptographic, wallet-handling, relay-disclosure, or Android stealth-mode vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on `https://github.com/raw-sayan/openbit` with:
- Affected component (`bin/openbit.mjs`, `bin/nwc.mjs`, `relay/server.mjs`, `android/`, or `supabase/migrations/`)
- Reproduction steps or proof-of-concept
- Expected vs. actual cryptographic or transport behavior

## Security Architecture Notes

- **Zero-Knowledge Rooms:** Channel phrases, creator passcodes, and derived `PBKDF2 310k + HKDF` keys never leave the client device.
- **Non-Custodial Bitcoin Settlement:** OpenBit never stores Bitcoin seed phrases or private spending keys. On-chain payments require `bc1q` / `bc1p` validation + Mempool `txid` verification (`/verifytx`), and optional Lightning 1-click NWC pairings are stored encrypted locally (`~/.openbit/wallet.enc` mode `0600` on CLI; Android Keystore AES-256-GCM on Android).
- **Tor & Self-Hosted Relays:** Route traffic through Tor SOCKS5h (`--tor` or Orbot `127.0.0.1:9050`) against your own blind relay (`relay/server.mjs --ephemeral`) for maximum metadata privacy.
