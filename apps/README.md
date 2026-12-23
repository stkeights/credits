<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Web Wallet (`xcr-web-wallet`)

Loopback-only, zero-CDN HTML/CSS/JS **Browser Wallet UI**, `<xcr-micropass>` visitor wallet popup, and standalone practice-chain sandbox for **Credits (`XCR`)**.

- **Loopback-only isolation:** The browser wallet listener (`--wallet-http 127.0.0.1:PORT` or `[::1]:PORT`) refuses non-loopback addresses and DNS hostnames at bind time, enforces strict `Origin` / `Sec-Fetch-Site` / DNS-rebinding / reverse-proxy checks (`xcr-http-kit::http_guard`), serves wallet assets (`/wallet.css`, `/wallet.js`) under a zero-`'unsafe-inline'` Content-Security-Policy (`script-src 'self'; style-src 'self'`) with zero inline event handlers, exposes an unauthenticated liveness endpoint (`GET /healthz` returning `200 OK {"ok":true}`), and requires a fresh owner-only operator token (`0600` / Windows protected DACL) or one-time 60-second login launcher (`--open`) at every startup.
- **Two-slot memory-hard keystore:** Supports `XCRENC06` Argon2id + ChaCha20-Poly1305 two-slot wallet files (preserving paired duress slots on passphrase rotation), unified loopback brute-force rate limiting, Shamir secret sharing, and 24-word recovery.
- **`<xcr-micropass>` visitor wallet (`/micropass`):** Lets third-party websites open a cross-origin-isolated confirmation popup so visitors can pay `HTTP 402` challenges from per-origin monthly envelope budgets without logins, cookies, or accounts.
- **Full payment instruments & standalone sandbox:** Supports private Bulletproof transfers, stealth sweeps, bearer cash vouchers, negotiable digital cheques (`live_wallet/cheques.rs`), HTLC atomic swaps, payment channels, recurring subscriptions, cold/multisig signing, MCP AI-agent budgets (`/mcp`), and an in-process standalone practice chain when started with no network flag.

## Security & Audit Posture

- **Zero third-party dependencies & hand-rolled cryptography:** `xcr-web-wallet` and its pinned `xcr-org` dependencies contain **zero** `crates.io` crates (`Cargo.lock` is verified in CI by `cargo deny check`). All cryptographic primitives (Argon2id, ChaCha20-Poly1305, BLAKE2s/SHAKE256, X25519, Ed25519/Schnorr, ML-KEM-768, ML-DSA-65, SLH-DSA-256s, WOTS+/FORS, Bulletproofs, and STARKs) are first-party hand-rolled Rust implementations in `xcr-protocol`.
- **Pre-mainnet audit status:** Prior to Mainnet genesis (`2027-01-01T00:00:00Z`), the workspace undergoes continuous internal security hardening, differential testing, fuzzing, and cross-origin browser verification, but has **not yet completed an independent third-party cryptographic audit**. Treat pre-audit software accordingly and avoid custodying funds you cannot afford to lose until independent external audit reports are published.

## Crate layout

| Crate | Modules | Responsibility |
| --- | --- | --- |
| `crates/xcr-web-wallet` | `src/lib.rs`, `src/main.rs`, `src/ui.rs`, `src/live_wallet.rs`, `src/live_wallet/*` (`cheques.rs`, `checkout.rs`, `instruments.rs`, `micropass.rs`, `pay.rs`, `recovery.rs`, `request.rs`, `session.rs`, `signing.rs`, `state.rs`, `stealth.rs`, `streams.rs`, `subscriptions.rs`, `vouchers.rs`), `src/standalone.rs`, `src/standalone/runtime.rs`, `web/*` | Self-contained browser wallet UI, live node-backed wallet & POS routes, `<xcr-micropass>` session handler, and standalone practice-chain runtime |

## Build

Requires Rust 1.100.0 or later (see `rust-toolchain.toml`):

```bash
cargo build --release -p xcr-web-wallet
```

## Usage

```bash
# Personal wallet on loopback port 8080 (default <xcr-micropass> port) on Testnet
xcr-web-wallet --testnet --wallet-http 127.0.0.1:8080 --open

# Shop owner's loopback browser wallet + public customer checkout listener
xcr-web-wallet --mainnet --wallet shop.wallet --wallet-http 127.0.0.1:8081 --http 0.0.0.0:8080 --webhook-secret-file shop.whsec

# Standalone in-process practice chain (no external node required)
xcr-web-wallet --wallet-http 127.0.0.1:8080 --open
```

### Options

| Option | Meaning |
| --- | --- |
| `--wallet-http ADDR` | Loopback IP:PORT (`127.0.0.1:PORT` or `[::1]:PORT`) for the browser wallet UI, `/rpc`, `/mcp`, and `/micropass` (defaults to `127.0.0.1:8080` when `--http` is not set). |
| `--http ADDR` | Optional public customer checkout / `HTTP 402` / stream / relay listener (`404` on all wallet routes). |
| `--testnet`, `--mainnet`, `--devnet` | Network profile and key domain for the live wallet. |
| `--node IP:PORT` | Target `xcr-node` UDP RPC address. |
| `--wallet PATH` | Wallet file path (default `./credit.wallet`). |
| `--password-file FILE`, `--password-stdin` | Initial passphrase for an encrypted wallet file (command-line `--password` is refused). |
| `--webhook URL`, `--webhook-secret-file FILE` | HMAC-SHA256 webhook endpoint and shop secret (`XCR_WEBHOOK_SECRET` also supported). |
| `--stream SPEC` | Metered payment-channel stream specification (repeatable). |
| `--open` | Write a one-time 60-second owner-only launcher HTML file and open the signed-in wallet in the default browser. |
| `--data-dir PATH` | Storage directory for the standalone practice-chain ledger (default `./gateway-data`). |
| `--version` | Print `xcr-web-wallet` version and exit. |

## Related repositories

- [`xcr-org/xcr-protocol`](https://github.com/xcr-org/xcr-protocol) — Consensus, cryptography, zero-knowledge, STARK, PoNC, and wire-protocol crates
- [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) — Runtime node (`xcr-node`), CLI (`xcr-cli`), and wallet SDK (`xcr-sdk`)
- [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) — Headless merchant POS, HTTP 402, MCP, and payment-relay workspace (`xcr-http-kit`, `xcr-tx-broadcaster`, `xcr-merchant-pos`, `xcr-http402`, `xcr-gateway`)
- [`xcr-org/xcr-explorer`](https://github.com/xcr-org/xcr-explorer) — Keyless public network explorer and snapshotter
- [`xcr-org/xcr-evm-swaps`](https://github.com/xcr-org/xcr-evm-swaps) — Ownerless Solidity SHA-256 HTLC atomic-swap contract

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE), [`LICENSING.md`](LICENSING.md), and [`TRADEMARK.md`](TRADEMARK.md).
