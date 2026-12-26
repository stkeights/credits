<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Network Explorer (`xcr-explorer`)

Keyless read-only public network explorer and validator state snapshotter for **Credits (`XCR`)**.

- **Provably keyless (`Cargo.toml` & `Cargo.lock`):** `xcr-explorer` has zero dependency on `xcr-wallet` and holds no keys, passphrases, or wallet files.
- **Aggregate network-only telemetry:** Probes explicitly configured `--seeds` (trusted quorum endpoints plus `GetPeers` neighbors) — or LAN and Mainline DHT-discovered peers when `--seeds` is omitted — over UDP (`GetNetworkTelemetry` / `GetStatus`) with a 2-second in-memory cache so web traffic never amplifies node load, publishing strictly aggregate state (`epoch`, `circulating_supply`, `total_burned`, `finalized_tx_count`, `canonical_state_root`, `network_online`, `consensus_synced`) with **zero per-device IP or machine listings**.
- **Cryptographic `<256B` Merkle proof verification:** `GET /api/inspect?q=…` verifies `StateInclusionProof` branches against the authenticated state root before returning account balances or finalized transaction confirmations.
- **Static JSON snapshotter (`--snapshot FILE`):** Probes validators once, emits a strictly typed flat JSON snapshot containing only numbers, amounts, and hex hashes, writes it to `FILE`, and exits (used by scheduled CI static explorer jobs).

## Crate layout

| Crate | Modules | Responsibility |
| --- | --- | --- |
| `crates/xcr-explorer` | `src/lib.rs`, `src/explorer.rs`, `src/main.rs`, `web/explorer.css`, `web/explorer.js` | Read-only UDP validator prober, Merkle inclusion verifier, HTTP explorer dashboard, JSON-RPC read proxy (`/rpc`), and `--snapshot` emitter |

## Security & Audit Posture

- **Zero third-party dependencies & hand-rolled cryptography:** `xcr-explorer` and its pinned `xcr-org` dependencies contain **zero** `crates.io` crates (`Cargo.lock` is verified in CI by `cargo deny check`). All cryptographic primitives (BLAKE2s/SHAKE256, Merkle state inclusion verification, Curve25519, ML-KEM-768, ML-DSA-65, SLH-DSA-256s, Bulletproofs, and STARKs) are first-party hand-rolled Rust implementations in `xcr-protocol`.
- **Keyless & strict CSP posture:** `xcr-explorer` holds zero keys or wallet dependencies, serves its dashboard script and stylesheet as separate `'self'` resources (`/explorer.js`, `/explorer.css`) under a strict zero-`'unsafe-inline'` Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self'`), and reports live snapshot freshness on `GET /healthz`.
- **Pre-mainnet audit status:** Prior to Mainnet genesis (`2027-01-01T00:00:00Z`), the workspace undergoes continuous internal security hardening, differential testing, and fuzzing, but has **not yet completed an independent third-party cryptographic audit**.

## Build

Requires Rust 1.100.0 or later:

```bash
cargo build --release -p xcr-explorer
```

## Usage

```bash
# Serve the read-only explorer (auto-cuts over to Mainnet at MAINNET_GENESIS_UNIX, 2027-01-01T00:00:00Z; TestnetBeta before)
xcr-explorer --http 127.0.0.1:8080 --open

# Serve the read-only explorer on Mainnet or against custom validator endpoints
xcr-explorer --mainnet --http 0.0.0.0:8080
xcr-explorer --seeds NodeA=203.0.113.10:9501,NodeB=203.0.113.11:9501 --http 127.0.0.1:8080

# Probe validators once, write explorer JSON snapshot, and exit
xcr-explorer --testnet --snapshot ./explorer-status.json
```

### Options

| Option | Meaning |
| --- | --- |
| `--http ADDR` | Bind address for the read-only explorer HTTP server (default `127.0.0.1:8080`). |
| `--testnet`, `--mainnet`, `--devnet` | Network profile and chain ID to query. When omitted, auto-cuts over at `MAINNET_GENESIS_UNIX` (`2027-01-01T00:00:00Z`): `TestnetBeta` before, `Mainnet` at or after. |
| `--seeds NAME=IP:PORT,...` | Explicit comma-separated trusted validator UDP endpoints (trusted quorum + `GetPeers`); when omitted, falls back to LAN + Mainline DHT peer discovery. |
| `--snapshot FILE` | One-shot mode: probe the mesh, write the aggregate JSON snapshot to `FILE`, print it, and exit. |
| `--open` | Open the explorer page in the default browser on startup. |
| `--version` | Print `xcr-explorer` version and exit. |

## HTTP routes

| Method & Path | Description |
| --- | --- |
| `GET /`, `GET /index.html` | Self-contained HTML public network explorer dashboard (strict zero-`'unsafe-inline'` CSP) |
| `GET /explorer.js`, `GET /explorer.css` | Embedded static explorer client script and stylesheet (`'self'` CSP resources) |
| `GET /api/explorer` | Aggregate network telemetry JSON (cached for 2 seconds) |
| `GET /api/inspect?q=…` | Account (`StateInclusionProof` verified) or transaction confirmation lookup |
| `GET /api/qr.svg?data=…` | Zero-dependency SVG QR code renderer |
| `GET /api/checkout-status` | Read-only balance/transaction settlement status check |
| `POST /rpc` | Stateless read-only JSON-RPC 2.0 proxy to the primary validator endpoint |
| `GET /healthz` | Snapshot freshness probe (`snapshot_age_secs`, `stale`, `peers_configured`; `200` when fresh, `503` when missing or critically stale) |

## Related repositories

- [`xcr-org/xcr-protocol`](https://github.com/xcr-org/xcr-protocol) — Consensus, cryptography, zero-knowledge, STARK, PoNC, and wire-protocol crates
- [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) — Runtime node (`xcr-node`), CLI (`xcr-cli`), and wallet SDK (`xcr-sdk`)
- [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) — Headless merchant POS, HTTP 402, MCP, and payment-relay workspace (`xcr-http-kit`, `xcr-tx-broadcaster`, `xcr-merchant-pos`, `xcr-http402`, `xcr-gateway`)
- [`xcr-org/xcr-web-wallet`](https://github.com/xcr-org/xcr-web-wallet) — Loopback browser wallet and standalone practice-chain UI
- [`xcr-org/xcr-evm-swaps`](https://github.com/xcr-org/xcr-evm-swaps) — Ownerless Solidity SHA-256 HTLC atomic-swap contract

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE), [`LICENSING.md`](LICENSING.md), and [`TRADEMARK.md`](TRADEMARK.md).
