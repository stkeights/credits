# Credits (XCR)

Unified monorepo for **Credits (XCR)** — a post-quantum, zero-dependency, peer-to-peer digital cash network.

Consensus and protocol rules are pinned separately in [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol).

## Repository Layout

- [`core/`](core/) — Core Rust workspace: node (`xcr-node`), P2P networking (`xcr-p2p`), wallet (`xcr-wallet`), CLI (`xcr-cli`), TUI console (`xcr-console`), release verification (`xcr-release`), and claims ledger verification (`xcr-claims`).
- [`services/`](services/) — Network services workspace: block explorer (`xcr-explorer`) and payment/HTTP 402 gateway (`xcr-gateway`, `xcr-merchant-pos`, `xcr-tx-broadcaster`, `xcr-http402`, `xcr-http-kit`).
- [`apps/`](apps/) — End-user applications workspace: native desktop wallet & node (`xcr-desktop`), mobile (`xcr-mobile`), web wallet (`xcr-web-wallet`), and shared UI crates (`xcr-ui`, `xcr-multichain`).
- [`docs/`](docs/) — Protocol specifications, architecture guides, security model, and claims ledger (`docs/CLAIMS.md`).

## Quick Start

```bash
# Build core CLI, console, and release verifier
cargo build --manifest-path core/Cargo.toml --release -p xcr-cli -p xcr-console -p xcr-release

# Build desktop application
cargo build --manifest-path apps/Cargo.toml --release -p xcr-desktop
```

## Security & License

- Security policy: [SECURITY.md](SECURITY.md)
- License: [AGPL-3.0-only](LICENSE)
