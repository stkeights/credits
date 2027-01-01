# Credits (`XCR`) Services (`services/`)

Workspace in [`stkeights/credits`](https://github.com/stkeights/credits) containing public Credits (`XCR`) infrastructure, gateways, explorer, and cross-chain swap contracts.

## Repository Layout

```text
xcr-services/
├── Cargo.toml                  # Shared Rust workspace (explorer + gateway crates)
├── services/
│   ├── explorer/               # Block/epoch explorer indexer and API (from xcr-explorer)
│   └── gateway/                # Public HTTP/JSON-RPC and merchant POS gateway (from xcr-gateway)
├── contracts/
│   └── evm-swaps/              # CreditAtomicSwap.sol HTLC contracts & tooling (from xcr-evm-swaps)
└── deploy/                     # Deployment guidance and service configuration notes
```

## Workspace Crates

- `services/explorer/crates/xcr-explorer`
- `services/gateway/crates/xcr-http-kit`
- `services/gateway/crates/xcr-tx-broadcaster`
- `services/gateway/crates/xcr-merchant-pos`
- `services/gateway/crates/xcr-http402`
- `services/gateway/crates/xcr-gateway`

## Common Commands

```bash
# Rust workspace checks
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# EVM atomic-swap contract tests
cd contracts/evm-swaps && npm test
```

## Trust Boundary

All consensus, cryptographic, and wire-protocol rules live exclusively in [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) (pinned by git `rev`). Runtime, storage, and networking crates live in `core/crates/*` within this monorepo and are consumed without duplicating protocol logic.
