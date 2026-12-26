# Credits (`XCR`) Services (`xcr-services`)

Tier-4 consolidated repository for public Credits (`XCR`) infrastructure, gateways, explorer, and cross-chain swap contracts.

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

All consensus, cryptographic, and wire-protocol rules live exclusively in [`xcr-protocol`](https://github.com/xcr-org/xcr-protocol) and runtime/storage/networking in [`xcr-core`](https://github.com/xcr-org/xcr-core). Services in this repository consume pinned revisions of those upstream crates without duplicating protocol logic.
