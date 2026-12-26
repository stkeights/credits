# Credits (`XCR`) Applications (`xcr-apps`)

Tier-3 consolidated repository for Credits (`XCR`) multi-platform end-user wallets and shared UI components.

## Repository Layout

```text
xcr-apps/
├── Cargo.toml                  # Shared Rust workspace (UI, desktop, mobile core, web-wallet)
├── crates/
│   └── xcr-ui/                 # Shared UI design system, tokens & multichain helpers (from xcr-ui)
└── apps/
    ├── desktop/                # Desktop wallet application (from xcr-desktop)
    ├── mobile/                 # Mobile wallet core + Android/iOS platform wrappers (from xcr-mobile)
    └── web-wallet/             # Loopback browser & visitor wallet (from xcr-web-wallet)
```

## Workspace Crates

- `crates/xcr-ui/crates/xcr-ui`
- `crates/xcr-ui/crates/xcr-multichain`
- `apps/desktop/crates/xcr-desktop`
- `apps/mobile/crates/xcr-mobile`
- `apps/web-wallet/crates/xcr-web-wallet`

Platform-specific native wrappers live under `apps/mobile/android` and `apps/mobile/ios` as standalone Cargo workspaces (excluded from the root workspace so desktop/web builds do not require NDK/Xcode toolchains).

## Common Commands

```bash
# Workspace lint & checks
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build Desktop wallet
cargo build --release -p xcr-desktop
```

## Trust Boundary

All consensus, cryptographic, and wire-protocol rules live exclusively in [`xcr-protocol`](https://github.com/xcr-org/xcr-protocol) and runtime/wallet core in [`xcr-core`](https://github.com/xcr-org/xcr-core). Client applications in this repository consume pinned upstream revisions and share `xcr-ui` locally via path dependencies.
