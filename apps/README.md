<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Desktop (`xcr-desktop`)

Native `#![forbid(unsafe_code)]` desktop wallet, built-in exchange, 24-hour Safety Vault, `wgpu` zero-knowledge prover, and one-click embedded background node for **Credits (`XCR`)** on Windows, macOS, and Linux.

## Ecosystem Architecture

- **Protocol Core & Node (`0` external deps):** [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core)
- **Shared Design System & Mobile Engine:** [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui)
- **Credits Desktop (this repo):** [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop)
- **Credits for iPhone & iPad:** [`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios)
- **Credits for Android:** [`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android)
- **Merchant POS & Web Gateway:** [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway)
- **Websites & Brand Kit:** [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web)

## Running, Building & Security Notes

- **Dependency Pins:** `crates/xcr-desktop/Cargo.toml` pins both `core-X.Y.Z` ([`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core)) and `ui-X.Y.Z` ([`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui)), and `BUILD_NUMBER` tracks the sequential desktop build embedded into `FULL_VERSION`. Use `cargo fetch` when bumping git tags so `Cargo.lock` updates cleanly.
- **Local Security (`0.5.1+`):** Master seeds, per-network `keys_seed`s, mnemonic export buffers, and spread-bot proxy seeds are wiped on drop via `ZeroizingSeed`; embedded background-node shutdown authenticates over loopback via `<data_dir>/admin.cookie` (`NodeRpcRequest::WithAdminToken`); Esplora UTXO checks enforce `--proto =https --tlsv1.2`; and desktop self-updates verify classical Curve25519 Schnorr + V3 post-quantum `HybridSchnorr25519MlDsa65` signatures (`XCR_UPDATE_V1`).
- **Rolling Updates (Tier 2):** Desktop updates ship independently via signed `XCR_UPDATE_V1` manifests (`scripts/publish-desktop-release.ps1` / `scripts/install-desktop.ps1`) without resetting `.xcr-data` or requiring network-wide coordination.

```powershell
# Launch Credits Desktop from source
cargo run --release -p xcr-desktop

# Verify formatting, zero Clippy warnings, and all 73+ unit/UI tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Check dependencies for known vulnerabilities, banned crates and unknown sources (deny.toml)
cargo deny check advisories bans sources
```

## License

Licensed under **Apache-2.0** ([`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md)); brand usage is governed by [`TRADEMARK.md`](TRADEMARK.md).
