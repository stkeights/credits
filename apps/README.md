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

## Running & Building

```powershell
# Launch Credits Desktop from source
cargo run --release -p xcr-desktop

# Verify formatting, zero Clippy warnings, and unit tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Signed Windows releases (`desktop-binaries` branch + GitHub Releases) are published via `scripts/publish-desktop-release.ps1` and installed via `scripts/install-desktop.ps1`.

## License

Licensed under **GNU AGPLv3-or-later** ([`LICENSE`](LICENSE)); brand usage is governed by [`TRADEMARK.md`](TRADEMARK.md).
