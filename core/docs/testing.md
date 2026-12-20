# What This Repository Runs

The canonical Credits (`XCR`) five-layer testing standard (claims ledger, crate/wiring tests, network harness, attack/fuzzing, and long-horizon simulations) lives in [`.github/docs/TESTING.md`](https://github.com/xcr-org/.github/blob/main/docs/TESTING.md). Protocol and core verification suites (`xcr-claims`, `xcr-testnet`, `xcr-sim`, `xcr-differential`) run in the `xcr-protocol` and `xcr-core` repositories.

GitHub Actions in `xcr-console` runs two workflows from `.github/workflows/`:

| Workflow | Trigger | What it verifies |
| :--- | :--- | :--- |
| `.github/workflows/ci.yml` | Push (`main`, `release/**`), PR, manual | Toolchain alignment (`rust-toolchain.toml`), 40-hex `contrib/repro/xcr-core.rev` pin, public-IPv4 check, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` across Linux/Windows/macOS, and `cargo deny check` (`supply-chain` zero-third-party-deps job) |
| `.github/workflows/build.yml` | Tags `v*`, manual | Mainnet readiness gate (`OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` & `MAINNET_BTC_GENESIS_CHECKPOINT`), cross-OS workspace tests, deterministic release builds (`linux-x86_64`, `linux-aarch64`, `macos-arm64`, `windows-x86_64`), live `self-check` / `release-suite` / `genesis-status` verification, SHA-256 checksums, `credits-archives.manifest.unsigned`, and SLSA provenance attestation |

## Local Verification

```sh
cargo fmt --all -- --check
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo test --offline --workspace
```

For local cross-repo iteration against sibling `../xcr-protocol` and `../xcr-core` checkouts, configure `.cargo/local-patch.toml` (gitignored, automatically included by `.cargo/config.toml`).
