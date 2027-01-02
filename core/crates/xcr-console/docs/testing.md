# What This Repository Runs

The canonical Credits (`XCR`) five-layer testing standard (claims ledger, crate/wiring tests, network harness, attack/fuzzing, and long-horizon simulations) lives in [`.github/docs/TESTING.md`](https://github.com/stkeights/credits/blob/main/docs/TESTING.md). Rules-layer verification runs in `xcr-protocol` (14-crate `#![no_std]`, dependency `layers`, `firewall`, `domain_inventory`, and golden-vector suites), while runtime and network verification runs in `xcr-core` (`xcr-claims`, `xcr-testnet`, `xcr-sim`, `xcr-bench-fuzz`, and `tools/differential` / `xcr-differential`).

GitHub Actions in `xcr-console` runs two workflows from `.github/workflows/`:

| Workflow | Trigger | What it verifies |
| :--- | :--- | :--- |
| `.github/workflows/ci.yml` | Push (`main`, `release/**`), PR, `workflow_dispatch` | `verify` (`ubuntu-22.04`, `windows-latest`, `macos-15`): `rust-toolchain.toml` alignment with `RUST_TOOLCHAIN = 1.100.0`, 40-hex `contrib/repro/{xcr-core,xcr-protocol}.rev` == `Cargo.lock`, public-IPv4 check, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`, and `cargo test --workspace --locked --offline`; `supply-chain`: `cargo-deny` (`check advisories bans licenses sources --locked`, zero third-party crates); `mainnet-readiness-advisory`: warning-only `xcr-claims report --require-launch` on pinned `xcr-core` |
| `.github/workflows/build.yml` | Lowercase-only `refs/tags/v*`, `workflow_dispatch` | `readiness-gate`: `RUST_TOOLCHAIN = 1.100.0` & `contrib/repro/{xcr-core,xcr-protocol}.rev` == `Cargo.lock` (hard error on `refs/tags/v*`), public-IPv4 check, `cargo-deny`, `fmt`, `clippy`/`test` (`--locked --offline`), plus Mainnet readiness gate checking pinned `release_wire/authority.rs` (`OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX`, `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`), `btc_genesis.rs` (`MAINNET_BTC_GENESIS_CHECKPOINT`), ignored `xcr-core` readiness tests, and `xcr-claims report --require-launch` (failing closed on non-testnet `v*` tags); `linux` (`x86_64`, `aarch64`), `macos` (`arm64`), and `windows` (`x86_64`): `cargo test --locked --offline --workspace`, deterministic release builds (including bit-for-bit `linux-x86_64` reproducible double-build SHA-256 verification), and live `self-check` / `release-suite` / `genesis-status`; `sign-windows`: isolated Azure Artifact Signing job (failing closed on Mainnet tags) with Authenticode & RFC3161 timestamp verification; `release` (strictly lowercase-only `refs/tags/v*`): `xcr-console-<tag>-SHA256SUMS.txt`, `credits-archives.manifest.unsigned`, and SLSA provenance attestation |

## Console Test Suite

`cargo test --locked --offline --workspace` executes **214 tests per platform** across the 6 workspace crates:

| Crate | Tests / OS | Notes |
| :--- | :---: | :--- |
| `xcr-console-sys` | 24 | 27 total in source (platform-gated Windows vs. Unix FFI, sanitizer, and input tests) |
| `xcr-console-render` | 16 | Palette, `∀` rain backdrop, cell `Canvas`, differential `ScreenPainter`, formatting |
| `xcr-console-node` | 55 | Data-dir `Layout`, auto-attach, lifecycle, telemetry, readiness, headless hooks, WAL tools |
| `xcr-console-wallet` | 59 | Sealed `wallet.xcr`, recovery words, stealth/shielded/watch-only ops, pairing, payments |
| `xcr-console-ui` | 17 | Pure zero-I/O `Wallet` and Compute / Node (`Miner & Node`) tab views and modal overlays |
| `xcr-console` | 43 | CLI routing, app state, action dispatch, modal state machine, event loop |
| **Total** | **214** | Verified on `ubuntu-22.04`, `windows-latest`, and `macos-15` |

## Local Verification

```sh
# Linux / macOS
cargo deny check
cargo fmt --all -- --check
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo test --locked --offline --workspace
```

On **Windows**, run Cargo builds and tests inside the Visual Studio 2022 MSVC environment (`vcvars64.bat`) on a local **NTFS** volume:

```powershell
# Windows PowerShell 5.1 (VS 2022 MSVC vcvars64.bat)
cargo deny check
cmd /c '"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && cargo fmt --all -- --check && cargo clippy --locked --offline --workspace --all-targets -- -D warnings && cargo test --locked --offline --workspace'
```

Windows tests verify NTFS owner-only DACL enforcement and reparse-point rejection using `mklink /J` NTFS directory junctions, so the workspace and `%TEMP%` must reside on an NTFS volume supporting protected DACLs and directory junctions (creating `mklink /J` junctions does not require Administrator privileges).

For local cross-repo iteration against sibling `../xcr-protocol` and `../xcr-core` checkouts, configure `.cargo/local-patch.toml` (gitignored, automatically included by `.cargo/config.toml`; omit `--locked` while iterating with a local patch).
