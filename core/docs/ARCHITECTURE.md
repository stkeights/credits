# Credits (`XCR`) Console Architecture Standard

**Applies to:** the `xcr-console` repository · **Status:** active · **Mainnet genesis:** `2027-01-01T00:00:00Z` (`MAINNET_GENESIS_UNIX = 1_798_761_600`, chain ID `xcr-mainnet-2027`)

This standard sets out how `xcr-console` fits into the split Credits (`XCR`) repository topology (`xcr-console` → `xcr-core` → `xcr-protocol`), which way crates may depend, and where each change belongs. See the canonical [testing standard](https://github.com/xcr-org/.github/blob/main/docs/TESTING.md), [coding standards](https://github.com/xcr-org/.github/blob/main/docs/CODING_STANDARDS_AND_HARDENING.md), and [post-launch change boundaries](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md). Which workflows run in this repository is documented in [testing.md](testing.md).

---

## 1. Split Repository Topology

Credits is divided into three strictly layered shipping Rust workspaces with **zero** third-party `crates.io` dependencies (enforced via `deny.toml` and `cargo deny check`):

1. **`xcr-protocol`** (`https://github.com/xcr-org/xcr-protocol`, 14 crates, layers 0–2): deterministic `#![no_std]` primitives, cryptography, proofs, consensus, ledger state, wire messages, contracts, and Sans-I/O drivers. No OS I/O sockets/files and zero third-party crates.
2. **`xcr-core`** (`https://github.com/xcr-org/xcr-core`, 18 crates, layers 3–5): OS/socket/disk runtime, WAL store, P2P transport, node, executor, self-update, SIMD backend (`xcr-crypto-simd`), SDK, wallet, CLI, and verification suites (`xcr-claims`, `xcr-testnet`, `xcr-sim`).
3. **`xcr-console`** (this repository, 6 crates, layer 5): unified 40-FPS terminal UI, CLI, and headless server binary (`xcr-console`) linking `xcr-core` and `xcr-protocol` via pinned git revisions (or local `.cargo/local-patch.toml` during multi-repo development).

```text
xcr-console/
├── Cargo.toml                              6-crate console workspace (zero crates.io deps)
├── deny.toml                               cargo-deny supply-chain enforcement
├── contrib/repro/xcr-core.rev              pinned 40-hex xcr-core commit SHA
├── contrib/repro/xcr-protocol.rev          pinned 40-hex xcr-protocol commit SHA
├── crates/                                 layer 5, six crates
│   ├── xcr-console-sys/                    OS terminal/process FFI edge (ONLY crate allowing unsafe)
│   ├── xcr-console-render/                 palette, ∀ rain backdrop, Canvas, differential ScreenPainter
│   ├── xcr-console-node/                   Layout, lifecycle, telemetry, readiness, headless server hooks
│   ├── xcr-console-wallet/                 wallet creation/recovery, shielded/stealth/watch-only ops
│   ├── xcr-console-ui/                     pure zero-I/O Wallet & Miner/Node views + modal overlays
│   └── xcr-console/                        binary entrypoint (SIMD startup init, CLI, TUI loop)
└── .github/workflows/
    ├── ci.yml                              fmt, clippy, workspace tests, repro pin checks, cargo-deny
    └── build.yml                           Mainnet readiness gate + deterministic multi-OS release builds
```

## 2. Strictly Downward Dependencies & `unsafe` Policy

Dependencies flow strictly downward: `xcr-console` → `xcr-core` → `xcr-protocol`, and within `xcr-console`:
`xcr-console` → `{xcr-console-ui, xcr-console-wallet, xcr-console-node, xcr-console-render, xcr-console-sys}`.

- `unsafe_code = "forbid"` is set at the workspace level and enforced in 5 of 6 crates.
- `xcr-console-sys` is the **only** crate in `xcr-console` allowed to contain `unsafe` (Win32 `kernel32`/`user32` console/process/clipboard FFI and POSIX `termios`/`poll`/`ioctl`/`sigaction`/`kill`).
- `[profile.release]` enables `overflow-checks = true`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, and `strip = "symbols"`.
- All consensus formulas, wire codecs, `XCRWAL02` frame decoders, `XCRSCUR1`/`XCRSEED1`/`XCRWCH01` formats, update-ABI CLI flags, and `unix_o_nofollow()` flags are delegated directly to `xcr-protocol` and `xcr-core` — never duplicated in `xcr-console`.

## 3. What GitHub Runs

- `.github/workflows/ci.yml`: runs on pushes (`main`, `release/**`), pull requests, and `workflow_dispatch` across `ubuntu-22.04`, `windows-latest`, and `macos-15` — verifies `rust-toolchain.toml` alignment with `RUST_TOOLCHAIN = 1.100.0`, `contrib/repro/{xcr-core,xcr-protocol}.rev` == `Cargo.lock`, public-IPv4 check, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`, `cargo test --workspace --locked --offline`, `cargo-deny` (`supply-chain` job), and `mainnet-readiness-advisory` running `xcr-claims report --require-launch`.
- `.github/workflows/build.yml`: runs on strictly lowercase-only `refs/tags/v*` release tags and `workflow_dispatch` — verifies `contrib/repro/{xcr-core,xcr-protocol}.rev` == `Cargo.lock`, runs the Mainnet readiness gate (`release_wire/authority.rs` + `btc_genesis.rs` + ignored `xcr-core` readiness tests + `xcr-claims report --require-launch`, failing closed on non-testnet `v*` tags), builds deterministic Linux (`x86_64`, `aarch64`), macOS (`arm64`), and Windows (`x86_64`) archives with a bit-for-bit `linux-x86_64` reproducible double-build check, runs `self-check` / `release-suite` / `genesis-status`, signs `xcr-console.exe` in an isolated `sign-windows` Azure Artifact Signing job (failing closed on Mainnet tags), generates `xcr-console-<tag>-SHA256SUMS.txt` and `credits-archives.manifest.unsigned`, and attests build provenance.
