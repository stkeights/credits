# xcr-console

Unified 40-FPS, zero-dependency Rust terminal user interface (TUI) for Credits (`XCR`) on Windows, Linux, and macOS (with prebuilt `linux-x86_64`, `linux-aarch64`, `macos-arm64`, and `windows-x86_64` release archives) — combining the **Wallet** and **Compute / Node** *(shown as `Miner & Node` in the tab bar)* in a single tabbed console application.

## Highlights

- **Native Desktop Application Container & System Tray (`--app` / `--tui`):** Launches as a native Windows or Linux desktop window with a live system-tray ("Hidden Icons" / `StatusNotifierItem`) indicator and zero third-party dependencies. Closing the window (`X` or `[q]`) hides it to the system tray while your background compute node keeps running and earning XCR — click the tray icon (or relaunch) to reopen anytime, or right-click **Quit (Stop Miner & Exit)** (`Shift+Q`) to cleanly stop mining and exit. Automatically falls back to the classic in-terminal TUI over SSH, pipes, or `--tui`.
- **Single Unified App (`xcr-console`):** Combines **Wallet** and **Compute / Node** (`Miner & Node` tab) into one executable with instant `[Tab]` (or `[` / `]` or mouse click) tab switching — mirroring Credits Desktop. Powered by a zero-dependency, `#![forbid(unsafe_code)]` Ratatui-inspired immediate-mode layout and widget engine (`xcr_console_render::tui`).
- **Always-Live by Default:** Continuous 40-FPS real-time interface (`25 ms` frame budget) with live network telemetry, wallet balance & sparkline history, node log tailing, and the Credits websites' vertical `∀` + mathematical glyph rain backdrop.
- **Native OS Event Engine:** Direct Win32 Console & Process APIs (`ReadConsoleInputW`, `GetConsoleScreenBufferInfo`, `OpenProcess`) on Windows and POSIX `termios` / `poll` / `ioctl` / `sigaction` / `kill` on Linux and macOS — zero-subprocess PID inspection on Windows and Linux (`/proc`), with a `/bin/ps` fallback on macOS/BSD, no `powershell.exe`, `tasklist.exe`, or `stty` calls, and no third-party crates.
- **Double-Buffered Cell Diffing:** Emits ANSI TrueColor updates only for cells that changed since the previous frame inside synchronized-output blocks (`?2026h` / `?2026l`).
- **Full Headless Server & P2P Self-Update Parity:** Includes 1:1 `xcr-headless-node` hooks (`peer`, `daemon`, `genesis-status`, `compact-wal`, `repair-wal`, `self-check`, `release-suite`, `constitution-report`, `shadow-replay`, `gpu-worker`, and boot-rollback watchdog), so a single binary can run under `systemd` on headless Linux servers / VPS nodes (joining the zero-seed BitTorrent Mainline DHT + LAN mesh, with optional `--seed` / `XCR_SEED_PEERS` overrides) AND open the live TUI over SSH.

## Usage

```text
# Interactive Desktop App & live TUI ([Tab] switches Wallet <-> Compute / Node ("Miner & Node" tab))
xcr-console                        Open on the Wallet tab (native desktop window + tray on desktop; TUI over SSH)
xcr-console --node                 Open directly on the Compute / Node tab (--miner alias kept)
xcr-console --app                  Force native desktop application container + system tray ("Hidden Icons")
xcr-console --tui                  Force classic in-terminal TUI without opening a desktop window

# Desktop & CLI shortcuts
xcr-console start                  Start the background compute node and return
xcr-console stop                   Stop the background compute node
xcr-console status                 Print "running pid=N" or "stopped"
xcr-console address                Print the wallet's receive address
xcr-console balance                Print the wallet's balance

# Headless server / systemd & maintenance (drop-in for retired xcr-headless-node; binds dual-stack [::]:9501 by default)
xcr-console peer --testnet --bind [::]:9501 --data-dir /root/testnet-peer --mainnet-data-dir /root/mainnet-peer
xcr-console network testnet-pinned Opt out of automatic 2027-01-01 Mainnet cutover (or --stay-on-testnet / XCR_PIN_TESTNET=1)
xcr-console genesis-status         Show Mainnet Fair-Launch Genesis Gate & Bitcoin checkpoint status
xcr-console compact-wal            Losslessly compact credit.wal into one verified checkpoint
xcr-console repair-wal             Cut a mid-file damaged WAL at the damage
xcr-console self-check             Verify cryptographic & runtime self-checks
xcr-console release-suite          Recompute pinned wire messages, WAL records & fee splits
```

*(Note on `genesis-status` & automatic Mainnet cutover: Mainnet Fair-Launch Genesis is `2027-01-01T00:00:00Z` (`MAINNET_GENESIS_UNIX = 1_798_761_600`, chain ID `xcr-mainnet-2027`); see [RELEASE_AND_OPERATIONS.md](../../../docs/RELEASE_AND_OPERATIONS.md) §5. Nodes default to binding dual-stack `[::]:9501` and automatically cut over from Testnet to Mainnet at `2027-01-01T00:00:00Z` (using `--mainnet-data-dir` when specified for headless `peer` runs). To opt out and stay on Testnet, pass `--stay-on-testnet`, run `xcr-console network testnet-pinned`, or set `XCR_PIN_TESTNET=1`. Select or override the active network with `CREDITS_NETWORK=mainnet|testnet|devnet`. Set `XCR_LOG_FORMAT=json` on headless `peer`/`daemon` runs for single-line structured JSON log output.)*

Data lives under `CREDITS_HOME` when set (with optional `CREDITS_NODE_DIR` override), otherwise `%LOCALAPPDATA%\Credits` on Windows and `$XDG_DATA_HOME/credits` or `~/.local/share/credits` on Linux and macOS, with per-network node directories `node-{testnet,mainnet,devnet}` (`node-testnet`, `node-mainnet`, `node-devnet`) — safely validating and auto-attaching to `/root/mainnet-peer` (Mainnet), `/root/testnet-peer` (practice network), or `/var/lib/credits/node` on Linux servers when present and ownership/permission checks pass.

## Security & Audit Posture

- **Pre-Launch Audit Status:** Credits (`XCR`) and `xcr-console` are undergoing pre-launch internal security hardening, fuzzing, differential testing, and formal verification ahead of the `2027-01-01T00:00:00Z` Mainnet Fair-Launch Genesis. **No external third-party cryptography or protocol audit has been completed yet**; review the live threat model, verification coverage, and responsible disclosure policy in [SECURITY.md](../../../docs/SECURITY.md) before entrusting production funds.
- **Hand-Rolled Zero-Dependency Cryptography Disclosure:** To eliminate third-party `crates.io` supply-chain risk (`cargo deny check` enforces zero external registry crates), all cryptographic primitives linked from [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) (`xcr-crypto`, `xcr-bulletproofs`, `xcr-stark`, `xcr-stark-circuits`) — including SHA-256, SHA-3/SHAKE, BLAKE2b, Argon2id, ChaCha20-Poly1305, Curve25519/X25519, ML-DSA, ML-KEM, SLH-DSA-256s, FORS, WOTS+, Bulletproofs, and STARK verifiers — are **custom pure-Rust implementations** written and maintained in-house and validated against NIST CAVP / RFC golden vectors and differential harnesses rather than third-party crates. Full cryptographic constructions and wire specifications are documented in [PROTOCOL_SPEC.md](../../../docs/PROTOCOL_SPEC.md).
- **Memory & Terminal Safety Boundary:** `xcr-console` isolates all Win32/POSIX FFI inside `xcr-console-sys` (`#![deny(unsafe_op_in_unsafe_fn)]`, `#![warn(clippy::undocumented_unsafe_blocks)]`), enforces `#![forbid(unsafe_code)]` across the other 5 crates, denies `unwrap_used`/`expect_used`/`panic` in production code, redacts viewing keys and decrypted memos in `Debug` output with volatile zeroization on `Drop`, compares wallet passphrases and duress PINs in length-hiding constant time, and strips ANSI/OSC/BiDi escape sequences from all untrusted strings before terminal output.

## Workspace layout

This directory (`core/crates/xcr-console/` inside [`stkeights/credits`](https://github.com/stkeights/credits)) holds the 6-crate unified terminal UI, CLI, and server entrypoint workspace. It depends strictly downward on [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) (14 deterministic `#![no_std]` rules, crypto, proof, consensus, ledger, wire, and contract crates) and sibling `core/crates/*` runtime crates (25 total crates in `core/Cargo.toml`), with zero third-party `crates.io` dependencies enforced by `deny.toml`.

Every console crate lives under `crates/` and is named `xcr-console-*`, layered bottom-up (each crate only depends on the ones above it):

| Crate | Responsibility | `unsafe` |
| --- | --- | --- |
| `xcr-console-sys` | Win32 console/process FFI, POSIX `termios`/`poll`/`kill`, VT input decoder, secret prompt, terminal-text sanitizer | only crate allowed |
| `xcr-console-render` | Website palette, `∀` rain backdrop, cell `Canvas`, differential `ScreenPainter`, formatting widgets | forbidden |
| `xcr-console-node` | Data-dir `Layout`, node lifecycle, live telemetry, headless `peer`/`daemon`/self-update hooks, WAL tools | forbidden |
| `xcr-console-wallet` | Sealed `wallet.xcr`, recovery words, addresses, balance, payments, reward binding | forbidden |
| `xcr-console-ui` | Pure zero-I/O `Wallet` and Compute / Node (`Miner & Node`) tab views plus modal overlay | forbidden |
| `xcr-console` | The binary: CLI routing, app state, action dispatch, modal state machine, event loop | forbidden |

How the workspace layers fit together is documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Verification and release packaging notes live in [docs/testing.md](docs/testing.md). Protocol, economics, and cryptography specifications live in the [monorepo documentation hub](../../../docs/).

## Build and install from source

Requires Rust 1.100.0+ (pinned in `rust-toolchain.toml` and enforced by `credits-protocol`'s `rust-version = "1.100.0"`).

```bash
# Linux / macOS (builds release binary from stkeights/credits core/ workspace)
git clone https://github.com/stkeights/credits.git
cd credits/core/crates/xcr-console
sh install.sh
```

```powershell
# Windows (builds release binary and installs to %LOCALAPPDATA%\Credits\bin\xcr-console.exe)
git clone https://github.com/stkeights/credits.git
cd credits\core\crates\xcr-console
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

## Licence

Source code is licensed under [`AGPL-3.0-only`](LICENSE) (see [`LICENSING.md`](LICENSING.md)). Use of the **Credits**, **Credits Console**, and **XCR** names and the `∀` mark is governed by [`TRADEMARK.md`](TRADEMARK.md).
