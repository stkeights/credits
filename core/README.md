# xcr-console

Unified 40-FPS, zero-dependency Rust terminal user interface (TUI) for Credits (`XCR`) on Windows and Linux — combining the **Wallet** and **Compute / Node** *(shown as `Miner & Node` in the tab bar)* in a single tabbed console application.

## Highlights

- **Single Unified App (`xcr-console`):** Combines **Wallet** and **Compute / Node** (`Miner & Node` tab) into one executable with instant `[Tab]` (or `[` / `]`) tab switching — mirroring Credits Desktop. Closing the window leaves your background compute node running and earning XCR.
- **Always-Live by Default:** Continuous 40-FPS real-time interface (`25 ms` frame budget) with live network telemetry, wallet balance & sparkline history, node log tailing, and the Credits websites' vertical `∀` + mathematical glyph rain backdrop.
- **Native OS Event Engine (Zero Subprocesses):** Direct Win32 Console & Process APIs (`ReadConsoleInputW`, `GetConsoleScreenBufferInfo`, `OpenProcess`) on Windows and POSIX `termios` / `poll` / `ioctl` on Linux — no `powershell.exe`, `tasklist.exe`, or `stty` calls, and no third-party crates.
- **Double-Buffered Cell Diffing:** Emits ANSI TrueColor updates only for cells that changed since the previous frame inside synchronized-output blocks (`?2026h` / `?2026l`).
- **Full Headless Server & P2P Self-Update Parity:** Includes 1:1 `xcr-headless-node` hooks (`peer`, `daemon`, `genesis-status`, `compact-wal`, `repair-wal`, `self-check`, `release-suite`, `constitution-report`, `shadow-replay`, `gpu-worker`, and boot-rollback watchdog), so a single binary can run under `systemd` on cloud seed droplets AND open the live TUI over SSH.

## Usage

```text
# Interactive live TUI ([Tab] switches Wallet <-> Compute / Node ("Miner & Node" tab))
xcr-console                        Open on the Wallet tab
xcr-console --node                 Open directly on the Compute / Node tab (--miner alias kept)

# Desktop & CLI shortcuts
xcr-console start                  Start the background compute node and return
xcr-console stop                   Stop the background compute node
xcr-console status                 Print "running pid=N" or "stopped"
xcr-console address                Print the wallet's receive address
xcr-console balance                Print the wallet's balance

# Cloud / systemd server & maintenance (drop-in for retired xcr-headless-node)
xcr-console peer --testnet --bind 0.0.0.0:9501 --data-dir /root/testnet-peer
xcr-console genesis-status         Show Mainnet Fair-Launch Genesis Gate & Bitcoin checkpoint status
xcr-console compact-wal            Losslessly compact credit.wal into one verified checkpoint
xcr-console repair-wal             Cut a mid-file damaged WAL at the damage
xcr-console self-check             Verify cryptographic & runtime self-checks
xcr-console release-suite          Recompute pinned wire messages, WAL records & fee splits
```

*(Note on `genesis-status`: Mainnet Fair-Launch Genesis is `2027-01-01T00:00:00Z` (`MAINNET_GENESIS_UNIX = 1_798_761_600`, chain ID `xcr-mainnet-2027`); see [RELEASE_AND_OPERATIONS.md](https://github.com/xcr-org/.github/blob/main/docs/RELEASE_AND_OPERATIONS.md) §5.)*

Data lives under `CREDITS_HOME` when set (with optional `CREDITS_NODE_DIR` override), otherwise `%LOCALAPPDATA%\Credits` on Windows and `$XDG_DATA_HOME/credits` or `~/.local/share/credits` on Linux — safely validating and auto-attaching to `/root/mainnet-peer` (Mainnet), `/root/testnet-peer` (practice network), or `/var/lib/credits/node` on Linux servers when present and ownership/permission checks pass.

## Workspace layout

This repository (`xcr-console`) holds the 6-crate unified terminal UI, CLI, and server entrypoint workspace. It depends strictly downward on the canonical split repositories [`xcr-protocol`](https://github.com/xcr-org/xcr-protocol) (14 deterministic `#![no_std]` rules, crypto, proof, consensus, ledger, wire, and contract crates) and [`xcr-core`](https://github.com/xcr-org/xcr-core) (node, wallet, executor, P2P, WAL, secrets, SIMD, and release crates), with zero third-party `crates.io` dependencies enforced by `deny.toml`.

Every console crate lives under `crates/` and is named `xcr-console-*`, layered bottom-up (each crate only depends on the ones above it):

| Crate | Responsibility | `unsafe` |
| --- | --- | --- |
| `xcr-console-sys` | Win32 console/process FFI, POSIX `termios`/`poll`/`kill`, VT input decoder, secret prompt, terminal-text sanitizer | only crate allowed |
| `xcr-console-render` | Website palette, `∀` rain backdrop, cell `Canvas`, differential `ScreenPainter`, formatting widgets | forbidden |
| `xcr-console-node` | Data-dir `Layout`, node lifecycle, live telemetry, headless `peer`/`daemon`/self-update hooks, WAL tools | forbidden |
| `xcr-console-wallet` | Sealed `wallet.xcr`, recovery words, addresses, balance, payments, reward binding | forbidden |
| `xcr-console-ui` | Pure zero-I/O `Wallet` and Compute / Node (`Miner & Node`) tab views plus modal overlay | forbidden |
| `xcr-console` | The binary: CLI routing, app state, action dispatch, modal state machine, event loop | forbidden |

How the split workspaces (`xcr-console` → `xcr-core` → `xcr-protocol`) depend on each other is documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Which GitHub workflows run verification and release packaging is documented in [docs/testing.md](docs/testing.md). Protocol, economics, and cryptography specifications live in the [organisation document library](https://github.com/xcr-org/.github/tree/main/docs).

## Build and install from source

Requires Rust 1.88+ (`rust-toolchain.toml` pins `1.100.0`).

```bash
# Linux (builds release binary and installs to ~/.local/bin/xcr-console)
git clone https://github.com/xcr-org/xcr-console.git
cd xcr-console
sh install.sh
```

```powershell
# Windows (builds release binary and installs to %LOCALAPPDATA%\Credits\bin\xcr-console.exe)
git clone https://github.com/xcr-org/xcr-console.git
cd xcr-console
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

## Licence

Source code is licensed under [`Apache-2.0`](LICENSE) (see [`LICENSING.md`](LICENSING.md)). Use of the **Credits**, **Credits Console**, and **XCR** names and the `∀` mark is governed by [`TRADEMARK.md`](TRADEMARK.md).
