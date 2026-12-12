# xcr-console

Unified 60-FPS, zero-dependency Rust terminal user interface (TUI) for Credits (`XCR`) on Windows and Linux — combining the **Wallet** and **Miner / Node** in a single tabbed console application.

## Highlights

- **Single Unified App (`xcr-console`):** Combines **Wallet** and **Miner / Node** into one executable with instant `[Tab]` (or `[` / `]`) tab switching — mirroring Credits Desktop. Closing the window leaves your background miner/node running and earning XCR.
- **Always-Live by Default:** Continuous 40–60 FPS real-time interface with live network telemetry, wallet balance & sparkline history, node log tailing, and the Credits websites' vertical `∀` + mathematical glyph rain backdrop.
- **Native OS Event Engine (Zero Subprocesses):** Direct Win32 Console & Process APIs (`ReadConsoleInputW`, `GetConsoleScreenBufferInfo`, `OpenProcess`) on Windows and POSIX `termios` / `poll` / `ioctl` on Linux — no `powershell.exe`, `tasklist.exe`, or `stty` calls, and no third-party crates.
- **Double-Buffered Cell Diffing:** Emits ANSI TrueColor updates only for cells that changed since the previous frame inside synchronized-output blocks (`?2026h` / `?2026l`).
- **Full Headless Server & P2P Self-Update Parity:** Includes 1:1 `xcr-headless-node` hooks (`peer`, `daemon`, `genesis-status`, `compact-wal`, `repair-wal`, `self-check`, `release-suite`, `constitution-report`, `shadow-replay`, `gpu-worker`, and boot-rollback watchdog), so a single binary can run under `systemd` on cloud seed droplets AND open the live TUI over SSH.

## Usage

```text
# Interactive live TUI ([Tab] switches Wallet <-> Miner & Node)
xcr-console                        Open on the Wallet tab
xcr-console --miner                Open directly on the Miner & Node tab

# Desktop & CLI shortcuts
xcr-console start                  Start the background miner/node and return
xcr-console stop                   Stop the background miner/node
xcr-console status                 Print "running pid=N" or "stopped"
xcr-console address                Print the wallet's receive address
xcr-console balance                Print the wallet's balance

# Cloud / systemd server & maintenance (drop-in for xcr-headless-node)
xcr-console peer --testnet --bind 0.0.0.0:9501 --data-dir /root/testnet-peer
xcr-console genesis-status         Show 1 January 2027 Fair-Launch Genesis Gate status
xcr-console compact-wal            Losslessly compact credit.wal into one verified checkpoint
xcr-console repair-wal             Cut a mid-file damaged WAL at the damage
xcr-console self-check             Verify cryptographic & runtime self-checks
xcr-console release-suite          Recompute pinned wire messages, WAL records & fee splits
```

Data lives under `CREDITS_HOME` when set (with optional `CREDITS_NODE_DIR` override), otherwise `%LOCALAPPDATA%\Credits` on Windows and `$XDG_DATA_HOME/credits` or `~/.local/share/credits` on Linux (auto-attaching to `/root/testnet-peer` on seed droplets when present).

## Workspace layout

This repository is the console and the node it links. `core/` is the node, wallet, and network crates. The protocol crates live in [`xcr-protocol`](https://github.com/xcr-org/xcr-protocol) and are pinned by commit, so a change to the console does not change a rule.

Every console crate lives under `crates/` and is named `xcr-console-*`, layered bottom-up (each crate only depends on the ones above it):

| Crate | Responsibility | `unsafe` |
| --- | --- | --- |
| `xcr-console-sys` | Win32 console/process FFI, POSIX `termios`/`poll`/`kill`, VT input decoder, secret prompt, terminal-text sanitizer | only crate allowed |
| `xcr-console-render` | Website palette, `∀` rain backdrop, cell `Canvas`, differential `ScreenPainter`, formatting widgets | forbidden |
| `xcr-console-node` | Data-dir `Layout`, node lifecycle, live telemetry, headless `peer`/`daemon`/self-update hooks, WAL tools | forbidden |
| `xcr-console-wallet` | Sealed `wallet.xcr`, recovery words, addresses, balance, payments, reward binding | forbidden |
| `xcr-console-ui` | Pure zero-I/O `Wallet` and `Miner & Node` tab views plus modal overlay | forbidden |
| `xcr-console` | The binary: CLI routing, app state, action dispatch, modal state machine, event loop | forbidden |

How those workspaces depend on each other is [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Which GitHub workflow runs which test layer is [docs/testing.md](docs/testing.md). Protocol, economics, and cryptography notes live in [`xcr-core` `docs/`](https://github.com/xcr-org/xcr-core/tree/main/docs). The rules crates are the pinned [`xcr-protocol`](https://github.com/xcr-org/xcr-protocol) checkout.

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

Source code is licensed under [`Apache-2.0`](LICENSE). Use of the **Credits** and **XCR** names and the `∀` mark is governed by [`TRADEMARK.md`](TRADEMARK.md).
