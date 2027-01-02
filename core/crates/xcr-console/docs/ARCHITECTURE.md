# Credits (`XCR`) Console Architecture Standard

**Applies to:** `core/crates/xcr-console` inside `stkeights/credits` · **Status:** active · **Mainnet genesis:** `2027-01-01T00:00:00Z` (`MAINNET_GENESIS_UNIX = 1_798_761_600`, chain ID `xcr-mainnet-2027`)

This standard sets out how `xcr-console` fits into the Credits (`XCR`) repository topology (`stkeights/credits` → `stkeights/credits-protocol`), which way crates may depend, and where each change belongs. See the canonical [testing standard](../../../../docs/TESTING.md), [coding standards](../../../../docs/CODING_STANDARDS_AND_HARDENING.md), and [post-launch change boundaries](../../../../docs/POST_LAUNCH_CHANGE_BOUNDARIES.md).

---

## 1. Unified Monorepo Topology

Credits ships two strictly layered Rust workspaces with **zero** third-party `crates.io` dependencies (enforced via `deny.toml` and `xcr-claims`):

1. **`stkeights/credits-protocol`** (14 crates, layers 0–2, permanently frozen at Mainnet Epoch-0 commit `4c2076e` for v1): deterministic `#![no_std]` primitives, cryptography, proofs, consensus, ledger state, wire messages, contracts, and Sans-I/O drivers. No OS I/O sockets/files and zero third-party crates.
2. **`stkeights/credits` (`core/`)** (25 crates, layers 3–5): OS/socket/disk runtime, WAL store, P2P transport, node, executor, self-update, SIMD backend (`xcr-crypto-simd`), SDK, wallet, CLI, verification suites (`xcr-claims`, `xcr-testnet`, `xcr-sim`), and the 6-crate `xcr-console` standalone 40-FPS terminal TUI, CLI, and headless server binary.

```text
core/crates/xcr-console/
├── crates/                                 layer 5, six crates (zero crates.io deps)
│   ├── xcr-console-sys/                    OS terminal/process/clipboard/desktop-window+tray FFI edge (ONLY crate allowing unsafe)
│   ├── xcr-console-render/                 palette (True/256/16/Mono/Plain), ∀ rain backdrop, Canvas, Ratatui-style tui widgets/layout, diff ScreenPainter
│   ├── xcr-console-node/                   Layout, lifecycle, telemetry, readiness, headless server hooks
│   ├── xcr-console-wallet/                 wallet creation/recovery, shielded/stealth/watch-only ops
│   ├── xcr-console-ui/                     pure zero-I/O state-aware Wallet & Miner/Node views, hit-testing + wrapped modals
│   └── xcr-console/                        binary entrypoint (SIMD startup init, CLI, Desktop Container + 40-FPS TUI, searchable palette)
└── docs/
    ├── ARCHITECTURE.md                     this document
    └── testing.md                          console test layers
```

## 2. Strictly Downward Dependencies & `unsafe` Policy

Dependencies flow strictly downward: `xcr-console` → `{xcr-console-ui, xcr-console-wallet, xcr-console-node, xcr-console-render, xcr-console-sys}` → `xcr-core` crates → `stkeights/credits-protocol`.

- `unsafe_code = "forbid"` is set at the workspace level and enforced in 5 of 6 console crates.
- `xcr-console-sys` is the **only** console crate allowed to contain `unsafe` (Win32 `kernel32`/`user32`/`gdi32`/`shell32` console, process, clipboard, native desktop window, and `Shell_NotifyIconW` tray FFI, plus POSIX `termios`/`poll`/`ioctl`/`sigaction`/`kill`; the Linux desktop container + D-Bus `StatusNotifierItem` client inside `desktop::linux` is 100% safe `#![forbid(unsafe_code)]` Rust over `UnixStream`).
- `[profile.release]` enables `overflow-checks = true`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, and `strip = "symbols"`.
- All consensus formulas, wire codecs, `XCRWAL02` frame decoders, `XCRSCUR1`/`XCRSEED1`/`XCRWCH01` formats, update-ABI CLI flags, and `unix_o_nofollow()` flags are delegated directly to `credits-protocol` and `core/` — never duplicated in `xcr-console`.

## 3. Interactive UX Capabilities
- **Native Desktop Application Container & System Tray ("Hidden Icons"):** On interactive Windows and Linux desktops (or explicitly via `--app` / `--window`), `xcr-console` launches inside a native OS window with mouse click/scroll support, single-instance focus/restore, and a system-tray icon (`Shell_NotifyIconW` on Windows; pure-Rust X11 + D-Bus `StatusNotifierItem` on Linux). Clicking the window `X` (or `[q]`) hides the window to Hidden Icons while keeping background mining active; choosing **Quit (Stop Miner & Exit)** from the tray menu (or `Shift+Q` / Command Palette) cleanly stops the local background miner before exiting. Over SSH, CI, pipes, or `--tui`, it runs seamlessly as an in-terminal TUI.
- **Zero-Dep Ratatui-Style Widget & Layout Engine (`xcr_console_render::tui`):** Clean-room, `#![forbid(unsafe_code)]` immediate-mode layout solver (`Layout`, `Constraint`) and composable widget suite (`Widget`, `StatefulWidget`, `Block`, `Tabs`, `Table`, `List`, `Gauge`, `Sparkline`, `Paragraph`, `Clear`, `Style`/`Modifier`) targeting the shared `Canvas` cell grid for identical rendering in both the desktop container and terminals.
- **40-FPS Differential Renderer** with idle frame-rate throttling and automatic capability detection (TrueColor on Windows Terminal/VS Code/modern TTYs; `Ansi256`/`Ansi16` fallback on legacy `conhost.exe`; `Monochrome` for `NO_COLOR=1`).
- **Native Clipboard & Paste**: `Ctrl+V` paste and multi-line paste-burst bracketing on Windows (`CF_UNICODETEXT` + `ReadConsoleInputW`) and Unix (`pbcopy`/`pbpaste`, `wl-copy`/`wl-paste`, `xclip`, `xsel`, with OSC-52 fallback).
- **State-Aware Actions & Searchable Command Palette**: Wallet footer adapts to `Missing`, `Locked`, and `Open`; `[?]` Command Palette supports live type-to-filter search with exact viewport scroll tracking; `[l]` Node Log Viewer supports live level filtering (`All` / `Warn+Err` / `Errors`) and `[r]` refresh; Receive modal supports per-item copy (`[1]` handle, `[2]` short code, `[3]` address, `[4]` shielded URI, `[c]` primary).
