# `xcr-console` — Local Subsystem Guide (TUI, Wallet & Headless Server)

> Sharded rules for the 6 console crates (`xcr-console-sys`, `xcr-console-render`, `xcr-console-node`, `xcr-console-wallet`, `xcr-console-ui`, `xcr-console`). See root [`../../AGENTS.md`](../../AGENTS.md) for workspace-wide policy.

## Local Commands (Run from `xcr-core` Root)

- **Targeted Tests:** `cargo test --offline -p xcr-console-sys -p xcr-console-render -p xcr-console-node -p xcr-console-wallet -p xcr-console-ui -p xcr-console`
- **Dev TUI:** `cargo run --offline -p xcr-console`

## Local Invariants & Landmines

- **Zero-Duplication Delegation:** Delegate all headless/upgrade-ABI hooks (`--self-check`, `--constitution-report`, `--shadow-replay`, `release-suite`, `compact-wal`, `repair-wal`, `genesis-status`, `gpu-worker`) and wallet/custody codecs (`XCRENC06`, `xcrwatch1:`, `XCRSCUR1`, `xcrpair2:`) to `xcr-node`, `xcr-self-update`, `xcr-wal-store`, `xcr-wallet`, `xcr-sdk`, and `xcr-protocol`. Never manually parse `XCRWAL02` frames or break `[UPGRADE-ABI-FROZEN]` stdout schemas.
- **Self-Update & Swap Ordering:** Capture `std::env::current_exe()` **before** unlinking/swapping binaries on Linux (prevents `/proc/self/exe` `(deleted)` `ENOENT`); release `node.lock` **before** spawning updated binaries on Windows; route swaps exclusively through `xcr-self-update`'s sealed `MaySwapBinary`.
- **Unified `Layout` & Network Isolation:** TUI `[1] Start`/`[2] Stop` and CLI `start`/`stop`/`status` must resolve the identical `Layout`. Verify directory ownership, non-symlink safety (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`), and `network.txt` match before auto-attaching; scope `node.log`, lockfiles, PIDs, and `admin.cookie` per network across the `2027-01-01T00:00:00Z` cutover.
- **Terminal & Secret Memory Hygiene:** Keep ONE canonical ANSI/OSC/BiDi sanitizer in `xcr-console-sys` and sanitize every untrusted string before rendering. Keep `EventRing` fixed-capacity (no unzeroized reallocations), pass seeds by reference, zeroize secret buffers on drop, and paginate watch-only stealth scans without silent truncation.
- **`unsafe_code` Boundary:** `unsafe_code = "forbid"` applies to 5 of 6 crates (only `xcr-console-sys` wraps Win32/POSIX terminal & process FFI). Keep `xcr-console-ui` 100% zero-I/O.
