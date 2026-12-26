# `xcr-console` — Agent Instructions (TUI, Wallet & Headless Server)

`xcr-console` is the unified Day-1 40-FPS terminal wallet, compute/node runner, and headless server (`xcr-console peer`), structured as **6 crates** (`xcr-console-sys`, `xcr-console-render`, `xcr-console-node`, `xcr-console-wallet`, `xcr-console-ui`, `xcr-console`) inside the consolidated `xcr-core` Cargo workspace with zero third-party Rust dependencies.

**Required reading:**
- [CONTRIBUTING.md](CONTRIBUTING.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/testing.md](docs/testing.md)
- [Coding Standards & Hardening](https://github.com/xcr-org/.github/blob/main/docs/CODING_STANDARDS_AND_HARDENING.md) *(local workspace: `../../../.github/docs/CODING_STANDARDS_AND_HARDENING.md`)*
- [Post-Launch Change Boundaries](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md) *(local workspace: `../../../.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`)*

---

## 1. Zero-Duplication Delegation & Headless Upgrade-ABI Parity

1. **Delegate All Headless & Upgrade-ABI Hooks:**
   - `--self-check`, `--constitution-report`, `--shadow-replay`, `--release-suite` / `release-suite`, `compact-wal`, `repair-wal`, `genesis-status`, and `gpu-worker` MUST delegate 100% through `xcr-node`, `xcr-self-update`, `xcr-wal-store`, `xcr-gpu-sys::worker`, `xcr-consensus`, `xcr_wire_protocol::update_abi`, and `xcr_state::disk_formats`.
   - NEVER manually parse `XCRWAL02` frames in `xcr-console-node` (e.g., `readiness.rs`), and NEVER break stdout schemas or flags expected by already-deployed binaries (`[UPGRADE-ABI-FROZEN]`).
2. **Delegate All Wallet, Custody & Protocol Logic:**
   - All keystore (`XCRENC06`), watch-descriptor (`xcrwatch1:` / `XCRWCH01`), stealth cursor (`XCRSCUR1`), pairing (`xcrpair2:` / `xcrpaired2:`; legacy V1 `xcrpair1:` / `xcrpaired1:` rejected), handle TOFU, and payment codecs MUST delegate to `xcr-wallet`, `xcr-sdk`, and `xcr-protocol`.
   - Mainnet launches at `2027-01-01T00:00:00Z` (`MAINNET_GENESIS_UNIX = 1_798_761_600`) with **all Genesis features enabled**. Ensure Send, Receive, Balance, Stealth V3, shielded pool, key rotation (persisting explicit rotated `account_address`), TOFU handle key-change approval UX, and OpenCL GPU worker support (on both Linux and Windows) work end-to-end without stubbing or de-scoping.

---

## 2. Boot Watchdog, Binary Swap & Multi-Profile / Layout Safety

1. **Linux & Windows Self-Update Rollback Safety:**
   - **Capture `std::env::current_exe()` BEFORE unlinking or swapping the running binary** (`xcr-console-node/src/headless.rs`). On Linux, unlinking first causes `/proc/self/exe` to return `"<path> (deleted)"` → `ENOENT` on re-exec!
   - **Release `node.lock` BEFORE spawning the updated binary** on Windows so the child process can acquire the lock cleanly.
   - Delegate swap authorization strictly to `xcr-self-update`'s sealed `MaySwapBinary` path.
2. **Single Unified `Layout` Across TUI & CLI:**
   - TUI `[1] Start` / `[2] Stop` (`actions.rs`) and CLI `start` / `stop` / `status` (`cli.rs`) MUST resolve the exact same attached server `Layout`.
   - **Shared-host auto-attach verification (`layout.rs`):** Before attaching to `/var/lib/credits/node` or `/root/*-peer`, verify directory ownership, non-symlink safety (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`), and `network.txt` match (`mainnet` vs `testnet`).
3. **Network Isolation & Clean Cutover:**
   - Scope `node.log`, lockfiles, PID tracking, and admin cookies strictly per network (`mainnet` vs `testnet`).
   - Explicitly track the running node's network across the `2027-01-01T00:00:00Z` launch cutover so running Testnet nodes are never orphaned or cross-attached to Mainnet logs. Never write unit tests with wall-clock time bombs tied to `2027-01-01`.
4. **No Silent Truncation in Watch-Only Scans:**
   - `xcr-console-wallet/src/watch_only.rs` MUST paginate stealth scans to completion (never silently stop after 64 batches while `has_more == true`), or return an explicit truncation error so cold treasury balances and CSV exports are never silently under-reported.
5. **No Panics or Silent Error Drops:** Never `.unwrap()`, `.expect()`, or `let _ =` on custody/wallet/policy writes or untrusted node RPC responses. When updating wallet ownership (`force_owner`), keep `pay_to.policy` consistent.

---

## 3. Terminal Sanitization, Input Safety & `unsafe_code` Boundary

1. **Single Canonical Terminal Sanitizer (`xcr-console-sys`):**
   - Keep ONE canonical terminal text sanitizer in `xcr-console-sys` (never duplicate `sanitize.rs` in `xcr-console-ui`).
   - Sanitize **every** untrusted string (handles, stealth memos, peer addresses, log lines, RPC errors, payment URIs) for ANSI CSI/OSC escape sequences, C0/C1 control codes, and Unicode BiDi override/isolate characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200E`, `U+200F`, `U+061C`) before rendering to the cell canvas or stdout/stderr.
2. **Secret Memory & Input Hygiene (`xcr-console-sys`):**
   - Zeroize passphrase, mnemonic, and seed buffers on drop; avoid unzeroized `Vec` reallocations on long secrets; wipe input event slots completely without leaving secret bytes in enum padding; never accept or pass secrets via CLI argv.
   - Ensure the VT/UTF-8 input decoder (`ansi_input.rs`) handles split multi-byte UTF-8 sequences cleanly without dropping `Ctrl-C` or ANSI control keys.
   - On non-Linux Unix targets, implement proper PID/cmdline verification rather than returning `true` unconditionally.
3. **Strict Layering & `unsafe_code` Boundary:**
   - `unsafe_code = "forbid"` applies to **5 of the 6 crates** (`xcr-console-render`, `xcr-console-node`, `xcr-console-wallet`, `xcr-console-ui`, `xcr-console`). Only `xcr-console-sys` may call Win32/POSIX terminal & process FFI behind safe Rust wrappers.
   - Keep `xcr-console-ui` 100% zero-I/O (pure rendering & modal state).

---

## 4. Dependencies, Pinning & Verification Commands

- **Zero external crates:** `xcr-core/Cargo.lock` may reference ONLY `xcr-org/xcr-protocol` (zero `registry+` crates) and must pass `cargo deny check` (`deny.toml`).
- **Commit pinning & local dev:** Release manifests in `xcr-core/Cargo.toml` and `xcr-core/contrib/repro/*.rev` MUST pin explicit 40-hex commit SHAs (never `HEAD` on tags). Use `.cargo/local-patch.toml` for local offline multi-repo iteration.

```sh
# Linux / macOS (run from xcr-core workspace root)
! grep '^source =' Cargo.lock | grep -v 'github.com/xcr-org/'
cargo deny check
cargo fmt --all -- --check
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo test --offline -p xcr-console-sys -p xcr-console-render -p xcr-console-node -p xcr-console-wallet -p xcr-console-ui -p xcr-console
```

```powershell
# Windows PowerShell 5.1 (run from xcr-core workspace root via VS 2022 MSVC vcvars64.bat)
Select-String -Path .\Cargo.lock -Pattern '^source =' | Where-Object { $_.Line -notmatch 'github\.com/xcr-org/' }
cmd /c '"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && cargo fmt --all -- --check && cargo clippy --offline --workspace --all-targets -- -D warnings && cargo test --offline -p xcr-console-sys -p xcr-console-render -p xcr-console-node -p xcr-console-wallet -p xcr-console-ui -p xcr-console'
```

Never run `git commit` or `git push` unless explicitly instructed.
