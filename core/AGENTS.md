# xcr-core

> Thin 25-crate zero-external-dep Rust runtime, P2P node, WAL store, wallet, SDK, CLI, TUI console (`crates/xcr-console`), and ceremony keys (`crates/xcr-keys`) around read-only `xcr-protocol`.

- **Stack:** Rust 2024 (`rust-version = "1.100.0"`, zero `crates.io` deps — only `xcr-org/xcr-protocol` in `Cargo.lock`), Windows VS 2022 MSVC + static `x86_64-unknown-linux-musl` cross-builds
- **Single Source of Truth:** This file and `.agents/` govern all coding agents. Check `.agents/handoff.md` (if present) and any local `AGENTS.md` in subdirectories you touch.

## Commands

| Task | Command |
| :--- | :--- |
| Install | `.\scripts\enable-local-patch.ps1 (local dev) · .\scripts\pin-revs.ps1 (before PR/release)` |
| Dev | `cargo run --offline -p xcr-console` |
| Single Test | `cargo test --offline -p <crate> <test_name> -- --nocapture` |
| Affected / Package Test | `cargo test --offline -p <crate> && cargo test --offline -p xcr-claims` |
| Full Test | `cargo test --offline --workspace && cargo run --offline -p xcr-claims -- report --require-launch` |
| Lint / Format | `cargo fmt --all -- --check && cargo clippy --offline --workspace --all-targets -- -D warnings && cargo deny check` |
| Typecheck | `cargo check --offline --workspace --all-targets` |
| Build | `cargo build --offline --workspace --release` |

## Boundaries

| Policy | Scope |
| :--- | :--- |
| **Do freely** | Read code, trace callers/graphs, run local tests/linters/builds, make focused edits on a feature branch, and execute approved plans continuously to completion without pausing between subtasks (recording reversible `[ASSUMPTION]` defaults for optional user override instead of stalling). |
| **Ask first** | *(Unless already covered by an approved plan)* Add/upgrade dependencies, alter public APIs or DB schemas, rename/delete shared modules, change CI/infra, edit `AGENTS.md` or `.agents/`, merge PRs, or do broad refactors. |
| **Never do** | Push directly to `main`, pass `--no-verify`, force-push shared branches, commit secrets/env files, run unapproved destructive resets (`reset --hard`, `DROP`), weaken checks/characterization tests, imitate quarantined legacy code, or guess past 2 failed bug hypotheses. |

## Task-Tier Routing

| Tier | Scope | Required Rigor |
| :--- | :--- | :--- |
| **Tier 1** | Localized fix / 1–2 files | Edit directly, run single test + lint, atomic commit, report concisely. No ceremony. |
| **Tier 2** | Multi-file feature or refactor | Brief plan + blast-radius check (`plan-and-verify` / `safe-refactor`), affected suite, `sync-docs` if public surface changed, fresh-context diff review, Draft PR. |
| **Tier 3** | Schema, auth, infra, architecture | Explicit approval upfront, full suite, `sync-docs`, fresh-context verifier, Draft PR, log ADR (`record-decision`). |

## Canonical Examples vs. Legacy Quarantine

| Pattern | Canonical Reference (Mirror This) |
| :--- | :--- |
| Thin-shell WAL sync delegation | [`ledger_sync.rs`](./crates/xcr-wal-store/src/ledger_sync.rs) |
| Cross-platform durable FS & `unix_o_nofollow` | [`lib.rs`](./crates/xcr-durable-fs/src/lib.rs) |
| Headless upgrade-ABI & binary swap ordering | [`headless.rs`](./crates/xcr-console/crates/xcr-console-node/src/headless.rs) |

- **Legacy Quarantine (Do Not Imitate):** `mod.rs` files, `xcr-sdk` re-export stubs, raw `ready_to_apply()` / unsealed `stage_atomic_binary_swap`, manual `XCRWAL02` parsing outside `xcr-protocol`, legacy `xcrpair1:`/`xcrpaired1:` URIs, hardcoded public IPv4 literals, and `CLAIM-*` tags in production `pub fn` doc comments.

## Known Landmines & Non-Obvious Rules

- **Zero Duplication & All 11 §3.4 Sans-I/O Drivers:** Delegate 100% of consensus, fee/weight, snapshot, wire, and custody codecs to `xcr-protocol` and wire all 11 Sans-I/O drivers as the sole production path (no unsealed bypasses). Keep mutable post-launch config (BTC crossing hints, downstream semver, `PRACTICE_NETWORK_RUN`, DHT router lists) here.
- **Cross-Platform & Security Traps:** Use the single canonical `unix_o_nofollow()` in `xcr-durable-fs` (`0x8000` on Linux ARM/ARM64/PPC — never `0x10000` `O_DIRECT`); enforce `SO_EXCLUSIVEADDRUSE` + `FILE_FLAG_OPEN_REPARSE_POINT` + protected DACLs on Windows; capture `current_exe()` before unlinking on Linux; release `node.lock` before spawning updated binaries on Windows.
- **Admin Socket & Terminal Hygiene:** Bind a dedicated loopback admin RPC socket with per-launch rotated `admin.cookie` (enforce `admin_received_on_loopback`); sanitize all untrusted strings against ANSI/OSC/BiDi; never pass secrets via CLI argv; never `let _ =` drop WAL/custody/vote writes.
- **Zero External Deps & Unsafe Allowlist:** `Cargo.lock` may reference only `xcr-org/xcr-protocol`; 20/25 crates `forbid(unsafe_code)` (allowlisted only in `xcr-gpu-sys`, `xcr-console-sys`, and audited items in `xcr-crypto-simd`, `xcr-secrets`, `xcr-net-socket`). See [`crates/xcr-console/AGENTS.md`](./crates/xcr-console/AGENTS.md) for TUI rules.

## On-Demand Context Hub

- **Rules & Skills Catalog:** [`.agents/INDEX.md`](./.agents/INDEX.md) *(skills under `.agents/skills/` are auto-discovered natively; read `INDEX.md` for all installed core, stack, and domain packs)*
- **Project Docs:** [`docs/architecture.md`](./docs/architecture.md) · [`docs/assurance-ledger.md`](./docs/assurance-ledger.md) · [`docs/decisions/`](./docs/decisions/0000-template.md)
