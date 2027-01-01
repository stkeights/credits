# xcr-apps

> Multi-platform Credits (`XCR`) end-user client monorepo: shared design kit (`crates/xcr-ui`), windowed Credits Desktop (`apps/desktop`), Android/iOS Credits Mobile (`apps/mobile`), and loopback browser wallet (`apps/web-wallet`).

- **Stack:** Rust 2024 (`rust-version = "1.100.0"`, `egui`/`eframe`/`wgpu`), Android NDK/Kotlin, iOS UIKit/Swift, pinned `xcr-protocol` & `xcr-core`
- **Single Source of Truth:** This file and `.agents/` govern all coding agents. Check `.agents/handoff.md` (if present) and any local `AGENTS.md` in subdirectories you touch.

## Commands

| Task | Command |
| :--- | :--- |
| Install | `cargo fetch` |
| Dev | `cargo run --offline -p xcr-desktop` |
| Single Test | `cargo test --offline -p <crate> <test_name> -- --nocapture` |
| Affected / Package Test | `cargo test --offline -p xcr-web-wallet` |
| Full Test | `cargo test --offline --workspace` |
| Lint / Format | `cargo fmt --all -- --check && cargo clippy --offline --workspace --all-targets -- -D warnings` |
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
| Shared design tokens | [`tokens.rs`](./crates/xcr-ui/crates/xcr-ui/src/tokens.rs) |
| Signed desktop self-updater | [`updater.rs`](./apps/desktop/crates/xcr-desktop/src/updater.rs) |
| Mobile licence & platform notice wiring | [`licences.rs`](./apps/mobile/crates/xcr-mobile/src/licences.rs) |

- **Legacy Quarantine (Do Not Imitate):** Git pins to deleted standalone repos (`xcr-ui`/`xcr-desktop`/`xcr-mobile`/`xcr-web-wallet`/`xcr-gateway`), unsigned update fallbacks, and deprecated non-expiring fast-transfer builders.

## Known Landmines & Non-Obvious Rules

- **Standalone Mobile Workspaces:** `apps/mobile/android` and `apps/mobile/ios` maintain separate `Cargo.toml` + `Cargo.lock` files outside the root workspace; keep their `xcr-protocol`/`xcr-core` pins and relative path deps to `crates/xcr-ui` in sync with root `Cargo.toml`.
- **Upgrade-ABI-Frozen Desktop Updater:** `UPDATE_MANIFEST_URLS` and pinned `ReleaseAuthority` checks in `apps/desktop/crates/xcr-desktop/src/updater.rs` must stay in lockstep with `apps/desktop/scripts/install-desktop.{sh,ps1}` and `xcr-core`'s release authority.
- **Device Build Guards & Unsafe Isolation:** `unsafe_code` is forbidden across shared crates and isolated strictly to Android JNI/Keystore/Camera2 and iOS UIKit/Keychain/AVFoundation shells; demo/fake-money paths must never compile into phone device builds.
- **Windows MSVC:** Wrap Cargo in `cmd /c '"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && ...'` with `CARGO_TARGET_DIR` set explicitly.

## On-Demand Context Hub

- **Rules & Skills Catalog:** [`.agents/INDEX.md`](./.agents/INDEX.md) *(skills under `.agents/skills/` are auto-discovered natively; read `INDEX.md` for all installed core, stack, and domain packs)*
- **Project Docs:** [`docs/architecture.md`](./docs/architecture.md) · [`docs/assurance-ledger.md`](./docs/assurance-ledger.md) · [`docs/decisions/`](./docs/decisions/0000-template.md) · [`.github/pull_request_template.md`](./.github/pull_request_template.md)
