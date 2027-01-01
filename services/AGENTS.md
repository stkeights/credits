# xcr-services

> Public infrastructure and cross-chain interop monorepo for Credits (`XCR`): headless merchant gateway (`services/gateway`), keyless network explorer & snapshotter (`services/explorer`), and EVM HTLC atomic swap contracts (`contracts/evm-swaps`).

- **Stack:** Rust 2024 (`rust-version = "1.100.0"`, pinned `xcr-protocol` & `xcr-core`) + Solidity / Foundry / Hardhat (`contracts/evm-swaps`)
- **Single Source of Truth:** This file and `.agents/` govern all coding agents. Check `.agents/handoff.md` (if present) and any local `AGENTS.md` in subdirectories you touch.

## Commands

| Task | Command |
| :--- | :--- |
| Install | `cargo fetch (Rust) · npm ci (in contracts/evm-swaps)` |
| Dev | `cargo check --offline --workspace --all-targets` |
| Single Test | `cargo test --offline -p <crate> <test_name> -- --nocapture` |
| Affected / Package Test | `cargo test --offline -p xcr-gateway && cargo test --offline -p xcr-explorer` |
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
| Headless gateway & operator isolation | [`headless_gateway.rs`](./services/gateway/crates/xcr-gateway/src/headless_gateway.rs) |
| Isolated OS signal handling guard | [`signal.rs`](./services/gateway/crates/xcr-gateway/src/signal.rs) |
| Keyless explorer & snapshotter | [`explorer.rs`](./services/explorer/crates/xcr-explorer/src/explorer.rs) |
| EVM HTLC atomic swap contract | [`CreditAtomicSwap.sol`](./contracts/evm-swaps/CreditAtomicSwap.sol) |

- **Legacy Quarantine (Do Not Imitate):** Browser wallet HTML or `--open`/`--explorer`/`--snapshot` flags inside `xcr-gateway` (gateway is strictly headless), CLI secret flags (`--password` / `--webhook-secret`), and exposing `--admin-http` beyond numeric loopback (`127.0.0.1` / `[::1]`).

## Known Landmines & Non-Obvious Rules

- **Strict Operator Isolation:** Public `--http` must never expose `/rpc`, `/mcp`, `/api/receipts`, or `/api/refund`; `--admin-http` must bind numeric loopback only and require owner-only bearer tokens.
- **Unsafe Isolation Guard:** `services/gateway/crates/xcr-gateway/src/signal.rs` enforces via test that `unsafe_code` remains confined strictly to `signal.rs` across the workspace.
- **Private Receipt & Expiring Tx Parity:** Private merchant refunds depend on matching `xcr-core`'s expiring fast-tx signing digest (`tx_signing_digest_for_tx`); run `merchant_daemon` tests whenever updating `xcr-core` pins.
- **Windows MSVC:** Wrap Cargo in `cmd /c '"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && ...'`.

## On-Demand Context Hub

- **Rules & Skills Catalog:** [`.agents/INDEX.md`](./.agents/INDEX.md) *(skills under `.agents/skills/` are auto-discovered natively; read `INDEX.md` for all installed core, stack, and domain packs)*
- **Project Docs:** [`docs/architecture.md`](./docs/architecture.md) · [`docs/assurance-ledger.md`](./docs/assurance-ledger.md) · [`docs/decisions/`](./docs/decisions/0000-template.md) · [`.github/pull_request_template.md`](./.github/pull_request_template.md)
