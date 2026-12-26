# xcr-protocol

> Frozen 14-crate `#![no_std]` consensus, cryptography, STARK, contract, state-transition, and wire-protocol kernel for Credits (`XCR`) — locked read-only before Mainnet Genesis (`2027-01-01T00:00:00Z`, `xcr-mainnet-2027`).

- **Stack:** Rust 2024 (`rust-version = "1.100.0"`, `#![no_std]` + `alloc`, zero `crates.io` deps, 13/14 crates `forbid(unsafe_code)`), Windows VS 2022 MSVC
- **Single Source of Truth:** This file and `.agents/` govern all coding agents. Check `.agents/handoff.md` (if present) and any local `AGENTS.md` in subdirectories you touch.

## Commands

| Task | Command |
| :--- | :--- |
| Install | `cargo fetch --offline (zero external deps; Cargo.lock must have zero source = entries)` |
| Dev | `cargo check --offline --workspace --no-default-features` |
| Single Test | `cargo test --offline -p <crate> <test_name> -- --nocapture` |
| Affected / Package Test | `cargo test --offline -p <crate> && cargo test --offline -p xcr-contracts --test layers --test firewall` |
| Full Test | `cargo test --offline --workspace --all-features` |
| Lint / Format | `cargo fmt --all -- --check && cargo clippy --offline --workspace --all-targets --all-features -- -D warnings && cargo deny check` |
| Typecheck | `cargo check --offline --workspace --no-default-features` |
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
| 9-tier layer DAG enforcement | [`layers.rs`](./crates/contracts/xcr-contracts/tests/layers.rs) |
| Determinism & `#![no_std]` firewall | [`firewall.rs`](./crates/contracts/xcr-contracts/tests/firewall.rs) |
| Unique `domain_hash` registry | [`domain_inventory.rs`](./crates/crypto/xcr-crypto/src/domain_inventory.rs) |

- **Legacy Quarantine (Do Not Imitate):** `mod.rs` files, `(u128, u128)` tuples instead of named `struct U256 { hi, lo }`, `BTreeSet` for FIFO `pq_pool_recent_roots`, plaintext `XCRSEED1` when a passphrase is provided, and legacy `xcrpair1:`/`xcrpaired1:` URIs.

## Known Landmines & Non-Obvious Rules

- **Iron Read-Only Boundary:** All 11 §3.4 Sans-I/O drivers, consensus/fee/weight math, `xcr-state::snapshot`, `state_merkle_root()`, wire/custody codecs, and crypto live here. Mutable post-launch operational config (BTC crossing hints, downstream semver, `PRACTICE_NETWORK_RUN`, third-party DHT router DNS lists) is forbidden here and lives in `xcr-core`.
- **All Genesis Features Ship Enabled:** Never disable a `MAINNET_TABLE` Genesis flag or stub verification to work around a defect; fix the underlying math, circuit, or transition rule.
- **Three Consensus Traps:** `NodeRpcRequest` tags & `encoded_size_hint()` define `contract_op_id`/min fees; `GossipShare` (tag `5`) hashes into `seal_body_digest`; `AccountIndexRegistry`, FIFO `pq_pool_recent_roots` (`VecDeque`), `finalized_tx_order`, `LaneFeeMarket`, and `last_epoch_difficulty_q8` must persist identically in WAL, snapshot, and `state_merkle_root()`.
- **Zero Panics & Crypto Hygiene:** Return `Result` on malformed/overflowing wire input (`InspectResult` inclusion proof cap `>= 9,216 B`); register every `domain_hash` in `domain_inventory.rs`; never derive `Clone`/`Copy` on `WotsLeafGuard` / `ReservedWotsLeaf` / `Persisted*Vote`; gate `release_probe()` behind `#[cfg(any(test, feature = "release-suite"))]`; preserve the 33-line Credits Apache-2.0 header and golden vectors.
- **Windows MSVC & Git:** Wrap Cargo in `cmd /c '"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && ...'`; never commit or push without explicit approval.

## On-Demand Context Hub

- **Rules & Skills Catalog:** [`.agents/INDEX.md`](./.agents/INDEX.md) *(skills under `.agents/skills/` are auto-discovered natively; read `INDEX.md` for all installed core, stack, and domain packs)*
- **Project Docs:** [`docs/architecture.md`](./docs/architecture.md) · [`docs/assurance-ledger.md`](./docs/assurance-ledger.md) · [`docs/decisions/`](./docs/decisions/0000-template.md) · [`.github/pull_request_template.md`](./.github/pull_request_template.md)
