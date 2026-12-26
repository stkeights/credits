<p align="center"><img src="https://raw.githubusercontent.com/xcr-org/.github/main/assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Contributing to `xcr-console`

Thank you for your interest in Credits. `xcr-console` is the Day-1 unified 40-FPS terminal wallet, compute/node runner, and headless server (`xcr-console peer`), built with zero third-party Rust crates.

Please report security vulnerabilities **privately** through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new), never in a public issue or pull request (see [docs/SECURITY.md](https://github.com/xcr-org/.github/blob/main/docs/SECURITY.md) §5 and [docs/GOVERNANCE.md](https://github.com/xcr-org/.github/blob/main/docs/GOVERNANCE.md) §9).

## Required reading before making changes

Before editing any file in `xcr-console` (human contributors and AI coding agents alike), read:

- **[`AGENTS.md`](AGENTS.md)** — `xcr-console` headless ABI delegation, boot-watchdog/rollback safety, terminal sanitization, multi-profile layout rules, and verification commands.
- **[Coding Standards and Hardening (`docs/CODING_STANDARDS_AND_HARDENING.md`)](https://github.com/xcr-org/.github/blob/main/docs/CODING_STANDARDS_AND_HARDENING.md)** — mandatory defensive-Rust, end-to-end wiring, secret hygiene, and cross-platform OS hardening standards.
- **[Post-Launch Change Boundaries (`docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`)](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md)** — read-only `xcr-protocol` boundary rules, `[UPGRADE-ABI-FROZEN]` / `[CUSTODY-STORAGE-FROZEN]` contracts, and release tiers.

## How changes are made

[docs/GOVERNANCE.md](https://github.com/xcr-org/.github/blob/main/docs/GOVERNANCE.md) is the full process, and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains how `xcr-console` (`crates/`), `xcr-core`, and `xcr-protocol` fit together.

- **Tier 1 (TUI screens, rendering, local wallet UX)** requires no improvement proposal and no release keys.
- **Tier 2 / Tier 3 (node runtime in `xcr-core` or consensus rules in `xcr-protocol`)** follows [docs/UPGRADES.md](https://github.com/xcr-org/.github/blob/main/docs/UPGRADES.md) §10 and requires consensus review for rules-layer changes.
- **Work in a fork and open a pull request against `main`.** Sign every commit (`git config commit.gpgsign true`). Pull requests are rebased or squashed; there are no merge commits.
- **Review.** Pull requests require green CI, two maintainer approvals, and code-owner review ([.github/CODEOWNERS](.github/CODEOWNERS)) — especially for `xcr-console-sys` (`unsafe` OS bindings), `xcr-console-wallet`, and the install scripts.

## Commits made with an AI agent

Commits made with an AI agent name the human maintainer as author and credit the agent with a `Co-Authored-By:` trailer. Human-author-only commits are mandatory contributor policy enforced in `xcr-protocol`/`xcr-core` CI and during `xcr-console` PR review (not a standalone job in `xcr-console`'s `ci.yml`).

## Licence of your contribution

By opening a pull request or otherwise contributing, you agree that your contribution is licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`) under Section 5 of that licence, without additional terms (see [LICENSING.md](LICENSING.md)).

## File header

Every Rust source file (`.rs`) starts with `// SPDX-License-Identifier: Apache-2.0` on line 1, shell and PowerShell scripts carry `# SPDX-License-Identifier: Apache-2.0`, and `deny.toml` carries the 33-line, 100-column Credits Apache-2.0 banner.

## Before you open a pull request

Run the same checks that CI runs ([docs/testing.md](docs/testing.md)), with the pinned stable Rust toolchain (`1.100.0` in `rust-toolchain.toml`, required by `xcr-protocol`'s `rust-version = "1.100.0"`):

```sh
# 1. Confirm Cargo.lock has zero third-party crates and passes deny.toml
! grep '^source =' Cargo.lock | grep -v 'github.com/xcr-org/'
cargo deny check

# 2. Check formatting, Clippy, and all console tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

`unsafe_code` is forbidden across `xcr-console-render`, `xcr-console-node`, `xcr-console-wallet`, `xcr-console-ui`, and `xcr-console`; only `xcr-console-sys` may call Win32/POSIX terminal and process FFI behind a safe Rust interface.
