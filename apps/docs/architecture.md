# Architecture Overview — xcr-apps

> Keep this document concise and high-signal so any engineer or coding agent can understand the system in one read. Update it when boundaries or data flows change.

## System Summary

Tier-3 client monorepo pinning `xcr-protocol`, `xcr-core`, and `xcr-services` with shared `crates/xcr-ui` tokens/components feeding Desktop (`apps/desktop`), Mobile (`apps/mobile` + Android/iOS platform shells), and Web Wallet (`apps/web-wallet`).

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| _TBD_ | _TBD_ | _Populate as core modules are created._ |

## Key Invariants & Contracts

- Desktop updates require verified dual classical + PQ signatures under pinned `ReleaseAuthority` and SHA-256 match.
- Mobile device builds never include demo/fake-money code (`device_build_guard` tests).
- All Rust crates pass `cargo clippy --offline --workspace --all-targets -- -D warnings`.

## External Integrations & Data Stores

- _List external APIs, databases, queues, or third-party services as they are added._

## Decision History

Significant architectural choices are recorded in [`docs/decisions/`](./decisions/0000-template.md).
