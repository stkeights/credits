# Architecture Overview — xcr-core

> Keep this document concise and high-signal so any engineer or coding agent can understand the system in one read. Update it when boundaries or data flows change.

## System Summary

25-crate Tier-2 workspace wrapping `xcr-protocol` with OS sockets (`xcr-net-socket`/`xcr-p2p`), durable WAL (`xcr-durable-fs`/`xcr-wal-store`), executor/node (`xcr-ledger-executor`/`xcr-node`), self-update, wallet/SDK/CLI, TUI console (`crates/xcr-console`), and operator keys (`crates/xcr-keys`).

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| _TBD_ | _TBD_ | _Populate as core modules are created._ |

## Key Invariants & Contracts

- Zero third-party `crates.io` dependencies in `Cargo.lock`.
- All 11 `xcr-protocol` §3.4 Sans-I/O drivers wired with zero unsealed bypasses.
- `xcr-claims -- report --require-launch` passes and `unsafe_code` stays confined to the 5 allowlisted crates.

## External Integrations & Data Stores

- _List external APIs, databases, queues, or third-party services as they are added._

## Decision History

Significant architectural choices are recorded in [`docs/decisions/`](./decisions/0000-template.md).
