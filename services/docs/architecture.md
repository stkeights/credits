# Architecture Overview — xcr-services

> Keep this document concise and high-signal so any engineer or coding agent can understand the system in one read. Update it when boundaries or data flows change.

## System Summary

Tier-4 public services workspace consolidating the headless merchant HTTP/402/MCP gateway (`services/gateway`), keyless explorer & `explorer-data` snapshotter (`services/explorer`), and EVM atomic swap contracts (`contracts/evm-swaps`).

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| _TBD_ | _TBD_ | _Populate as core modules are created._ |

## Key Invariants & Contracts

- `xcr-gateway` stays strictly headless with loopback-only authenticated operator APIs.
- `unsafe_code` stays isolated strictly to `xcr-gateway/src/signal.rs`.
- All workspace Rust crates compile cleanly with `-D warnings` and pass full offline tests.

## External Integrations & Data Stores

- _List external APIs, databases, queues, or third-party services as they are added._

## Decision History

Significant architectural choices are recorded in [`docs/decisions/`](./decisions/0000-template.md).
