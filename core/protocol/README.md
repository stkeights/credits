# xcr-protocol

Rules every Credits node must compute identically. This repository is the only copy of those rules. The console, gateway, and phone builds pin a commit here and do not keep a second writable copy.

The code that computes a rule can change. The hard-coded rule values, and the bytes each function returns for a fixed input, must stay the same. A change to either of those breaks the network.

Tests that pin each output come after this move. Until then, a file here is marked `Frozen. A change here breaks the network.`

The workspace has 14 crates. The operating-system random source (`xcr-csprng`) lives alongside `xcr-crypto` so this repository compiles standalone with zero external dependencies; `unsafe` code is forbidden across the other 13 crates (`unsafe_code = "forbid"`) and isolated to `xcr-csprng`. This repository contains zero network socket code and zero socket FFI: sockets live in `xcr-core`. The node's seal procedure also stays in `xcr-core` and calls the seal rules here.

| Group | Crate | What it is |
| :--- | :--- | :--- |
| Primitives | `xcr-primitives` | Denominations, fees, supply, and the values every other rule uses |
| Messages | `xcr-codec` | Text and byte codecs |
| Messages | `xcr-wire-protocol` | The byte layout of every message nodes and wallets exchange |
| Sys | `xcr-csprng` | Operating-system randomness and volatile memory wipes |
| Crypto | `xcr-crypto` | Hashes, signatures, and key agreement |
| Proofs | `xcr-bulletproofs` | Value commitments, range proofs, and confidential balances |
| Proofs | `xcr-stark` | The generic STARK engine: Goldilocks field, RPO, FRI, prover and verifier |
| Proofs | `xcr-stark-circuits` | The shielded pool, proofs of innocence, holder signals, and proof of reserves |
| Consensus | `xcr-ponc` | Proof of network compute and the share record |
| Consensus | `xcr-consensus` | Quorum, the fast path, and the vote |
| Consensus | `xcr-epoch-kernel` | Difficulty, the seal, and the emission schedule |
| Ledger | `xcr-state` | Accounts, records, the state root, and light-client state proofs |
| Contracts | `xcr-contracts` | Signing digests and signature checks |
| Contracts | `xcr-state-transition` | What each request writes to the ledger |

`crates/contracts/xcr-contracts/tests/layers.rs` enforces the 9-tier dependency DAG across all 14 crates, and `tests/firewall.rs` keeps the protocol crates away from files, sockets, clocks, threads, floats, `HashMap`, `OnceLock`, and ambient randomness.

All 14 crate root files carry `// Frozen. A change here breaks the network.`, and every crate's `release_probe()` harness is gated behind `#[cfg(any(test, feature = "release-suite"))]` so default production builds exclude probe code.

See [Post-launch change boundaries](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md) for the standardized source-comment tags, non-obvious consensus traps, and which modules inside `xcr-protocol` are `[SAFE-LOCAL]`, off-chain only, or governed.
