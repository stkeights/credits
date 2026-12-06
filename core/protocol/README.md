# xcr-immutable

Rules every Credits node must compute identically.

The code that computes a rule can change. The hard-coded rule values, and the bytes each function returns for a fixed input, must stay the same. A change to either of those breaks the network.

Tests that pin each output come after this move. Until then, a file here is marked `Frozen. A change here breaks the network.`

The operating-system random source (`xcr-os-rng`) lives alongside `xcr-crypto` so this repository compiles standalone with zero external dependencies; `unsafe` code is forbidden across the other 12 crates (`unsafe_code = "forbid"`) and isolated to `xcr-os-rng`. The node's seal procedure stays in `xcr-core` and calls the seal rules here.

| Group | Crate | What it is |
| :--- | :--- | :--- |
| Money | `xcr-types` | Denominations, fees, supply, and the values every other rule uses |
| Messages | `xcr-codec` | Text and byte codecs |
| Messages | `xcr-net-protocol` | The byte layout of every message nodes and wallets exchange |
| Crypto | `xcr-os-rng` | Operating-system randomness, volatile memory wipes, and dual-stack UDP socket setup |
| Crypto | `xcr-crypto` | Hashes, signatures, and key agreement |
| Proofs | `xcr-zk` | Value commitments and proofs of innocence |
| Proofs | `xcr-stark` | The shielded pool's proofs |
| Consensus | `xcr-ponc` | Proof of network compute and the share record |
| Consensus | `xcr-consensus` | Quorum, the fast path, and the vote |
| Seal | `xcr-net-operator` | Difficulty, the seal, and the emission schedule |
| Ledger | `xcr-state` | Accounts, records, and the state root |
| Contracts | `xcr-contracts` | Signing digests and signature checks |
| Contracts | `xcr-request-handlers` | What each request writes to the ledger |

The Rust crate names are unchanged, so `xcr-core` keeps calling them by those names.
