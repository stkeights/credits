# `xcr-protocol` — Agent Instructions (Read-Only Protocol Rules Layer)

`xcr-protocol` contains the **14 deterministic `#![no_std]` protocol-rules crates** that every Credits (`XCR`) node, wallet, and client must compute bit-identically. **This repository is locked READ-ONLY before Mainnet launch (`2027-01-01T00:00:00Z`, `MAINNET_GENESIS_UNIX = 1_798_761_600`).**

**Required reading:**
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [Coding Standards & Hardening](https://github.com/xcr-org/.github/blob/main/docs/CODING_STANDARDS_AND_HARDENING.md) *(local workspace: `../.github/docs/CODING_STANDARDS_AND_HARDENING.md`)*
- [Post-Launch Change Boundaries](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md) *(local workspace: `../.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`)*

---

## 1. Non-Negotiable Rules for `xcr-protocol`

1. **All Genesis Features Ship Enabled:** `MAINNET_TABLE` enables every Genesis feature (`recursive_zk_fold_enabled`, `shielded_pool_deposits`, `fast_pool_spends`, `key_rotation`, `edge_relay_rewards`, `elastic_fee_rooms`, `certified_bft_dag_ordering`, `supply_line`, etc.). NEVER "fix" a defect by disabling a Genesis flag or stubbing out verification — fix the underlying math, circuit, or state-transition rule.
2. **Zero External Dependencies:** `Cargo.lock` MUST contain **zero** `source =` entries and pass `cargo deny check` (`deny.toml`).
3. **Strict `#![no_std]` Purity & 9-Tier Layer DAG:**
   - Every crate MUST compile under `#![cfg_attr(not(feature = "std"), no_std)]` with `extern crate alloc;`.
   - Every crate MUST appear in `crates/contracts/xcr-contracts/tests/layers.rs` and depend strictly downward:
     - `Sys`: `xcr-csprng` *(sole crate allowed to use `unsafe` — OS entropy & volatile wipe)*
     - `Primitives`: `xcr-primitives`, `xcr-codec`
     - `Crypto`: `xcr-crypto`
     - `Proofs`: `xcr-bulletproofs`, `xcr-stark`, `xcr-stark-circuits`
     - `Contracts`: `xcr-contracts`
     - `Consensus`: `xcr-ponc`, `xcr-consensus`
     - `Ledger`: `xcr-state`
     - `Messages`: `xcr-wire-protocol`
     - `Transition`: `xcr-epoch-kernel`, `xcr-state-transition`
   - `unsafe_code = "forbid"` applies to **13 of the 14 crates** (every crate except `xcr-csprng`).
   - All crates MUST pass `crates/contracts/xcr-contracts/tests/firewall.rs`: **ZERO** `std::fs`, `std::net` sockets (`UdpSocket`/`TcpStream`/`TcpListener`/`ToSocketAddrs`), `std::time`, `std::thread`, `std::env`, `std::process`, `HashMap`, `HashSet`, `RandomState`, floats (`f32`/`f64`) in consensus/wire paths, `OnceLock<Mutex<...>>`, `LazyLock`, `Mutex`, `RwLock`, `Atomic*`, `thread_local!`, or `Box::leak` (outside the explicit crate-relative allowlists in `firewall.rs` such as `xcr-stark/src/par.rs`, `xcr-crypto/src/{stealth,prepared_cache}.rs`, and `xcr-csprng`).
   - Keep every crate's `release_probe()` behind `#[cfg(any(test, feature = "release-suite"))]`.

---

## 2. Boundary Discipline (What Belongs Here vs. What Is Forbidden Here)

- **100% of breaking rules, codecs, and Sans-I/O drivers live HERE:**
  - Consensus rules, state transitions, difficulty/emission/fee/weight math (`weight_scaled_fee`, `required_min_fee_bits`), `select_runnable_seal_ops_with_ctx` / `verify_canonical_seal_reserves`, `xcr-state::snapshot`, `state_merkle_root()`, and `check_frozen_mainnet_constitution_report`.
  - All P2P/RPC/transport/discovery/alt/release/update-ABI wire codecs and magics (`XQ02`, `XQF2`/`XQF3`, `b"\xfeXCRSL"`, `GossipStealthOutputV3`, unified dual-stack sharded Mainline DHT `info_hash` derivation, `XCRSIG01`).
  - All cryptographic primitives, custodian KDFs (`operator_keys`), and `domain_hash(...)` tags.
  - All custody/wallet/backup/sidecar/URI/WAL byte codecs (`XCRENC01`–`06`, `XCRSCUR1`, `XCRSC02\0`, `XCRHBS01`, `XCRRPIN1`, `XCRHIST1`/`2`, `XCRSUBS1`/`2`, `XCRCOPL1`/`2`, `XCRGTAB1`, `XCRWAL02`, `xcrpair2:`/`xcrpaired2:`, `xcrcash1_`, `xcrwatch1:`, `custody_codecs` prefixes `xcrestate1_`, `xcrfamilyjoin1_`/`xcrfamilyask1_`, `xcrsos1_`, `xcrown1_`, `payment_receipts`, `stealth_outputs_v2`, disambiguated `MultisigShare`/`ShamirShare`).
  - All **11** §3.4 Sans-I/O drivers & sealed capability guards (`CryptoBackend`, `WotsLeafGuard`, `WalEngine`, `DurableGuardSink`, `apply_certified_fast_pay_into_wal`, `apply_sealed_pool_spends_into_wal`, `execute_contract_op_into_wal`, `DurableVoteJournal` + `judge_proposed_seal_step` + `apply_verified_seal_step`, `PeerAdmissionTable` + `SessionNonceGuard` + `GossipRetryQueue`, `WanSyncMachine` + `HandoverAggregator`, `SwarmChunkAssembler` + `NoticePeriodAndRolloutGate` + `TrialConductGate` + sealed 5-gate `MaySwapBinary`).
- **FORBIDDEN inside read-only `xcr-protocol` (keep in `xcr-core`):**
  - Post-launch Bitcoin genesis crossing block hints (keep only pre-launch `MAINNET_GENESIS_UNIX`, `MAINNET_BTC_GENESIS_CHECKPOINT`, and pure header-chain verification).
  - Downstream crate semver (`XCR_SEMVER_VERSION` must never be coupled to `xcr-primitives`'s frozen `CARGO_PKG_VERSION`).
  - Future practice-network/testnet run overrides (`PRACTICE_NETWORK_RUN`).
  - Mutable third-party Mainline DHT router DNS host lists (keep only pure KRPC codecs and `info_hash` derivation in `discovery_wire.rs`).

---

## 3. Protocol Hardening Invariants & Consensus Traps

1. **`domain_inventory.rs` Registration:** Every `domain_hash(...)` string MUST be unique and registered in `crates/crypto/xcr-crypto/src/domain_inventory.rs` (`ACTIVE`).
2. **Fallible Wire Codecs (Zero Panics):** All `wire_table!` and binary encoders/decoders MUST return `Result` on overflow or malformed untrusted bytes — never `.unwrap()`, `.expect()`, or panicking slice indexing. Keep `InspectResult` inclusion proof cap `>= 9,216 B` (full `RadixAccountProof` maximum).
3. **State-Root & Snapshot Completeness:** Persist in WAL, serialize identically in `xcr-state::snapshot`, and commit to `state_merkle_root()` every field affecting execution, fee floors, difficulty, or eviction: FIFO `pq_pool_recent_roots` (`VecDeque`, NEVER `BTreeSet`!), `AccountIndexRegistry` (with tombstones & next index), `finalized_tx_order` epochs, deterministic `LaneFeeMarket`, and `last_epoch_difficulty_q8`.
4. **Watch the Three Consensus Traps** (`POST_LAUNCH_CHANGE_BOUNDARIES.md` §6):
   - **Trap 1:** `NodeRpcRequest` tags and `encoded_size_hint()` define `contract_op_id` and minimum fees.
   - **Trap 2:** `P2pMessage::GossipShare` (tag `5`) wire bytes hash directly into `seal_body_digest`.
   - **Trap 3:** `AccountIndexRegistry`, FIFO `pq_pool_recent_roots`, `finalized_tx_order`, `LaneFeeMarket`, and `last_epoch_difficulty_q8` all affect deterministic consensus state.
5. **Consensus Safety & Liveness:** Retain/embed `valid_round` polka certificates across rounds in `SealEngine`; persist signed `SealProposal` + `state_root` in `SealVoteSafetyGuard`; accept BFT DAG parents referenced by valid `r+1` certificates; enforce strict `runnable_certified` prefix in `verify_certified_op_order`; use `2f+1` fair-ordering medians; enforce symmetric bounded up/down difficulty steps (never default to `floor_q8`); bind `EdgeRelay` to verified receipts; cap ZK share weight before governance tallying.
6. **Cryptography, ZK & Math Hygiene:**
   - Named `struct U256 { hi: u128, lo: u128 }` (never `(u128, u128)` tuples).
   - 64-bit counter bounds (`(u32::MAX - counter) as u64 + 1`) for 32-bit targets.
   - `is_canonical_high_order_x25519_point` everywhere; RPO domain-length padding (`&[] != [0; 8]`); verify size caps, pinned `ProofEnvelope::suite_id` (`PROOF_SUITE_*`), and PoW BEFORE compiling STARK periodic schedules or allocating buffers; domain-namespace all `spent_nullifiers`; reject plaintext `XCRSEED1` when `Some(passphrase)` is supplied; NEVER derive `Clone`/`Copy` on `WotsLeafGuard` / `ReservedWotsLeaf` / `Persisted*Vote`; require outer `inner_payer` signature on `ConsensusTx::builder_tip`; require PQ binding & unlinkability on Stealth V3 / `DirectStealthTransfer`.
7. **Golden Vectors & Headers:** Preserve the 33-line Credits Apache-2.0 banner and `Post-Launch Change Impact` header on every file. Only update golden vectors (`rpc_wire.txt`, `p2p_wire.txt`, `wal_records.txt`, `wal_leaf_hashes.txt`) for intentional pre-launch wire fixes (never silently drift).

---

## 4. Verification Commands

Run before completing any change in `xcr-protocol`:

```sh
# Linux / macOS
! grep -q '^source =' Cargo.lock
cargo deny check
cargo fmt --all -- --check
cargo check --offline --workspace --no-default-features
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo clippy --offline --workspace --all-targets --all-features -- -D warnings
cargo test --offline --workspace --all-features
```

```powershell
# Windows PowerShell 5.1 (uses VS 2022 MSVC vcvars64.bat)
Select-String -Path .\Cargo.lock -Pattern '^source ='
cmd /c '"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && cargo fmt --all -- --check && cargo check --offline --workspace --no-default-features && cargo clippy --offline --workspace --all-targets --all-features -- -D warnings && cargo test --offline -p xcr-contracts --test layers --test firewall && cargo test --offline --workspace --all-features'
```

Never run `git commit` or `git push` unless explicitly instructed.
