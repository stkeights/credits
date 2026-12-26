# `xcr-core` — Agent Instructions (Thin Runtime, Node, P2P, WAL, Wallet, CLI, TUI Console & Ceremony Keys)

`xcr-core` contains the **25 runtime, networking, storage, self-update, wallet, CLI, TUI console (`crates/xcr-console/`), operator-key ceremony (`crates/xcr-keys/`), and verification crates** forming the thin OS/async/hardware shell around read-only `xcr-protocol`.

**Required reading:**
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [Coding Standards & Hardening](https://github.com/xcr-org/.github/blob/main/docs/CODING_STANDARDS_AND_HARDENING.md) *(local workspace: `../.github/docs/CODING_STANDARDS_AND_HARDENING.md`)*
- [Post-Launch Change Boundaries](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md) *(local workspace: `../.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`)*

---

## 1. Thin-Shell & Zero-Duplication Mandate

1. **Delegate 100% of Protocol Rules & Codecs to `xcr-protocol`:**
   - NEVER duplicate consensus rules, fee/weight formulas (`weight_scaled_fee`, `required_min_fee_bits`), snapshot record builders (`xcr-wal-store/src/ledger_sync.rs` MUST delegate 100% to `xcr_state::snapshot`), wire magics (`b"XCR..."`, `b"\xfeXCRSL"`, `XQF2`/`XQF3`, `XCRSIG01`), `domain_hash(...)` tags, custodian KDFs (`xcr-cli/src/release_phrase.rs` MUST delegate to `xcr_crypto::operator_keys`), or custody/sidecar envelopes (`XCRENC06`, `XCRSCUR1`, `XCRSC02\0`, `XCRHBS01`, `XCRRPIN1`, `XCRHIST*`, `XCRSUBS1`/`2`, `XCRCOPL1`/`2`, `XCRGTAB1`, `xcrpair2:`/`xcrpaired2:`, `xcrcash1_`, etc.).
   - Keep mutable post-launch operational config HERE (never in read-only `xcr-protocol`): post-launch Bitcoin crossing hints, downstream semver, practice-network `PRACTICE_NETWORK_RUN` overrides, and third-party Mainline DHT router DNS host lists / operator peer overrides.
2. **All Genesis Features Ship Enabled & Wired End-to-End:**
   - Mainnet launches at `2027-01-01T00:00:00Z` (`1_798_761_600`) with every Genesis feature enabled. Never disable features, stub out handlers, or fall back to fake/simulated backends on Mainnet (e.g., never run `LoopbackSelfCustodyLnBackend` on Mainnet in `swap-maker`).
   - Every protocol feature, RPC tag, and P2P tag MUST be wired through `xcr-ledger-executor`, `xcr-node`, `xcr-sdk`/`xcr-wallet`, and `xcr-cli` with `>= 1` production caller and an end-to-end test.

---

## 2. Mandatory Wiring of All 11 §3.4 Sans-I/O Drivers (Zero Unsealed Bypasses)

Every single one of the **11** `xcr-protocol` §3.4 Sans-I/O drivers MUST be wired as the **sole** production execution path in `xcr-core` — NEVER leave a public unsealed bypass alongside a sealed guard:

1. `CryptoBackend` (`xcr_crypto_simd::install_simd_backend()` / `SimdBackend::install()` via `register_verified_crypto_backend`, dispatched via `active_crypto_backend()`).
2. `WotsLeafGuard` / `DurableWotsLeafSink` / non-`Clone` `ReservedWotsLeaf` (`wots_leaf_store.rs` + `StatelessGuardianKey`).
3. `WalEngine` / `WalByteSink` / `WalSpendGuard` (`xcr-wal-store` — zero full `self.state.clone()`).
4. `DurableGuardSink` (`PersistedFastPayVote` / `PersistedPoolSpendVote` — route `reconcile_and_retry` exclusively through `admit_and_persist_fast_pay_vote` with full signature verification!).
5. `apply_certified_fast_pay_into_wal` (certified fast-pay WAL application).
6. `apply_sealed_pool_spends_into_wal` (sealed shielded-pool spend settlement).
7. `execute_contract_op_into_wal` (live contract-op WAL execution, never dry-run only).
8. `DurableVoteJournal` (`PersistedSealVote`/`PersistedDagVote`/`PersistedDagVertex`) + `judge_proposed_seal_step` + `apply_verified_seal_step` (matching `POST_SEAL_HYGIENE_ORDER`) + `verify_protocol_constitution_and_pins`.
9. `PeerAdmissionTable` + `SessionNonceGuard` (`xcr_p2p::Session` with live `SessionCipher` rotation in `complete_rekey`) + `GossipRetryQueue`.
10. `WanSyncMachine` (per-page Merkle proofs, attested `ValidatorKeyBundle`s, strict peer attribution) + `HandoverAggregator`.
11. `SwarmChunkAssembler` + `NoticePeriodAndRolloutGate` + `TrialConductGate` + sealed 5-gate `MaySwapBinary` (`ready_to_apply_authorized` + `swap_authorized_binary` as the **sole** swap entrypoint; no fail-open `ready_to_apply()` or public unsealed `stage_atomic_binary_swap`).

---

## 3. Runtime, Storage, Network, Self-Update & Wallet Hardening

- **Zero panics & zero silent error drops:** Never `.unwrap()`, `.expect()`, or panicking indexing on untrusted input; never `let _ =` on WAL commits, `compact_checkpoint()`, `apply_burn()`, custody/preimage writes, `OfflineBook::load`, or vote journals; never use silent `.unwrap_or(...)` fallbacks on CLI security flags (e.g. `--min-units`).
- **Single canonical `unix_o_nofollow()` in `xcr-durable-fs` (re-exported by `xcr-secrets`):** Linux/Android ARM, ARM64, PowerPC, PowerPC64 MUST return `0x8000` (NEVER `0x10000` `O_DIRECT`!). Do not duplicate `unix_o_nofollow()` into `stealth_store.rs` or other crates.
- **Windows hardening:** Set `SO_EXCLUSIVEADDRUSE` on UDP/IPC sockets (`xcr-net-socket`); use `FILE_FLAG_OPEN_REPARSE_POINT` + protected DACLs (`owner_only::windows_acl`); use `FlushFileBuffers` + `MOVEFILE_WRITE_THROUGH` for durable replaces; never prompt passphrases via `powershell.exe -NonInteractive` + `Read-Host`.
- **Dedicated loopback-only admin socket:** Public validators MUST bind a dedicated loopback (`127.0.0.1`/`::1`) admin socket for privileged RPCs (`ShutdownDaemon`, `UnlockGenesisWithHeaders`, `SeedNodeReleaseChunk`, `SubmitLocalityBridgeCommit`); enforce `admin_received_on_loopback` (never raw `src.ip().is_loopback()`); rotate `admin.cookie` per launch; fail closed on mismatched explicit `--admin-cookie`; clean up `bound_port.txt` / `port-*.cookie` on exit.
- **WAL & state sync:** Acquire an exclusive OS file lock on `credit.wal` across all tools; stage-verify-swap in `compact_checkpoint()` (never overwrite before reload check or leave `wal_file == None`); keep streaming 64 KiB RAID-6 open (never 2.14x full-file RAM loads); never clone `stealth_announcements` per contract RPC; index/cap `GetStealthOutputsSince`.
- **P2P & bootstrap:** Dual-stack IPv4+IPv6 `[utc_day, utc_day - 1]` + mandatory shard-0 Mainline DHT (with operator-overridable router/seed config); discovered peers stay in `DiscoveredCandidatePool` (never mutate `cfg.seed_peers`); authenticate `OverlayBridgeDriver` with ECDH/ML-KEM (or PSK) and verify MAC BEFORE mutating `peer_routes`; per-peer `next_fragment_id` and IP-keyed reassembly/pre-auth heap quotas; enforce total wall-clock deadlines + retries on Bitcoin genesis fetch; wire Dandelion++ across all tx lanes.
- **Self-update & installers:** Write `update_boot_guard.txt` BEFORE binary swap; record rolled-back builds permanently in `rolled_back.txt`; capture `current_exe()` BEFORE unlink on rollback; enforce exact channel/tag matching (no `*testnet*` substring bypasses); never run `xcr`-owned binaries as `root` or follow unverified symlinks in redeploy scripts.
- **Wallet, SDK & CLI:** Wire `ClaimStealthUtxoV3` across all claim paths; wire quorum-certified `<wallet>.rootpin` and `<wallet>.handlepins` TOFU across all handle resolutions; isolate duress decoy sidecars; validate `bolt11.network`, timelock margins, and LND `cltv_limit`/`timeout_seconds`; authenticate bidirectional pairing over `(ek, ct, sender_pk)` and export scoped `LimitedKeyGrant` sub-keys; never allow Mainnet `default_community_mediator_pubkey` and enforce `seller != mediator != buyer` + PQ keys in `decode_fiat_escrow_ticket`; sanitize `ColdReview::lines()` and `multisig-sign` for ANSI/OSC/BiDi; never pass secrets via CLI argv.

---

## 4. Workspace Invariants & Verification Commands

- **Zero external deps:** Only `xcr-org/xcr-protocol` is permitted in `Cargo.lock` (plus `cargo deny check`). Never enable `xcr-protocol`'s `release-suite` feature unconditionally in production `xcr-node` builds.
- **`unsafe_code` allowlist (20 of 25 crates forbid):** `xcr-gpu-sys` (`allow`), `xcr-console-sys` (`allow` — native Win32/POSIX terminal & process FFI); scoped `#[allow(unsafe_code)]` items ONLY in `xcr-crypto-simd` (2), `xcr-secrets` (1: `owner_only::windows_acl`), `xcr-net-socket` (3).
- **Naming & claims gates (`xcr-claims`):** No `mod.rs`, no `xcr-sdk` re-export stubs, no retired filenames, no duplicate package names, no hardcoded public IPv4 literals, no `CLAIM-*` in production `pub fn` doc comments, no manual `min_base_fee_bits = 1` overrides in `xcr-node/src/`.
- **Local multi-repo dev:** `.\scripts\enable-local-patch.ps1` (or `sh scripts/enable-local-patch.sh`) during iteration; `.\scripts\pin-revs.ps1` / `sh scripts/pin-revs.sh` before PR/release.

```sh
# Linux / macOS
! grep '^source =' Cargo.lock | grep -v 'xcr-org/xcr-protocol'
cargo deny check
cargo fmt --all -- --check
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo test --offline -p xcr-claims
cargo test --offline -p xcr-release
cargo test --offline --workspace
```

```powershell
# Windows PowerShell 5.1 (VS 2022 MSVC vcvars64.bat)
Select-String -Path .\Cargo.lock -Pattern '^source =' | Where-Object { $_.Line -notmatch 'xcr-org/xcr-protocol' }
cmd /c '"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && cargo fmt --all -- --check && cargo clippy --offline --workspace --all-targets -- -D warnings && cargo test --offline -p xcr-claims && cargo test --offline --workspace'
```

Never run `git commit` or `git push` unless explicitly instructed.
