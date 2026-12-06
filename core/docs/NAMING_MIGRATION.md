<!-- xcr-rename: keep-begin (this page names the old identifiers on purpose) -->

# Naming migration (`0.5.8`)

**Applies to:** `xcr-immutable`, `xcr-core` and every downstream Rust repository · **Decided by Sam, 2026-12-06**

Identifiers across the workspace were renamed to standard cryptographic, mathematical and financial terminology. **Only Rust identifiers changed.** No domain-separation string (`"XCR.…"`), WAL / RPC / sync tag number, field order, byte layout, JSON key, CLI flag or user-facing string changed, so every digest, signature, state root and pinned vector is byte-for-byte what it was. (`XCR.STATE.POCKET_LEAF.V4`, `XCR.POCKET.REGISTER.V1` and `XCR.STORAGE.WAL_MAC.V1` keep their historical spelling because they are hashed.) The `sha256=` column of every pinned vector file is unchanged; only labels derived from Rust variant names were re-blessed.

## Migrating a branch

The rename is mechanical and safe to re-run:

```sh
python xcr-core/scripts/apply-renames.py --root <workspace>            # dry run: counts per rename
python xcr-core/scripts/apply-renames.py --root <workspace> --apply    # rewrite files
```

The engine never edits string, byte-string, raw-string or char literals (except inline format captures such as `"{pocket_addr}"`, which name a variable), never edits double-quoted text or `XCR.…` tags in comments and Markdown, matches whole identifier tokens only, and skips any region between `// xcr-rename: keep-begin` and `// xcr-rename: keep-end`. It reports files where a new name was already bound so shadowing can be reviewed by hand.

## Deprecated aliases (one release)

Old names of renamed **types, constants, functions, methods and modules** keep compiling through `#[deprecated(since = "0.5.8", note = "renamed to …")]` aliases at the end of each defining file (`gen-deprecated-aliases.py`), with matching re-exports beside each `pub use` (`gen-deprecated-reexports.py`). Code that still uses an old name builds with a deprecation warning that names the replacement. They will be removed in the release after `0.5.8`.

**Enum variants and struct fields cannot be aliased in Rust.** Branches that construct or match a renamed variant or field (for example `WalRecord::UpsertPocket`, `sig65`, `fee_year_bits`) must run `apply-renames.py`.

## Rename table

### Misleading security terminology

| Old | New | Why |
| :--- | :--- | :--- |
| `record_mac_16` | `record_checksum_16` | Unkeyed truncated hash: an integrity checksum, not a MAC |
| `ForsStatelessKeypair` / `PublicKey` / `Signature` | `ForsFewTimeKeypair` / `ForsFewTimePublicKey` / `ForsFewTimeSignature` | FORS is a few-time scheme (`MAX_FORS_ESCAPE_SIGNATURES = 8`) |
| `Signature65`, `signature_65`, `sig65`, `actor_sig65`, `voucher_sig65`, `owner_sig65`, `drawer_sig65`, `decode_sig65_hex` | `SignatureBytes`, `signature_bytes`, `actor_signature_bytes`, … , `decode_signature_hex` | Hybrid signatures are ≥ 3,375 bytes; "65" also clashed with ML-DSA-65 |
| `stealth_kdf`, `kdf` (and `scan_kdf`, `bad_kdf`, …) | `derive_stealth_tweak`, `stealth_tweak` | A KDF is the function; the value is the hashed shared secret that tweaks the one-time address |
| `compute_scan_tag`, `matches_scan_tag` | `compute_view_tag`, `matches_view_tag` | One name for the view tag |
| `Rng` (STARK prover) | `ZkMaskPrf` | Deterministic seed-expanded PRF, not an RNG |

### Mathematics and finance

| Old | New |
| :--- | :--- |
| `EndogenousThermodynamicIndex` | `WorkPerCreditEma` |
| `fee_year`, `fee_year_bits`, `fee_year_after_bits`, `next_fee_year_bits`, `FEE_YEAR_EPOCHS`, `SetFeeYear`, `TAG_SET_FEE_YEAR` | `trailing_fee_ems`, `trailing_fee_ems_bits`, `trailing_fee_ems_after_bits`, `next_trailing_fee_ems_bits`, `FEE_EMS_TIME_CONSTANT_EPOCHS`, `SetTrailingFeeEms`, `TAG_SET_TRAILING_FEE_EMS` |
| `drip_for_epoch`, `drip_for_epoch_drought_rationed`, `ENDURANCE_EPOCH_DRIP_DIVISOR` | `release_for_epoch`, `release_for_epoch_with_inflow`, `ENDURANCE_DECAY_TIME_CONSTANT_EPOCHS` |
| `supply_floor_bps`, `SUPPLY_FLOOR_BPS`, `compute_with_supply_guard`, `settle_epoch_with_supply_guard`, `effective_floor_bps` | `legacy_supply_floor_bps`, `LEGACY_SUPPLY_FLOOR_BPS`, `compute_with_legacy_supply_floor`, `settle_epoch_with_legacy_supply_floor`, `effective_legacy_floor_bps` |
| `PRACTICE_SUPPLY_FLOOR_EPOCH` | `PRACTICE_RULES_V2_EPOCH` (it activates the practice network's whole rule version 2) |
| `DigitalCheck`, `MeteredCheck`, `MeteredCheckError`, `check_status`, `check_cancelled_marker` | `DigitalCheque`, `MeteredCheque`, `MeteredChequeError`, `cheque_status`, `cheque_cancelled_marker` (`check_*` now always means "validate") |
| `ThreeRoomFeeController`, `FAST_PAY_ROOM_CAP`, `CONTRACT_SEAL_ROOM_CAP`, `SHIELDED_POOL_ROOM_CAP` | `LaneFeeMarket`, `FAST_PATH_LANE_CAPACITY`, `SEAL_LANE_CAPACITY`, `SHIELDED_LANE_CAPACITY` |

### Ledger and consensus

| Old | New |
| :--- | :--- |
| `WalRecord::UpsertHeldGiftOrBurn`, `TAG_UPSERT_HELD_GIFT_OR_BURN` | `WalRecord::UpsertHeldFundsOrBurn`, `TAG_UPSERT_HELD_FUNDS_OR_BURN` (tag 21) |
| `PersistentLedger::check_only`, `is_check_only_stop`, `CheckOnlyStop` | `PersistentLedger::preflight`, `is_preflight_stop`, `PreflightStop` (`dry_run_operation` is the run-to-completion form) |
| `watch_spenders`, `allow_spenders`, `spenders_of`, `spenders_of_state`, `UndeclaredSpender`, `undeclared_spender` | `track_debited_accounts`, `restrict_debited_accounts`, `debited_accounts_of`, `debited_accounts_of_state`, `UndeclaredDebit`, `undeclared_debit` |
| `HeartbeatPing`, `HeartbeatPingWire` | `ProofOfLife`, `ProofOfLifeWire` (RPC tag 185) |
| `encode_century_bytes` | `encode_century_rs_codeword` (the `RS(44, 36)` codeword) |
| `air::Boundary` | `air::BoundaryConstraint` |

### Pocket → Account

Every identifier containing `Pocket` / `pocket` / `POCKET` now says `Account` / `account` / `ACCOUNT` (case preserved, `a_account` → `an_account`), for example `PocketState` → `AccountState`, `StoredPocket` → `StoredAccount`, `PocketInfo` → `AccountInfo`, `UpsertPocket` → `UpsertAccount`, `RegisterPocket` → `RegisterAccount`, `GetPocket` → `GetAccount`, `pockets` → `accounts`, `pocket_updates` → `account_updates`, `DEFAULT_POCKET_DAILY_LIMIT` → `DEFAULT_ACCOUNT_DAILY_LIMIT`, `PocketSchnorr25519` → `AccountSchnorr25519`. Module files moved with them: `pocket_registration.rs` → `account_registration.rs` (`xcr-contracts`, `xcr-sdk`), `pocket_spending.rs` → `account_spending.rs` (`xcr-state`), `family_pockets.rs` → `family_accounts.rs` (`xcr-sdk`).

Two names avoid existing items: `verify_pocket_sig` → `verify_address_sig` and `verify_pocket_sig_in` → `verify_address_sig_in` (`verify_account_sig*` and `verify_owner_sig*` already mean something else).

**Unchanged on purpose:** the hashed domain strings above, and user-facing text in the apps and CLI ("Spending Pocket", "Pocket Address"), which is product copy, not an identifier. Release-probe checkpoint labels (for example `contracts.pocket_registration` in `release_suite_components.txt`) also keep their spelling, so a shadow run still compares like with like across versions.

<!-- xcr-rename: keep-end -->
