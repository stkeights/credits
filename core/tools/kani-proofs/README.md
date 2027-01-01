# Credits (`XCR`) Kani Formal Verification Harnesses (`tools/kani-proofs/`)

Standalone formal verification workspace targeting the 7 highest-leverage pure `#![no_std]`
arithmetic, consensus, auction, finite-field, storage/ECC, and cryptographic boundary targets
in `xcr-protocol`.

Declared with its own `[workspace]` so it never enters `xcr-core/Cargo.lock`.

## Proof Targets (7 Modules)

| Module | `xcr-protocol` Targets Verified | Properties Proven |
| :--- | :--- | :--- |
| `src/u256_amm.rs` | `xcr_primitives::U256`, `xcr_contracts::amm_pools::U256`, `PoolCurve::ConstantProduct` / `StableSwap` (`U384` via `stableswap_invariant_d` / `stableswap_swap_out`) | Exact `q*d + r == n`, `isqrt` bracketing, `out < reserve_out`, `k_after >= k_before`, `D_after >= D_before`, zero panic |
| `src/amount_fees_emission.rs` | `Amount`, `FeeSplit::compute` / `settle_unburned` / `compute_with_legacy_supply_floor`, `required_min_fee_bits`, `epoch_emission`, `issuance_cap` | Bit-exact fee conservation (`worker + endurance + burned == total`), non-zero worker reward for `fee >= 1`, monotonic fee scaling, exact emission telescoping |
| `src/difficulty_weight.rs` | `digest_difficulty_q8`, `derive_epoch_difficulty_bounded_q8`, `canonical_cpu_share_weight_at_q8` | Bounded difficulty `<= 65_536`, strict `[-MAX_DOWNWARD, +MAX_UPWARD]` clamping, zero-below-threshold & monotonic share weight |
| `src/batch_auction.rs` | `clear_uniform_price_batch_auction` | Bid/ask volume conservation (`sum_bids == sum_asks == total_matched_units`), per-order caps, limit-price enforcement, permutation invariance, overflow rejection |
| `src/field_arith.rs` | Goldilocks `Fp` (`p = 2^64 - 2^32 + 1`) and Mersenne-31 `M31` (`p = 2^31 - 1`) | Canonical reduction `< p`, exact agreement with `u128` modular arithmetic, additive/multiplicative inverses |
| `src/storage_lz77.rs` | `wal_frame`, `raid6` (`GF(2^8)`), `decompress_lz77` | Frame/pending-group round-trip & MAC tamper rejection, complete `GF(2^8)` field axioms + dual-sector recovery, LZ77 `max_uncompressed_len` & `16x` expansion cap |
| `src/ct_p256.rs` | `ct_eq_slice`, `p256::normalize_low_s`, `p256::der_to_raw_rs` | Slice equality equivalence across arbitrary lengths/bytes, low-S bounds & idempotency, strict DER bounds & zero-panic decoding |

## Running Locally (Standard Bounded Exhaustive `#[test]` Suite)

Works 100% offline on Windows, macOS, and Linux with zero third-party crates:

```bash
cargo test --offline --manifest-path tools/kani-proofs/Cargo.toml
```

## Running Symbolic Bounded Model Checking with Kani (Linux / macOS CI)

```bash
cargo install --locked kani-verifier
cargo kani setup
cargo kani --manifest-path tools/kani-proofs/Cargo.toml
```
