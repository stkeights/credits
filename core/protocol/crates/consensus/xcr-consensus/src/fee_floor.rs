//! Planned fee floor (`CLAIM-SAFE-05`). Not used by genesis.
//!
//! Genesis keeps [`xcr_primitives::MIN_BASE_FEE_BITS`] at 10 bits. This function is the later
//! step that walks a quoted base fee down toward 1 bit when the network is quiet. It never
//! raises the fee it was given.

/// Utilisation strictly below this, in parts-per-thousand, is low (25%).
pub const LOW_UTILISATION_PPT: u64 = 250;

/// Quiet floor of the planned step. Distinct from the genesis 10-bit minimum.
pub const FEE_FLOOR_MIN_BITS: u64 = 1;

/// Steps `base_fee_bits` toward [`FEE_FLOOR_MIN_BITS`] when `utilisation_ppt` is low.
///
/// One call moves by at most `max(1, fee / 100)` bits (1 bit, or 1% of the current fee,
/// whichever is larger). The result is never 0. A non-zero input is never increased.
/// Utilisation at or above [`LOW_UTILISATION_PPT`] leaves the fee where it is.
pub fn step_fee_floor(base_fee_bits: u64, utilisation_ppt: u64) -> u64 {
    if base_fee_bits == 0 {
        return FEE_FLOOR_MIN_BITS;
    }
    if utilisation_ppt >= LOW_UTILISATION_PPT {
        return base_fee_bits;
    }
    let step = (base_fee_bits / 100).max(1);
    base_fee_bits.saturating_sub(step).max(FEE_FLOOR_MIN_BITS)
}

/// Independent 4-dimensional EIP-1559 base fee vector (`F-01`): bytes, CPU, state growth, and
/// history retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeVector4D {
    pub byte_fee: u128,
    pub cpu_fee: u128,
    pub state_fee: u128,
    pub hist_fee: u128,
}

impl FeeVector4D {
    /// EIP-1559 adjustment denominator (`8` = `±12.5%` maximum step per epoch).
    pub const ELASTICITY_DENOMINATOR: u128 = 8;

    /// Returns a 4D fee vector with all dimensions initialized to `floor`.
    pub const fn uniform(floor: u128) -> Self {
        Self {
            byte_fee: floor,
            cpu_fee: floor,
            state_fee: floor,
            hist_fee: floor,
        }
    }

    /// Steps one fee dimension using pure integer EIP-1559 (`±12.5%` max step), floored at `floor`.
    pub const fn step_dimension(fee: u128, used: u64, target: u64, floor: u128) -> u128 {
        if target == 0 {
            return if fee < floor { floor } else { fee };
        }
        let target_u = target as u128;
        let used_u = used as u128;
        if used_u == target_u {
            return if fee < floor { floor } else { fee };
        }
        let denom = target_u * Self::ELASTICITY_DENOMINATOR;
        if used_u > target_u {
            let excess = used_u - target_u;
            let delta = (fee / denom).saturating_mul(excess)
                + ((fee % denom).saturating_mul(excess)) / denom;
            let delta = if delta == 0 { 1 } else { delta };
            let next = fee.saturating_add(delta);
            if next < floor { floor } else { next }
        } else {
            let deficit = target_u - used_u;
            let delta = (fee / denom).saturating_mul(deficit)
                + ((fee % denom).saturating_mul(deficit)) / denom;
            let next = fee.saturating_sub(delta);
            if next < floor { floor } else { next }
        }
    }

    /// Steps all four fee dimensions independently toward their respective `target` utilizations.
    pub const fn step(&self, used: [u64; 4], target: [u64; 4], floor: &Self) -> Self {
        Self {
            byte_fee: Self::step_dimension(self.byte_fee, used[0], target[0], floor.byte_fee),
            cpu_fee: Self::step_dimension(self.cpu_fee, used[1], target[1], floor.cpu_fee),
            state_fee: Self::step_dimension(self.state_fee, used[2], target[2], floor.state_fee),
            hist_fee: Self::step_dimension(self.hist_fee, used[3], target[3], floor.hist_fee),
        }
    }
}

/// Local hot-key contention multiplier (`F-01`, `1..=1024`).
///
/// Remains `1x` while a single state key accounts for at most `2,000 bps` (20%) of block/wave
/// traffic, then doubles every `800 bps` above `2,000 bps` up to `1,024x` at `10,000 bps`.
pub const fn local_contention_multiplier(key_share_bps: u16) -> u16 {
    if key_share_bps <= 2_000 {
        return 1;
    }
    let excess = (key_share_bps - 2_000) as u32;
    let shift = excess.div_ceil(800);
    let capped = if shift > 10 { 10 } else { shift };
    1u16 << capped
}

/// Standardized verification compute-unit (`CU`) cost classes for autonomous 3-axis
/// multidimensional resource pricing (`#18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u64)]
pub enum VerifyComputeClass {
    HybridMlDsa65 = 100,
    HybridMlDsa87 = 160,
    SlhDsa128 = 450,
    SlhDsa256s = 900,
    StarkSha384 = 2_500,
    RecursiveStark = 3_500,
    CredScriptOp = 2,
}

impl VerifyComputeClass {
    /// Deterministic compute-unit cost for this verification primitive.
    #[inline]
    pub const fn compute_units(self) -> u64 {
        self as u64
    }
}

/// 3-axis resource usage of a single transaction (`#18`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxResourceUsage {
    /// Serialized wire bandwidth and history retention footprint in bytes (non-refundable).
    pub wire_bytes: u64,
    /// Verification and execution compute units (non-refundable).
    pub compute_units: u64,
    /// Signed net persistent state entries added (`> 0` locks refundable bond; `< 0` refunds
    /// 100% of the state bond per deleted entry).
    pub net_state_entries_added: i64,
}

impl TxResourceUsage {
    /// Constructs a resource footprint from a signature/proof [`VerifyComputeClass`], optional
    /// additional compute units (e.g. CredScript ops), wire byte size, and signed state delta.
    #[inline]
    pub const fn for_verify_class(
        wire_bytes: u64,
        class: VerifyComputeClass,
        extra_cu: u64,
        net_state_entries_added: i64,
    ) -> Self {
        Self {
            wire_bytes,
            compute_units: class.compute_units().saturating_add(extra_cu),
            net_state_entries_added,
        }
    }
}

/// Autonomous 3-axis multidimensional fee and refundable state-bond market (`#18`).
///
/// Tracks three independent self-adjusting prices (`wire_byte_price_bits`,
/// `compute_unit_price_bits`, `state_bond_bits_per_entry`), each stepping independently by at
/// most `±12.5%` (`1 / 8`) per epoch against its own target utilization using pure integer
/// arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultidimensionalFeeMarket {
    pub wire_byte_price_bits: u128,
    pub compute_unit_price_bits: u128,
    pub state_bond_bits_per_entry: u128,
    pub min_wire_byte_price_bits: u128,
    pub min_compute_unit_price_bits: u128,
    pub min_state_bond_bits_per_entry: u128,
    pub target_bytes_per_epoch: u64,
    pub target_cu_per_epoch: u64,
    pub target_net_state_per_epoch: u64,
}

impl Default for MultidimensionalFeeMarket {
    fn default() -> Self {
        Self {
            wire_byte_price_bits: 10,
            compute_unit_price_bits: 10,
            state_bond_bits_per_entry: 1_000_000,
            min_wire_byte_price_bits: FEE_FLOOR_MIN_BITS as u128,
            min_compute_unit_price_bits: FEE_FLOOR_MIN_BITS as u128,
            min_state_bond_bits_per_entry: 1_000,
            target_bytes_per_epoch: 16 * 1024 * 1024,
            target_cu_per_epoch: 10_000_000,
            target_net_state_per_epoch: 10_000,
        }
    }
}

impl MultidimensionalFeeMarket {
    /// Elasticity denominator (`8` = `±12.5%` maximum price adjustment per epoch).
    pub const ELASTICITY_DENOMINATOR: u128 = 8;

    /// Creates a 3-axis fee market with explicit initial prices and per-epoch targets, defaulting
    /// each axis floor to [`FEE_FLOOR_MIN_BITS`].
    pub const fn new(
        wire_byte_price_bits: u128,
        compute_unit_price_bits: u128,
        state_bond_bits_per_entry: u128,
        target_bytes_per_epoch: u64,
        target_cu_per_epoch: u64,
        target_net_state_per_epoch: u64,
    ) -> Self {
        let floor = FEE_FLOOR_MIN_BITS as u128;
        Self {
            wire_byte_price_bits: if wire_byte_price_bits < floor {
                floor
            } else {
                wire_byte_price_bits
            },
            compute_unit_price_bits: if compute_unit_price_bits < floor {
                floor
            } else {
                compute_unit_price_bits
            },
            state_bond_bits_per_entry: if state_bond_bits_per_entry < floor {
                floor
            } else {
                state_bond_bits_per_entry
            },
            min_wire_byte_price_bits: floor,
            min_compute_unit_price_bits: floor,
            min_state_bond_bits_per_entry: floor,
            target_bytes_per_epoch,
            target_cu_per_epoch,
            target_net_state_per_epoch,
        }
    }

    /// Sets explicit per-axis minimum price floors, lifting any current price below its floor.
    pub const fn with_floors(
        mut self,
        min_wire_byte_price_bits: u128,
        min_compute_unit_price_bits: u128,
        min_state_bond_bits_per_entry: u128,
    ) -> Self {
        self.min_wire_byte_price_bits = min_wire_byte_price_bits;
        self.min_compute_unit_price_bits = min_compute_unit_price_bits;
        self.min_state_bond_bits_per_entry = min_state_bond_bits_per_entry;
        if self.wire_byte_price_bits < min_wire_byte_price_bits {
            self.wire_byte_price_bits = min_wire_byte_price_bits;
        }
        if self.compute_unit_price_bits < min_compute_unit_price_bits {
            self.compute_unit_price_bits = min_compute_unit_price_bits;
        }
        if self.state_bond_bits_per_entry < min_state_bond_bits_per_entry {
            self.state_bond_bits_per_entry = min_state_bond_bits_per_entry;
        }
        self
    }

    /// Steps one independent price axis by at most `±12.5%` (`1 / 8`) against `target`, floored
    /// at `floor`.
    ///
    /// Excess utilization above `2 * target` is clamped to `target` so even a burst epoch never
    /// moves the price by more than `+12.5%`.
    pub const fn step_axis(price: u128, used: u64, target: u64, floor: u128) -> u128 {
        if target == 0 {
            return if price < floor { floor } else { price };
        }
        let target_u = target as u128;
        let used_u = used as u128;
        if used_u == target_u {
            return if price < floor { floor } else { price };
        }
        let denom = target_u * Self::ELASTICITY_DENOMINATOR;
        if used_u > target_u {
            let raw_excess = used_u - target_u;
            let excess = if raw_excess > target_u {
                target_u
            } else {
                raw_excess
            };
            let delta = (price / denom)
                .saturating_mul(excess)
                .saturating_add(((price % denom).saturating_mul(excess)) / denom);
            let delta = if delta == 0 { 1 } else { delta };
            let next = price.saturating_add(delta);
            if next < floor { floor } else { next }
        } else {
            let deficit = target_u - used_u;
            let delta = (price / denom)
                .saturating_mul(deficit)
                .saturating_add(((price % denom).saturating_mul(deficit)) / denom);
            let delta = if delta == 0 && price > floor {
                1
            } else {
                delta
            };
            let next = price.saturating_sub(delta);
            if next < floor { floor } else { next }
        }
    }

    /// Returns the updated fee market state after one epoch with observed `(used_bytes, used_cu,
    /// net_state_entries_added)`. Negative net state growth maps to `0` state-growth utilization,
    /// relaxing `state_bond_bits_per_entry` downward by `-12.5%` toward its floor.
    pub const fn next_epoch(
        &self,
        used_bytes: u64,
        used_cu: u64,
        net_state_entries_added: i64,
    ) -> Self {
        let state_used = if net_state_entries_added <= 0 {
            0u64
        } else {
            net_state_entries_added as u64
        };
        Self {
            wire_byte_price_bits: Self::step_axis(
                self.wire_byte_price_bits,
                used_bytes,
                self.target_bytes_per_epoch,
                self.min_wire_byte_price_bits,
            ),
            compute_unit_price_bits: Self::step_axis(
                self.compute_unit_price_bits,
                used_cu,
                self.target_cu_per_epoch,
                self.min_compute_unit_price_bits,
            ),
            state_bond_bits_per_entry: Self::step_axis(
                self.state_bond_bits_per_entry,
                state_used,
                self.target_net_state_per_epoch,
                self.min_state_bond_bits_per_entry,
            ),
            ..*self
        }
    }

    /// Steps all three independent price axes in place for the completed epoch.
    pub fn step_epoch(&mut self, used_bytes: u64, used_cu: u64, net_state_entries_added: i64) {
        *self = self.next_epoch(used_bytes, used_cu, net_state_entries_added);
    }

    /// Quotes `(non_refundable_fee_bits, signed_state_bond_bits)` for `usage`:
    /// - `non_refundable_fee_bits = wire_bytes * wire_byte_price_bits + compute_units * compute_unit_price_bits`
    /// - `signed_state_bond_bits`: positive when `net_state_entries_added > 0` (refundable bond
    ///   locked), zero when `0`, and negative when `net_state_entries_added < 0` (**100% bond
    ///   refund** on state deletion).
    pub const fn quote_fee_and_bond(&self, usage: TxResourceUsage) -> (u128, i128) {
        let wire_fee = (usage.wire_bytes as u128).saturating_mul(self.wire_byte_price_bits);
        let compute_fee =
            (usage.compute_units as u128).saturating_mul(self.compute_unit_price_bits);
        let fee = wire_fee.saturating_add(compute_fee);
        let bond = if usage.net_state_entries_added > 0 {
            let locked = (usage.net_state_entries_added as u128)
                .saturating_mul(self.state_bond_bits_per_entry);
            if locked > i128::MAX as u128 {
                i128::MAX
            } else {
                locked as i128
            }
        } else if usage.net_state_entries_added < 0 {
            let deleted = usage.net_state_entries_added.unsigned_abs() as u128;
            let refunded = deleted.saturating_mul(self.state_bond_bits_per_entry);
            if refunded > i128::MAX as u128 {
                i128::MIN
            } else {
                -(refunded as i128)
            }
        } else {
            0
        };
        (fee, bond)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_utilisation_steps_down_by_at_most_one_bit_or_one_percent_and_never_up() {
        assert_eq!(LOW_UTILISATION_PPT, 250);
        assert_eq!(FEE_FLOOR_MIN_BITS, 1);

        // 1% of 10_000 is 100 bits, which is larger than 1.
        assert_eq!(step_fee_floor(10_000, 0), 9_900);
        // 1% of 50 is 0, so the step is 1 bit.
        assert_eq!(step_fee_floor(50, 0), 49);
        // At the line, and when the network is full, the fee is not raised.
        assert_eq!(step_fee_floor(10_000, LOW_UTILISATION_PPT), 10_000);
        assert_eq!(step_fee_floor(10_000, 1_000), 10_000);
        assert_eq!(step_fee_floor(10, 1_000), 10);
        assert_eq!(step_fee_floor(1, 0), 1);
        assert_eq!(step_fee_floor(0, 0), 1);
        assert_eq!(step_fee_floor(0, 1_000), 1);

        let mut fee = 10_000u64;
        for _ in 0..20_000 {
            let next = step_fee_floor(fee, 0);
            assert!(next >= 1);
            assert!(next <= fee);
            let cap = (fee / 100).max(1);
            if fee > 1 {
                assert!(fee - next <= cap);
                assert!(next < fee);
            }
            fee = next;
            if fee == 1 {
                break;
            }
        }
        assert_eq!(fee, 1);
        assert_eq!(step_fee_floor(fee, 0), 1);
    }

    #[test]
    fn multidimensional_fee_market_steps_each_axis_independently_by_at_most_12_5_percent() {
        let mut market = MultidimensionalFeeMarket::new(
            800, 1_600, 8_000, 1_000_000, // target wire bytes
            500_000,   // target CU
            1_000,     // target net state entries
        )
        .with_floors(100, 200, 1_000);

        // Epoch 1: wire bytes saturated (3x target -> clamped to +12.5%), CU exactly at target
        // (0% change), net state shrinking (-500 -> 0 utilization -> -12.5%).
        market.step_epoch(3_000_000, 500_000, -500);
        assert_eq!(market.wire_byte_price_bits, 900); // 800 + 12.5% = 900
        assert_eq!(market.compute_unit_price_bits, 1_600); // unchanged
        assert_eq!(market.state_bond_bits_per_entry, 7_000); // 8_000 - 12.5% = 7_000

        // Epoch 2: wire bytes empty (-12.5%), CU overloaded (+12.5%), state at target (0%).
        market.step_epoch(0, 1_000_000, 1_000);
        assert_eq!(market.wire_byte_price_bits, 788); // 900 - floor(900/8 = 112) = 788
        assert_eq!(market.compute_unit_price_bits, 1_800); // 1_600 + 12.5% = 1_800
        assert_eq!(market.state_bond_bits_per_entry, 7_000); // unchanged

        // Sustained empty epochs walk prices down to their floors without crossing below.
        for _ in 0..200 {
            market.step_epoch(0, 0, -100);
        }
        assert_eq!(market.wire_byte_price_bits, 100);
        assert_eq!(market.compute_unit_price_bits, 200);
        assert_eq!(market.state_bond_bits_per_entry, 1_000);
    }

    #[test]
    fn verify_compute_classes_price_slh_dsa_256s_vs_hybrid_mldsa65_and_refund_state_bonds_100pct() {
        assert_eq!(VerifyComputeClass::HybridMlDsa65.compute_units(), 100);
        assert_eq!(VerifyComputeClass::HybridMlDsa87.compute_units(), 160);
        assert_eq!(VerifyComputeClass::SlhDsa128.compute_units(), 450);
        assert_eq!(VerifyComputeClass::SlhDsa256s.compute_units(), 900);
        assert_eq!(VerifyComputeClass::StarkSha384.compute_units(), 2_500);
        assert_eq!(VerifyComputeClass::RecursiveStark.compute_units(), 3_500);
        assert_eq!(VerifyComputeClass::CredScriptOp.compute_units(), 2);

        let market = MultidimensionalFeeMarket::new(
            10,        // 10 bits / wire byte
            100,       // 100 bits / CU
            5_000_000, // 5_000_000 bits / state entry bond
            1_000_000, 1_000_000, 1_000,
        );

        let hybrid_tx = TxResourceUsage::for_verify_class(
            3_500, // ~3.5 KiB Hybrid ML-DSA-65 tx
            VerifyComputeClass::HybridMlDsa65,
            3 * VerifyComputeClass::CredScriptOp.compute_units(),
            2,
        );
        let slh_tx = TxResourceUsage::for_verify_class(
            30_000, // ~30 KiB SLH-DSA-256s tx
            VerifyComputeClass::SlhDsa256s,
            3 * VerifyComputeClass::CredScriptOp.compute_units(),
            2,
        );

        let (hybrid_fee, hybrid_bond) = market.quote_fee_and_bond(hybrid_tx);
        let (slh_fee, slh_bond) = market.quote_fee_and_bond(slh_tx);

        // Hybrid: 3_500 * 10 + 106 * 100 = 35_000 + 10_600 = 45_600 bits.
        assert_eq!(hybrid_fee, 45_600);
        assert_eq!(hybrid_bond, 10_000_000);
        // SLH-DSA-256s: 30_000 * 10 + 906 * 100 = 300_000 + 90_600 = 390_600 bits.
        assert_eq!(slh_fee, 390_600);
        assert_eq!(slh_bond, 10_000_000);
        assert!(slh_fee > hybrid_fee);

        // Deleting those same 2 state entries refunds 100% of the state bond (-10_000_000).
        let cleanup_tx =
            TxResourceUsage::for_verify_class(400, VerifyComputeClass::HybridMlDsa65, 0, -2);
        let (cleanup_fee, cleanup_bond) = market.quote_fee_and_bond(cleanup_tx);
        assert_eq!(cleanup_fee, 400 * 10 + 100 * 100);
        assert_eq!(cleanup_bond, -10_000_000);
        assert_eq!(hybrid_bond + cleanup_bond, 0);

        // Neutral state delta locks/refunds zero bond.
        let (_, zero_bond) = market.quote_fee_and_bond(TxResourceUsage {
            wire_bytes: 512,
            compute_units: VerifyComputeClass::StarkSha384.compute_units(),
            net_state_entries_added: 0,
        });
        assert_eq!(zero_bond, 0);
    }
}
