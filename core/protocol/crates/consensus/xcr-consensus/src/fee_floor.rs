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
}
