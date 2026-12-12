//! Work per credit (`docs/WHITEPAPER.md` §5.3).
//!
//! Each epoch already knows how much verified work was done and how many credits were paid
//! for it. The published rate is a smoothed quotient of those two. It steps by at most 1% in
//! one epoch. It is a measure. It does not move credits between people, and it does not mint
//! a coin.

use xcr_primitives::{Amount, BITS_PER_CREDIT};

/// Fixed-point unit `1.000000`.
pub const MICRO_SCALE: u64 = 1_000_000;

/// Credits paid and work units for one observation, packed as 16 bytes so a ledger record
/// can store the rate later. Not a WAL tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkCreditRecord {
    pub credits_paid: u64,
    pub work_units: u64,
}

impl WorkCreditRecord {
    pub const ENCODED_LEN: usize = 16;

    /// Little-endian `credits_paid` then little-endian `work_units`.
    pub const fn to_bytes(self) -> [u8; Self::ENCODED_LEN] {
        let credits = self.credits_paid.to_le_bytes();
        let work = self.work_units.to_le_bytes();
        [
            credits[0], credits[1], credits[2], credits[3], credits[4], credits[5], credits[6],
            credits[7], work[0], work[1], work[2], work[3], work[4], work[5], work[6], work[7],
        ]
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::ENCODED_LEN {
            return None;
        }
        let credits_paid = u64::from_le_bytes(bytes[..8].try_into().ok()?);
        let work_units = u64::from_le_bytes(bytes[8..].try_into().ok()?);
        Some(Self {
            credits_paid,
            work_units,
        })
    }
}

/// Verified work per credit, in micro-units of work per credit.
///
/// A sample is `work * MICRO_SCALE / credits`. The stored rate blends that sample over 64
/// epochs and then clamps the step to 1%. An epoch with no work, or that paid no credits,
/// leaves the rate where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkPerCreditEma {
    pub work_per_credit_micros_ema: u64,
}

impl WorkPerCreditEma {
    pub const fn new(initial_work_per_credit_micros: u64) -> Self {
        Self {
            work_per_credit_micros_ema: if initial_work_per_credit_micros == 0 {
                1
            } else {
                initial_work_per_credit_micros
            },
        }
    }

    pub const fn rate_micros(&self) -> u64 {
        self.work_per_credit_micros_ema
    }

    /// Folds one epoch into the rate. Returns the rate after the fold.
    pub fn observe_epoch(&mut self, epoch_verified_work: u128, distributed_xcr: Amount) -> u64 {
        if epoch_verified_work == 0 || distributed_xcr.is_zero() {
            return self.work_per_credit_micros_ema;
        }
        let sample = ((epoch_verified_work
            .saturating_mul(BITS_PER_CREDIT as u128)
            .saturating_mul(MICRO_SCALE as u128))
            / (distributed_xcr.bits() as u128))
            .clamp(1, u64::MAX as u128) as u64;
        let blended = (((self.work_per_credit_micros_ema as u128) * 63 + (sample as u128)) / 64)
            .max(1) as u64;
        let max_step = ((self.work_per_credit_micros_ema as u128) / 100).max(1) as u64;
        self.work_per_credit_micros_ema = blended.clamp(
            self.work_per_credit_micros_ema
                .saturating_sub(max_step)
                .max(1),
            self.work_per_credit_micros_ema.saturating_add(max_step),
        );
        self.work_per_credit_micros_ema
    }
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `WorkPerCreditEma` (docs/NAMING_MIGRATION.md)"
)]
pub type EndogenousThermodynamicIndex = WorkPerCreditEma;
// xcr-rename: keep-end

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_work_spike_moves_the_rate_by_at_most_one_percent() {
        let mut rate = WorkPerCreditEma::new(1_000_000);
        let next = rate.observe_epoch(u128::MAX / 4, Amount::from_bits(1));
        assert!(next > 1_000_000 && next <= 1_010_000);
        let down = rate.observe_epoch(1, Amount::from_credits(1_000_000).unwrap());
        assert!(down < next);
        assert!(down >= next - next / 100);
    }

    #[test]
    fn work_credit_record_round_trips_as_sixteen_bytes() {
        let sample = WorkCreditRecord {
            credits_paid: 12,
            work_units: 0x0102_0304_0506_0708,
        };
        let bytes = sample.to_bytes();
        assert_eq!(bytes.len(), 16);
        assert_eq!(bytes[..8], 12u64.to_le_bytes());
        assert_eq!(bytes[8..], 0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(WorkCreditRecord::from_bytes(&bytes), Some(sample));
        assert!(WorkCreditRecord::from_bytes(&bytes[..15]).is_none());
        let extreme = WorkCreditRecord {
            credits_paid: u64::MAX,
            work_units: 0,
        };
        assert_eq!(
            WorkCreditRecord::from_bytes(&extreme.to_bytes()),
            Some(extreme)
        );
    }

    #[test]
    fn an_epoch_that_paid_nothing_leaves_the_rate_where_it_was() {
        let mut rate = WorkPerCreditEma::new(1_000_000);
        assert_eq!(rate.observe_epoch(50_000, Amount::ZERO), 1_000_000);
        assert_eq!(
            rate.observe_epoch(0, Amount::from_credits(1).unwrap()),
            1_000_000
        );
    }
}
