// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! **Holder consent** (`docs/UPGRADES.md` §12 item 3): the rule that lets coin holders refuse a
//! signalled change that compute backs, from private signals (`xcr_stark_circuits::holder_signal`).
//!
//! Holders can refuse but never start a change: this rule only ever fails a deployment that the
//! 85% compute rule (§3) would let through, and is meant to be called beside it. Silence is
//! consent, so low turnout can't block an upgrade. Weight is the value of shielded-pool notes
//! that existed at the **snapshot**, [`HOLDER_SNAPSHOT_EPOCHS`] before the signalling window
//! opens, so coins bought or borrowed after it carry none.
//!
//! Signals travel as **sealed operations**: [`encode_holder_signal_op`] / [`holder_signal_op_id`]
//! freeze the bytes a seal commits to. Pool deposits may stay closed (no notes ⇒ no signals);
//! the encoding and refusal thresholds are still constitutional.
//!
//! The values are those of `docs/UPGRADES.md` §12 ("Values chosen").

use std::collections::BTreeSet;

use xcr_crypto::domain_hash;
use xcr_primitives::{EpochId, Hash32};

/// How long before a signalling window opens the holder snapshot is taken (30 days).
pub const HOLDER_SNAPSHOT_EPOCHS: u64 = 43_200;

/// The least share of the pool's value at the snapshot, in basis points, that must signal no
/// for holders to refuse (10%).
pub const HOLDER_REFUSAL_BPS: u128 = 1_000;

/// The epoch whose pool note set the holders of a window opening at `window_start` signal with:
/// [`HOLDER_SNAPSHOT_EPOCHS`] before it, or genesis for a window that opens sooner.
pub const fn holder_snapshot_epoch(window_start: EpochId) -> EpochId {
    EpochId(window_start.0.saturating_sub(HOLDER_SNAPSHOT_EPOCHS))
}

/// The holder signals counted for one proposal: weight for and against, the signal
/// nullifiers already counted, and the frozen snapshot pool value once initialized (`M-2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HolderTally {
    pub yes_weight: u128,
    pub no_weight: u128,
    counted: BTreeSet<[u8; 32]>,
    snapshot_pool_value: Option<u128>,
}

impl HolderTally {
    /// Counts a verified signal of `value` whose signal nullifier is `nullifier`. A note gives
    /// one nullifier per proposal, so its first signal counts and any later one is refused,
    /// whatever it chooses. Returns whether it was counted.
    pub fn count(&mut self, nullifier: [u8; 32], value: u64, yes: bool) -> bool {
        if !self.counted.insert(nullifier) {
            return false;
        }
        let w = u128::from(value);
        if yes {
            self.yes_weight = self.yes_weight.saturating_add(w);
        } else {
            self.no_weight = self.no_weight.saturating_add(w);
        }
        true
    }

    /// Counts a verified signal bound to `pool_value_at_snapshot`, refusing empty snapshots (`0`)
    /// and freezing `snapshot_pool_value` on first initialization so later signals with a
    /// mismatched snapshot pool value are rejected (`M-2`).
    pub fn count_with_snapshot(
        &mut self,
        nullifier: [u8; 32],
        value: u64,
        yes: bool,
        pool_value_at_snapshot: u128,
    ) -> bool {
        if pool_value_at_snapshot == 0 {
            return false;
        }
        if let Some(frozen) = self.snapshot_pool_value
            && frozen != pool_value_at_snapshot
        {
            return false;
        }
        if !self.count(nullifier, value, yes) {
            return false;
        }
        self.snapshot_pool_value = Some(pool_value_at_snapshot);
        true
    }

    /// The frozen snapshot pool value once initialized via [`Self::count_with_snapshot`] or
    /// [`Self::from_row`].
    #[inline]
    pub const fn snapshot_pool_value(&self) -> Option<u128> {
        self.snapshot_pool_value
    }

    /// Whether these signals refuse the proposal, given the pool's value at the snapshot.
    pub fn refuses(&self, pool_value_at_snapshot: u128) -> bool {
        holders_refuse(self.yes_weight, self.no_weight, pool_value_at_snapshot)
    }
}

/// Holders refuse a change when, over its window, the snapshot pool is non-empty, the weight
/// signalling no is more than the weight signalling yes, **and** at least [`HOLDER_REFUSAL_BPS`]
/// of the value the pool held at the snapshot. With an empty pool nobody can refuse.
pub fn holders_refuse(yes_weight: u128, no_weight: u128, pool_value_at_snapshot: u128) -> bool {
    pool_value_at_snapshot > 0
        && no_weight > yes_weight
        && no_weight > 0
        && no_weight.saturating_mul(10_000)
            >= pool_value_at_snapshot.saturating_mul(HOLDER_REFUSAL_BPS)
}

/// Yes / no choice byte on the wire (matches `xcr_stark_circuits::holder_signal::HolderChoice`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HolderChoiceWire {
    No = 0,
    Yes = 1,
}

impl HolderChoiceWire {
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::No),
            1 => Some(Self::Yes),
            _ => None,
        }
    }

    pub const fn is_yes(self) -> bool {
        matches!(self, Self::Yes)
    }
}

/// Public fields of a holder signal as sealed (matches the STARK statement wire layout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedHolderSignal {
    pub snapshot_root: [u8; 32],
    pub unspent_root: [u8; 32],
    pub proposal: [u8; 32],
    pub choice: HolderChoiceWire,
    pub value: u64,
    pub signal_nullifier: [u8; 32],
    /// Deployment version this signal votes on (`RuleEntry::rules.version`).
    pub version: u16,
    /// Pool value at the snapshot, committed with the op so every node tallies the same refuse bar.
    pub pool_value_at_snapshot: u128,
    /// STARK proof bytes (`HolderSignalProof::to_bytes`). Empty is refused by [`decode_holder_signal_op`].
    pub proof: Vec<u8>,
}

impl SealedHolderSignal {
    /// Statement body size (without version / pool / proof): matches stark `WIRE_BYTES`.
    pub const STATEMENT_BYTES: usize = 32 + 32 + 32 + 1 + 8 + 32;
}

/// Domain for the sealed-op id a seal lists in its body.
pub const HOLDER_SIGNAL_OP_DOMAIN: &str = "XCR.HOLDER.SIGNAL.OP.V1";

/// Largest STARK proof a sealed holder signal may carry.
pub const MAX_HOLDER_SIGNAL_PROOF_BYTES: usize = 256 * 1024;

/// Encodes a holder signal as sealed-operation bytes: statement ‖ version ‖ pool ‖ proof.
pub fn encode_holder_signal_op(signal: &SealedHolderSignal) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(SealedHolderSignal::STATEMENT_BYTES + 2 + 16 + 4 + signal.proof.len());
    out.extend_from_slice(&signal.snapshot_root);
    out.extend_from_slice(&signal.unspent_root);
    out.extend_from_slice(&signal.proposal);
    out.push(signal.choice.to_byte());
    out.extend_from_slice(&signal.value.to_le_bytes());
    out.extend_from_slice(&signal.signal_nullifier);
    out.extend_from_slice(&signal.version.to_le_bytes());
    out.extend_from_slice(&signal.pool_value_at_snapshot.to_le_bytes());
    out.extend_from_slice(&(signal.proof.len() as u32).to_le_bytes());
    out.extend_from_slice(&signal.proof);
    out
}

/// Parses [`encode_holder_signal_op`]. Refuses truncated bodies, unknown choice bytes, empty
/// proofs, and proofs above [`MAX_HOLDER_SIGNAL_PROOF_BYTES`].
pub fn decode_holder_signal_op(bytes: &[u8]) -> Option<SealedHolderSignal> {
    const HEAD: usize = SealedHolderSignal::STATEMENT_BYTES + 2 + 16 + 4;
    if bytes.len() < HEAD {
        return None;
    }
    let choice = HolderChoiceWire::from_byte(bytes[96])?;
    let value = u64::from_le_bytes(bytes[97..105].try_into().ok()?);
    let version = u16::from_le_bytes(bytes[137..139].try_into().ok()?);
    let pool_value_at_snapshot = u128::from_le_bytes(bytes[139..155].try_into().ok()?);
    let proof_len = u32::from_le_bytes(bytes[155..159].try_into().ok()?) as usize;
    if proof_len == 0 || proof_len > MAX_HOLDER_SIGNAL_PROOF_BYTES {
        return None;
    }
    if bytes.len() != HEAD + proof_len {
        return None;
    }
    Some(SealedHolderSignal {
        snapshot_root: bytes[0..32].try_into().ok()?,
        unspent_root: bytes[32..64].try_into().ok()?,
        proposal: bytes[64..96].try_into().ok()?,
        choice,
        value,
        signal_nullifier: bytes[105..137].try_into().ok()?,
        version,
        pool_value_at_snapshot,
        proof: bytes[159..].to_vec(),
    })
}

/// Seal body op id for an encoded holder signal.
pub fn holder_signal_op_id(encoded: &[u8]) -> Hash32 {
    domain_hash(HOLDER_SIGNAL_OP_DOMAIN, &[encoded])
}

/// Counts a decoded sealed signal into `tally`. Does not verify the STARK (callers verify first
/// when the pool is open); enforces nullifier-once and frozen `pool_value_at_snapshot` (`M-2`).
pub fn count_sealed_holder_signal(tally: &mut HolderTally, signal: &SealedHolderSignal) -> bool {
    tally.count_with_snapshot(
        signal.signal_nullifier,
        signal.value,
        signal.choice.is_yes(),
        signal.pool_value_at_snapshot,
    )
}

/// One deployment's holder tally as the ledger stores it after a seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderTallyRow {
    pub version: u16,
    pub yes_weight: u128,
    pub no_weight: u128,
    pub pool_value_at_snapshot: u128,
    pub nullifiers: Vec<[u8; 32]>,
}

impl HolderTally {
    /// Snapshot rows for WAL / catch-up (`nullifiers` sorted).
    pub fn to_row(&self, version: u16, pool_value_at_snapshot: u128) -> HolderTallyRow {
        let mut nullifiers: Vec<[u8; 32]> = self.counted.iter().copied().collect();
        nullifiers.sort_unstable();
        HolderTallyRow {
            version,
            yes_weight: self.yes_weight,
            no_weight: self.no_weight,
            pool_value_at_snapshot,
            nullifiers,
        }
    }

    /// Restores a row written by [`Self::to_row`].
    pub fn from_row(row: &HolderTallyRow) -> Self {
        let mut counted = BTreeSet::new();
        for nf in &row.nullifiers {
            counted.insert(*nf);
        }
        Self {
            yes_weight: row.yes_weight,
            no_weight: row.no_weight,
            counted,
            snapshot_pool_value: (row.pool_value_at_snapshot > 0)
                .then_some(row.pool_value_at_snapshot),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Holders refuse only with more no than yes and at least a tenth of the pool's value at the
    /// snapshot; silence never refuses, and a note counts once.
    #[test]
    fn holders_refuse_with_a_tenth_of_the_pool_and_more_no_than_yes() {
        let pool = 1_000_000u128;
        // Silence is consent.
        assert!(!holders_refuse(0, 0, pool));
        assert!(!HolderTally::default().refuses(pool));
        // A tenth of the pool saying no, nobody saying yes: refused; one bit less is not.
        assert!(holders_refuse(0, 100_000, pool));
        assert!(!holders_refuse(0, 99_999, pool));
        // More yes than no keeps the change, however much says no.
        assert!(!holders_refuse(600_000, 400_000, pool));
        assert!(!holders_refuse(400_000, 400_000, pool));
        assert!(holders_refuse(399_999, 400_000, pool));
        // An empty pool can never refuse anything (M-2).
        assert!(!holders_refuse(0, 0, 0));
        assert!(!holders_refuse(0, 1, 0));

        let mut t = HolderTally::default();
        assert!(t.count([1; 32], 60_000, false));
        assert!(t.count([2; 32], 50_000, false));
        // The same note again, even changing its mind, is not counted.
        assert!(!t.count([1; 32], 60_000, true));
        assert_eq!((t.yes_weight, t.no_weight), (0, 110_000));
        assert!(t.refuses(pool));
        assert!(t.count([3; 32], 200_000, true));
        assert!(!t.refuses(pool));
    }

    #[test]
    fn the_snapshot_is_thirty_days_before_the_window() {
        assert_eq!(HOLDER_SNAPSHOT_EPOCHS, 43_200);
        assert_eq!(HOLDER_REFUSAL_BPS, 1_000);
        assert_eq!(holder_snapshot_epoch(EpochId(100_000)), EpochId(56_800));
        assert_eq!(holder_snapshot_epoch(EpochId(1_000)), EpochId(0));
    }

    #[test]
    fn sealed_holder_signal_round_trips_and_pins_op_id() {
        let signal = SealedHolderSignal {
            snapshot_root: [0x11; 32],
            unspent_root: [0x22; 32],
            proposal: [0x33; 32],
            choice: HolderChoiceWire::No,
            value: 100_000,
            signal_nullifier: [0x44; 32],
            version: 2,
            pool_value_at_snapshot: 1_000_000,
            proof: vec![0xAB; 64],
        };
        let encoded = encode_holder_signal_op(&signal);
        assert_eq!(decode_holder_signal_op(&encoded).as_ref(), Some(&signal));
        assert!(decode_holder_signal_op(&encoded[..encoded.len() - 1]).is_none());
        assert!(decode_holder_signal_op(&[]).is_none());
        let mut empty_proof = signal.clone();
        empty_proof.proof.clear();
        assert!(decode_holder_signal_op(&encode_holder_signal_op(&empty_proof)).is_none());

        let id = holder_signal_op_id(&encoded);
        assert_ne!(id, Hash32::ZERO);
        assert_eq!(id, holder_signal_op_id(&encoded));

        let mut tally = HolderTally::default();
        assert!(count_sealed_holder_signal(&mut tally, &signal));
        assert!(!count_sealed_holder_signal(&mut tally, &signal));
        // M-2: A second signal naming a different `pool_value_at_snapshot` is rejected without
        // mutating the frozen snapshot value or weights.
        let mut mismatched = signal.clone();
        mismatched.signal_nullifier = [0x55; 32];
        mismatched.pool_value_at_snapshot = 1;
        assert!(!count_sealed_holder_signal(&mut tally, &mismatched));
        assert_eq!(
            tally.snapshot_pool_value(),
            Some(signal.pool_value_at_snapshot)
        );
        assert_eq!(tally.no_weight, u128::from(signal.value));
        assert!(tally.refuses(signal.pool_value_at_snapshot));

        let row = tally.to_row(signal.version, signal.pool_value_at_snapshot);
        let restored = HolderTally::from_row(&row);
        assert_eq!(restored.yes_weight, tally.yes_weight);
        assert_eq!(restored.no_weight, tally.no_weight);
        assert!(restored.refuses(signal.pool_value_at_snapshot));
        assert!(!count_sealed_holder_signal(
            &mut HolderTally::from_row(&row),
            &signal
        ));
    }

    /// Refusal boundary pins: exact tenth, silence, yes≥no, unspent-at-snapshot params frozen.
    #[test]
    fn refusal_boundaries_are_pinned() {
        const POOL: u128 = 10_000;
        let tenth = POOL * HOLDER_REFUSAL_BPS / 10_000;
        assert_eq!(tenth, 1_000);
        assert!(holders_refuse(0, tenth, POOL));
        assert!(!holders_refuse(0, tenth - 1, POOL));
        assert!(!holders_refuse(0, 0, POOL), "silence is consent");
        assert!(
            !holders_refuse(tenth, tenth, POOL),
            "yes == no is not refuse"
        );
        assert!(holders_refuse(tenth - 1, tenth, POOL));
        assert_eq!(
            holder_snapshot_epoch(EpochId(HOLDER_SNAPSHOT_EPOCHS)),
            EpochId(0)
        );
        assert_eq!(
            holder_snapshot_epoch(EpochId(HOLDER_SNAPSHOT_EPOCHS + 7)),
            EpochId(7)
        );
    }

    #[test]
    fn a_tally_under_the_ten_percent_line_does_not_trip_and_silence_is_not_a_refusal() {
        const POOL: u128 = 1_000_000;
        let line = POOL * HOLDER_REFUSAL_BPS / 10_000;
        assert_eq!(line, 100_000);
        assert!(!holders_refuse(0, line - 1, POOL), "under the 10% line");
        assert!(holders_refuse(0, line, POOL), "at the 10% line");
        assert!(holders_refuse(0, line + 1, POOL), "above the 10% line");
        assert!(!holders_refuse(0, 0, POOL), "silence is not a refusal");
        assert!(!HolderTally::default().refuses(POOL));
    }
}
