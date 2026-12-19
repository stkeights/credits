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

//! Pure `#![no_std]` Sans-I/O crash-safe WAL staging, validation, atomic-group, `O(k)`
//! [`LedgerUndoLog`] rollback, and torn-write / RAID-6 recovery state machine.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Atomic batch validation order, unknown-account refusal, shielded-pool
//!   conservation checks, epoch-settlement checks, spend-guard semantics, daily-limit checks,
//!   seal-day free-transfer checks, and `O(k)` undo-log rollback define deterministic state
//!   transitions shared by every node.
//! - `[CUSTODY-STORAGE-FROZEN]`: `XCRWAL02` sequential frame replay, torn-tail truncation bounds,
//!   mid-log damage detection, and RAID-6 sector healing rules are frozen for backwards-readable
//!   crash recovery across node upgrades.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;
use core::ops::Deref;

use xcr_primitives::Address;

use crate::disk_formats::{
    DiskFormatError, WAL_FRAME_HEADER_LEN, WAL_FRAME_OVERHEAD, decode_raw_wal_frame,
    encode_wal_record_frame_into, verify_and_heal_wal_bytes,
};
use crate::ledger_state::LedgerState;
use crate::snapshot::debited_accounts_of_record;
use crate::undo::LedgerUndoLog;
use crate::wal_header::{
    MAX_WAL_PAYLOAD_LEN, is_known_wal_tag, is_retired_wal_tag, record_checksum_16,
};
use crate::wal_record::{WAL_MAGIC, WalRecord};

/// Maximum corrupted byte span scanned forward looking for an intact `XCRWAL02` frame (`64 MiB`).
/// If more unverified bytes remain past this horizon without locating an intact frame, recovery
/// fails closed instead of silently truncating unverified bytes.
pub const MAX_WAL_DAMAGE_SCAN_BYTES: usize = 64 * 1024 * 1024;
/// Maximum total payload bytes hashed across candidate frame probes during one damage scan.
const MAX_WAL_DAMAGE_HASH_BYTES: usize = 128 * 1024 * 1024;
/// Maximum candidate frame MAC verifications attempted during one damage scan.
const MAX_WAL_CANDIDATE_PROBES: usize = 65_536;

// ============================================================================================== //
// Pure Sans-I/O durability sink trait
// ============================================================================================== //

/// Pure `#![no_std]` durability sink for serialized `XCRWAL02` WAL bytes.
pub trait WalByteSink {
    type Error;
    /// Appends `bytes` to the WAL and, when `sync_now` is true, durably flushes (`fsync`).
    /// On error, the sink must truncate back to the pre-write length so no partial frame remains.
    fn append_bytes(&mut self, bytes: &[u8], sync_now: bool) -> Result<(), Self::Error>;
    /// Durably flushes (`fsync`) any previously buffered non-synced writes.
    fn sync_durably(&mut self) -> Result<(), Self::Error>;
}

// ============================================================================================== //
// Errors & replay reports
// ============================================================================================== //

/// Deterministic error returned by [`WalEngine`] validation, staging, grouping, and sink writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalEngineError<E = Infallible> {
    /// A record attempted to set the balance of an account absent from [`LedgerState::accounts`].
    UnknownAccount(Address),
    /// A shielded-pool record failed conservation, replay, or snapshot-only gating rules.
    PqPoolRefused(String),
    /// An epoch settlement record failed supply conservation, monotonicity, or supply-floor checks.
    EpochSettlementRefused(String),
    /// The active [`WalSpendGuard`] refused a debit against this account.
    SpendGuardBlocked(Address),
    /// A record attempted to spend more than an account's remaining daily limit.
    DailyLimitExceeded(String),
    /// A free transfer named a UTC day different from the active seal's day.
    FreeTransferOffSealDay(String),
    /// Preflight mode is active: nothing may be written or staged.
    PreflightStop,
    /// An atomic group is already open.
    GroupAlreadyOpen,
    /// No atomic group is currently open.
    NoGroupOpen,
    /// A staged operation is already open.
    StageAlreadyOpen,
    /// No staged operation is currently open.
    NoStageOpen,
    /// Frame encoding failed size limits or decode round-trip verification.
    FrameEncodeFailed,
    /// The underlying [`WalByteSink`] failed to persist or sync WAL bytes.
    Sink(E),
}

impl<E> WalEngineError<E> {
    /// Maps the sink error variant while leaving all pure engine error variants unchanged.
    pub fn map_sink<F>(self, f: impl FnOnce(E) -> F) -> WalEngineError<F> {
        match self {
            Self::UnknownAccount(a) => WalEngineError::UnknownAccount(a),
            Self::PqPoolRefused(s) => WalEngineError::PqPoolRefused(s),
            Self::EpochSettlementRefused(s) => WalEngineError::EpochSettlementRefused(s),
            Self::SpendGuardBlocked(a) => WalEngineError::SpendGuardBlocked(a),
            Self::DailyLimitExceeded(s) => WalEngineError::DailyLimitExceeded(s),
            Self::FreeTransferOffSealDay(s) => WalEngineError::FreeTransferOffSealDay(s),
            Self::PreflightStop => WalEngineError::PreflightStop,
            Self::GroupAlreadyOpen => WalEngineError::GroupAlreadyOpen,
            Self::NoGroupOpen => WalEngineError::NoGroupOpen,
            Self::StageAlreadyOpen => WalEngineError::StageAlreadyOpen,
            Self::NoStageOpen => WalEngineError::NoStageOpen,
            Self::FrameEncodeFailed => WalEngineError::FrameEncodeFailed,
            Self::Sink(e) => WalEngineError::Sink(f(e)),
        }
    }
}

impl WalEngineError<Infallible> {
    /// Widens a sink-free [`WalEngineError`] into `WalEngineError<E>` for any sink error type `E`.
    pub fn widen<E>(self) -> WalEngineError<E> {
        self.map_sink(|never| match never {})
    }
}

impl<E: fmt::Display> fmt::Display for WalEngineError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAccount(addr) => {
                write!(
                    f,
                    "no account {} exists to set a balance for",
                    addr.short_hex()
                )
            }
            Self::PqPoolRefused(msg) => write!(f, "shielded pool record refused: {msg}"),
            Self::EpochSettlementRefused(msg) => write!(f, "epoch settlement refused: {msg}"),
            Self::SpendGuardBlocked(addr) => {
                write!(
                    f,
                    "spend guard blocked debit from account {}",
                    addr.short_hex()
                )
            }
            Self::DailyLimitExceeded(msg) => write!(f, "daily limit exceeded: {msg}"),
            Self::FreeTransferOffSealDay(msg) => write!(f, "free transfer off seal day: {msg}"),
            Self::PreflightStop => {
                f.write_str("the ledger is in preflight mode: nothing may be appended")
            }
            Self::GroupAlreadyOpen => f.write_str("an atomic WAL group is already open"),
            Self::NoGroupOpen => f.write_str("no atomic WAL group is open"),
            Self::StageAlreadyOpen => f.write_str("a staged WAL operation is already open"),
            Self::NoStageOpen => f.write_str("no staged WAL operation is open"),
            Self::FrameEncodeFailed => f.write_str("WAL record frame encoding failed"),
            Self::Sink(e) => write!(f, "WAL sink error: {e}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for WalEngineError<E> {}

/// Mid-log corruption detected during WAL replay: a frame failed verification while an intact
/// chained frame follows it, so truncating at `offset` would silently discard committed records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalMidLogDamage {
    /// Byte offset where the first unverified frame begins.
    pub offset: usize,
    /// Sequence number expected at `offset`.
    pub expected_seq: u64,
    /// Byte offset of the first intact frame following the damaged region.
    pub intact_offset: usize,
    /// Sequence number of the intact frame at `intact_offset`.
    pub intact_seq: u64,
    /// Total byte length of the inspected WAL buffer.
    pub wal_len: usize,
}

/// Deterministic error returned by [`WalEngine::from_replayed_wal_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalReplayError {
    /// Missing or invalid `XCRWAL02` 8-byte header magic.
    InvalidMagic,
    /// RAID-6 parity sidecar reported unrecoverable multi-sector stripe corruption (> 2 sectors).
    UnrecoverableParity(DiskFormatError),
    /// A corrupted frame is followed by an intact chained frame (fail closed; never truncate).
    MidLogDamage(WalMidLogDamage),
    /// Forward damage scan exceeded its bounded byte or probe budget with unverified bytes left.
    DamageScanBudgetExceeded {
        offset: usize,
        remaining_bytes: usize,
    },
    /// A MAC-verified frame carried a retired pre-genesis record tag.
    RetiredTag { offset: usize, seq: u64, tag: u8 },
    /// A MAC-verified frame carried an unknown record tag (e.g. written by a newer release).
    UnknownTag { offset: usize, seq: u64, tag: u8 },
    /// A MAC-verified frame with a known tag failed payload decoding.
    UndecodablePayload { offset: usize, seq: u64, tag: u8 },
    /// A replayed record violated shielded-pool conservation or replay rules.
    PqPoolRefused {
        offset: usize,
        seq: u64,
        reason: String,
    },
    /// A replayed record violated epoch-settlement supply or monotonicity rules.
    EpochSettlementRefused {
        offset: usize,
        seq: u64,
        reason: String,
    },
}

impl fmt::Display for WalReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid XCRWAL02 header magic"),
            Self::UnrecoverableParity(e) => write!(f, "unrecoverable WAL parity error: {e}"),
            Self::MidLogDamage(d) => write!(
                f,
                "WAL damaged in the middle at byte offset {} (expected seq {}); intact frame seq {} follows at byte offset {} ({} bytes would be lost)",
                d.offset,
                d.expected_seq,
                d.intact_seq,
                d.intact_offset,
                d.wal_len.saturating_sub(d.offset),
            ),
            Self::DamageScanBudgetExceeded {
                offset,
                remaining_bytes,
            } => write!(
                f,
                "WAL damage scan at byte offset {offset} exceeded bounded budget with {remaining_bytes} unverified bytes remaining"
            ),
            Self::RetiredTag { offset, seq, tag } => {
                write!(
                    f,
                    "WAL frame seq {seq} at offset {offset} carries retired tag {tag}"
                )
            }
            Self::UnknownTag { offset, seq, tag } => {
                write!(
                    f,
                    "WAL frame seq {seq} at offset {offset} carries unknown tag {tag}"
                )
            }
            Self::UndecodablePayload { offset, seq, tag } => write!(
                f,
                "WAL frame seq {seq} (tag {tag}) at offset {offset} verified MAC but failed payload decode"
            ),
            Self::PqPoolRefused {
                offset,
                seq,
                reason,
            } => write!(
                f,
                "WAL record seq {seq} at offset {offset} refused by shielded pool rules: {reason}"
            ),
            Self::EpochSettlementRefused {
                offset,
                seq,
                reason,
            } => write!(
                f,
                "WAL record seq {seq} at offset {offset} refused by epoch settlement rules: {reason}"
            ),
        }
    }
}

impl core::error::Error for WalReplayError {}

/// Outcome of [`WalEngine::from_replayed_wal_bytes`], carrying the reconstructed engine,
/// exact clean truncation offset for any torn trailing write, and RAID-6 healing diagnostics.
pub struct WalReplayReport {
    /// Reconstructed [`WalEngine`] with `state_tree` recomputed and `next_seq` set past the
    /// highest replayed sequence number.
    pub engine: WalEngine,
    /// Number of sequential `XCRWAL02` frames verified and applied.
    pub replayed_records: usize,
    /// Exact byte offset to truncate the WAL file to (`== wal_bytes.len()` when clean,
    /// `< wal_bytes.len()` when a torn trailing frame was detected).
    pub clean_truncate_offset: usize,
    /// Number of torn trailing bytes past `clean_truncate_offset` (`0` when clean).
    pub truncated_tail_bytes: usize,
    /// Number of 4 KiB sectors healed via the supplied RAID-6 parity sidecar.
    pub healed_sectors: usize,
    /// When `healed_sectors > 0`, the complete healed WAL byte image ready to persist.
    pub healed_wal_bytes: Option<Vec<u8>>,
    /// `true` when the supplied parity sidecar was stale or corrupt while the WAL itself
    /// verified cleanly; callers should regenerate the parity sidecar.
    pub parity_sidecar_stale_or_corrupt: bool,
}

// ============================================================================================== //
// Spend guard & internal stage/group state
// ============================================================================================== //

/// Tracks and optionally restricts which accounts appended WAL records may spend from during seal
/// execution or preflight analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalSpendGuard {
    /// When `Some`, only accounts in this set may be spent from.
    allowed: Option<BTreeSet<Address>>,
    /// Accounts explicitly forbidden from being spent from.
    forbidden: BTreeSet<Address>,
    /// Accounts records spent from (or attempted to spend from) since the guard was installed.
    spent: BTreeSet<Address>,
}

impl WalSpendGuard {
    /// Creates a guard that records every debited account without blocking any spend.
    pub fn track_all() -> Self {
        Self::default()
    }

    /// Creates a guard that allows spending only from accounts contained in `allowed`.
    pub fn allow_only(allowed: BTreeSet<Address>) -> Self {
        Self {
            allowed: Some(allowed),
            forbidden: BTreeSet::new(),
            spent: BTreeSet::new(),
        }
    }

    /// Creates a guard that forbids spending from any account contained in `forbidden`.
    pub fn forbid_spending(forbidden: BTreeSet<Address>) -> Self {
        Self {
            allowed: None,
            forbidden,
            spent: BTreeSet::new(),
        }
    }

    /// Adds `address` to the forbidden-spenders set.
    pub fn forbid_account(&mut self, address: Address) {
        self.forbidden.insert(address);
    }

    /// Returns the optional allow-list configured on this guard.
    #[inline]
    pub fn allowed(&self) -> Option<&BTreeSet<Address>> {
        self.allowed.as_ref()
    }

    /// Returns the explicit forbidden-spenders set configured on this guard.
    #[inline]
    pub fn forbidden(&self) -> &BTreeSet<Address> {
        &self.forbidden
    }

    /// Returns the accounts debited (or attempted to be debited) since this guard was installed.
    #[inline]
    pub fn spent(&self) -> &BTreeSet<Address> {
        &self.spent
    }

    /// Consumes this guard and returns all accounts debited (or attempted) while it was active.
    #[inline]
    pub fn into_spent(self) -> BTreeSet<Address> {
        self.spent
    }

    /// Checks `record` against `state`, recording all debited accounts in `self.spent` and
    /// returning `Err(address)` for the first account disallowed by `allowed` or `forbidden`.
    pub fn check_record(&mut self, state: &LedgerState, record: &WalRecord) -> Result<(), Address> {
        let spenders = debited_accounts_of_record(state, record);
        let refused = spenders.iter().copied().find(|addr| {
            self.forbidden.contains(addr)
                || self
                    .allowed
                    .as_ref()
                    .is_some_and(|allowed| !allowed.contains(addr))
        });
        self.spent.extend(spenders);
        match refused {
            Some(addr) => Err(addr),
            None => Ok(()),
        }
    }
}

/// Staged multi-record operation backed by an `O(k)` [`LedgerUndoLog`].
struct StagedOp {
    undo: LedgerUndoLog,
    records: Vec<WalRecord>,
}

/// Open atomic WAL group backed by an `O(k)` [`LedgerUndoLog`] so a failed `commit_group` rolls
/// back in-memory state and `next_seq` bit-for-bit.
struct PendingGroup {
    frames: Vec<u8>,
    record_count: usize,
    undo: LedgerUndoLog,
    next_seq_before: u64,
}

// ============================================================================================== //
// Pure validation helpers
// ============================================================================================== //

/// Refuses `record` if any entry in `record.account_updates()` targets an address that does not
/// exist in `state.accounts`.
pub fn refuse_unknown_accounts_in(state: &LedgerState, record: &WalRecord) -> Result<(), Address> {
    match record
        .account_updates()
        .iter()
        .find(|(address, _)| !state.accounts.contains_key(address))
    {
        Some((address, _)) => Err(*address),
        None => Ok(()),
    }
}

// ============================================================================================== //
// WalEngine
// ============================================================================================== //

/// Pure `#![no_std]` Sans-I/O WAL state machine owning materialized [`LedgerState`], monotonic
/// sequence assignment, preflight / spend-guard controls, `O(k)` staged operations, and atomic
/// commit groups.
pub struct WalEngine {
    state: LedgerState,
    next_seq: u64,
    unflushed_count: usize,
    preflight: bool,
    spend_guard: Option<WalSpendGuard>,
    staged_op: Option<StagedOp>,
    pending_group: Option<PendingGroup>,
    write_buf: Vec<u8>,
}

impl Deref for WalEngine {
    type Target = LedgerState;

    #[inline]
    fn deref(&self) -> &LedgerState {
        &self.state
    }
}

impl Default for WalEngine {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl WalEngine {
    /// Creates an empty [`WalEngine`] starting at `next_seq = 1`.
    pub fn new_empty() -> Self {
        Self::new_empty_with_supply_floor(0, 0)
    }

    /// Creates an empty [`WalEngine`] configured with a legacy supply floor rule schedule.
    pub fn new_empty_with_supply_floor(
        legacy_supply_floor_bps: u16,
        legacy_supply_floor_from_epoch: u64,
    ) -> Self {
        let mut state = LedgerState::new();
        state.legacy_supply_floor_bps = legacy_supply_floor_bps;
        state.legacy_supply_floor_from_epoch = legacy_supply_floor_from_epoch;
        Self {
            state,
            next_seq: 1,
            unflushed_count: 0,
            preflight: false,
            spend_guard: None,
            staged_op: None,
            pending_group: None,
            write_buf: Vec::new(),
        }
    }

    /// Replays a complete `XCRWAL02` byte image (optionally healing up to 2 corrupted 4 KiB
    /// sectors per 64 KiB stripe via `parity_bytes`), strictly validating `WAL_MAGIC`, frame MACs,
    /// monotonic sequence numbers (`1, 2, ...`), shielded-pool conservation, and epoch-settlement
    /// invariants.
    ///
    /// Torn trailing writes at EOF stop replay cleanly and report the exact `clean_truncate_offset`
    /// without panicking. Mid-log corruption (an unverified frame followed by an intact chained
    /// frame) fails closed with [`WalReplayError::MidLogDamage`].
    pub fn from_replayed_wal_bytes(
        wal_bytes: &[u8],
        parity_bytes: Option<&[u8]>,
    ) -> Result<WalReplayReport, WalReplayError> {
        Self::from_replayed_wal_bytes_with_supply_floor(wal_bytes, parity_bytes, 0, 0)
    }

    /// Like [`Self::from_replayed_wal_bytes`], configuring the legacy supply floor before replay.
    pub fn from_replayed_wal_bytes_with_supply_floor(
        wal_bytes: &[u8],
        parity_bytes: Option<&[u8]>,
        legacy_supply_floor_bps: u16,
        legacy_supply_floor_from_epoch: u64,
    ) -> Result<WalReplayReport, WalReplayError> {
        let mut healed_sectors = 0usize;
        let mut healed_buf: Option<Vec<u8>> = None;
        let mut parity_err: Option<DiskFormatError> = None;

        if let Some(parity) = parity_bytes {
            let mut candidate = wal_bytes.to_vec();
            match verify_and_heal_wal_bytes(&mut candidate, parity) {
                Ok(healed) => {
                    healed_sectors = healed;
                    if healed > 0 {
                        healed_buf = Some(candidate);
                    }
                }
                Err(e) => {
                    // Defer surfacing parity errors until the WAL walk completes so a stale or
                    // corrupt parity sidecar never blocks startup when the WAL itself verifies.
                    parity_err = Some(e);
                }
            }
        }

        let data: &[u8] = healed_buf.as_deref().unwrap_or(wal_bytes);

        if data.len() < WAL_MAGIC.len() || data[..WAL_MAGIC.len()] != WAL_MAGIC {
            if let Some(e) = parity_err
                && is_unrecoverable_parity_error(&e)
            {
                return Err(WalReplayError::UnrecoverableParity(e));
            }
            return Err(WalReplayError::InvalidMagic);
        }

        let mut state = LedgerState::new();
        state.legacy_supply_floor_bps = legacy_supply_floor_bps;
        state.legacy_supply_floor_from_epoch = legacy_supply_floor_from_epoch;

        let mut offset = WAL_MAGIC.len();
        let mut expected_seq = 1u64;
        let mut replayed_records = 0usize;

        while offset < data.len() {
            if data.len() - offset < WAL_FRAME_OVERHEAD {
                // Too few bytes remain for any frame header + MAC -> torn tail at EOF.
                break;
            }
            let mut next_offset = offset;
            match decode_raw_wal_frame(data, &mut next_offset) {
                Ok(raw) if raw.seq == expected_seq => {
                    let Some(record) = WalRecord::decode(raw.tag, raw.payload) else {
                        if let Some(e) = parity_err
                            && is_unrecoverable_parity_error(&e)
                        {
                            return Err(WalReplayError::UnrecoverableParity(e));
                        }
                        if is_retired_wal_tag(raw.tag) {
                            return Err(WalReplayError::RetiredTag {
                                offset,
                                seq: raw.seq,
                                tag: raw.tag,
                            });
                        }
                        if is_known_wal_tag(raw.tag) {
                            return Err(WalReplayError::UndecodablePayload {
                                offset,
                                seq: raw.seq,
                                tag: raw.tag,
                            });
                        }
                        return Err(WalReplayError::UnknownTag {
                            offset,
                            seq: raw.seq,
                            tag: raw.tag,
                        });
                    };

                    if matches!(record, WalRecord::SnapshotPqPool { .. }) {
                        state.apply_snapshot_record(record, false);
                    } else {
                        if let Err(e) = state.check_pq_pool_record(&record) {
                            if let Some(pe) = parity_err
                                && is_unrecoverable_parity_error(&pe)
                            {
                                return Err(WalReplayError::UnrecoverableParity(pe));
                            }
                            return Err(WalReplayError::PqPoolRefused {
                                offset,
                                seq: raw.seq,
                                reason: format!("{e}"),
                            });
                        }
                        if let Err(e) = state.refuse_epoch_settlement(&record) {
                            if let Some(pe) = parity_err
                                && is_unrecoverable_parity_error(&pe)
                            {
                                return Err(WalReplayError::UnrecoverableParity(pe));
                            }
                            return Err(WalReplayError::EpochSettlementRefused {
                                offset,
                                seq: raw.seq,
                                reason: format!("{e}"),
                            });
                        }
                        state.apply_in_memory(record, false);
                    }

                    expected_seq = raw.seq.saturating_add(1);
                    replayed_records = replayed_records.saturating_add(1);
                    offset = next_offset;
                }
                _ => {
                    let torn_outer_hdr = parse_frame_header(
                        &data[offset..offset + WAL_FRAME_HEADER_LEN],
                    )
                    .and_then(|(hdr_seq, hdr_payload_len, hdr_tag)| {
                        let frame_bytes = WAL_FRAME_OVERHEAD.saturating_add(hdr_payload_len);
                        let is_torn_eof_header = hdr_seq == expected_seq
                            && is_known_wal_tag(hdr_tag)
                            && hdr_payload_len <= MAX_WAL_PAYLOAD_LEN
                            && offset.saturating_add(frame_bytes) > data.len();
                        is_torn_eof_header.then_some((offset, expected_seq, hdr_tag))
                    });

                    match find_intact_frame_bounded(
                        data,
                        offset,
                        expected_seq,
                        torn_outer_hdr,
                        MAX_WAL_DAMAGE_SCAN_BYTES,
                    ) {
                        Ok(Some((intact_offset, intact_seq))) => {
                            if let Some(e) = parity_err
                                && is_unrecoverable_parity_error(&e)
                            {
                                return Err(WalReplayError::UnrecoverableParity(e));
                            }
                            return Err(WalReplayError::MidLogDamage(WalMidLogDamage {
                                offset,
                                expected_seq,
                                intact_offset,
                                intact_seq,
                                wal_len: data.len(),
                            }));
                        }
                        Ok(None) => {
                            // No intact chained frame follows -> genuine torn tail at EOF.
                            break;
                        }
                        Err(scan_err) => {
                            if let Some(e) = parity_err
                                && is_unrecoverable_parity_error(&e)
                            {
                                return Err(WalReplayError::UnrecoverableParity(e));
                            }
                            return Err(scan_err);
                        }
                    }
                }
            }
        }

        if offset < data.len()
            && let Some(e) = parity_err
            && is_unrecoverable_parity_error(&e)
        {
            return Err(WalReplayError::UnrecoverableParity(e));
        }

        state.recompute_state_tree();

        let truncated_tail_bytes = data.len().saturating_sub(offset);
        let engine = Self {
            state,
            next_seq: expected_seq,
            unflushed_count: 0,
            preflight: false,
            spend_guard: None,
            staged_op: None,
            pending_group: None,
            write_buf: Vec::new(),
        };

        Ok(WalReplayReport {
            engine,
            replayed_records,
            clean_truncate_offset: offset,
            truncated_tail_bytes,
            healed_sectors,
            healed_wal_bytes: healed_buf,
            parity_sidecar_stale_or_corrupt: parity_err.is_some(),
        })
    }

    // ------------------------------------------------------------------------------------------ //
    // Inspection & accessors
    // ------------------------------------------------------------------------------------------ //

    /// Returns a shared reference to the materialized [`LedgerState`].
    #[inline]
    pub fn state(&self) -> &LedgerState {
        &self.state
    }

    /// Returns a mutable reference to the materialized [`LedgerState`].
    #[inline]
    pub fn state_mut(&mut self) -> &mut LedgerState {
        &mut self.state
    }

    /// Consumes this engine and returns its materialized [`LedgerState`].
    #[inline]
    pub fn into_state(self) -> LedgerState {
        self.state
    }

    /// Next `XCRWAL02` frame sequence number to be assigned on append.
    #[inline]
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Sequence number that would be assigned to the next record (accounting for any currently
    /// buffered records in an open stage).
    #[inline]
    pub fn next_staged_seq(&self) -> u64 {
        let staged_len = self
            .staged_op
            .as_ref()
            .map_or(0, |s| s.records.len() as u64);
        self.next_seq.saturating_add(staged_len)
    }

    /// Number of non-synced records written to the sink since the last durable flush.
    #[inline]
    pub fn unflushed_count(&self) -> usize {
        self.unflushed_count
    }

    /// Returns `true` when preflight mode is enabled.
    #[inline]
    pub fn is_preflight(&self) -> bool {
        self.preflight
    }

    /// Returns `true` when a staged operation is currently open.
    #[inline]
    pub fn has_open_stage(&self) -> bool {
        self.staged_op.is_some()
    }

    /// Returns the number of records currently buffered in an open stage (`0` if none).
    #[inline]
    pub fn staged_record_count(&self) -> usize {
        self.staged_op.as_ref().map_or(0, |s| s.records.len())
    }

    /// Returns the number of undo-log entries recorded in the open stage (`0` if none).
    #[inline]
    pub fn staged_undo_entry_count(&self) -> usize {
        self.staged_op.as_ref().map_or(0, |s| s.undo.entry_count())
    }

    /// Returns `true` when an atomic commit group is currently open.
    #[inline]
    pub fn has_open_group(&self) -> bool {
        self.pending_group.is_some()
    }

    /// Returns the number of records buffered in the open commit group (`0` if none).
    #[inline]
    pub fn pending_group_record_count(&self) -> usize {
        self.pending_group.as_ref().map_or(0, |g| g.record_count)
    }

    /// Returns a reference to the active [`WalSpendGuard`], if any.
    #[inline]
    pub fn spend_guard(&self) -> Option<&WalSpendGuard> {
        self.spend_guard.as_ref()
    }

    // ------------------------------------------------------------------------------------------ //
    // Preflight & SpendGuard controls
    // ------------------------------------------------------------------------------------------ //

    /// Enables or disables preflight mode. While enabled, appends validate normally (and update
    /// any active [`WalSpendGuard`]) and then stop with [`WalEngineError::PreflightStop`] without
    /// mutating state or writing to the sink.
    #[inline]
    pub fn set_preflight(&mut self, enabled: bool) {
        self.preflight = enabled;
    }

    /// Runs `operation` with preflight mode enabled and restores the previous preflight flag
    /// afterwards.
    pub fn run_preflight<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> T {
        let prev = self.preflight;
        self.preflight = true;
        let out = operation(self);
        self.preflight = prev;
        out
    }

    /// Installs a custom [`WalSpendGuard`].
    #[inline]
    pub fn set_spend_guard(&mut self, guard: WalSpendGuard) {
        self.spend_guard = Some(guard);
    }

    /// Installs a tracking-only [`WalSpendGuard`] that notes every debited account without
    /// blocking any spend.
    #[inline]
    pub fn track_debited_accounts(&mut self) {
        self.spend_guard = Some(WalSpendGuard::track_all());
    }

    /// Installs a [`WalSpendGuard`] restricting debits exclusively to accounts in `allowed`.
    #[inline]
    pub fn restrict_debited_accounts(&mut self, allowed: BTreeSet<Address>) {
        self.spend_guard = Some(WalSpendGuard::allow_only(allowed));
    }

    /// Installs a [`WalSpendGuard`] forbidding debits from any account in `forbidden`.
    #[inline]
    pub fn forbid_debited_accounts(&mut self, forbidden: BTreeSet<Address>) {
        self.spend_guard = Some(WalSpendGuard::forbid_spending(forbidden));
    }

    /// Removes the active [`WalSpendGuard`] and returns every account that was debited (or
    /// attempted to be debited) while it was installed.
    #[inline]
    pub fn end_spend_guard(&mut self) -> BTreeSet<Address> {
        self.spend_guard
            .take()
            .map(WalSpendGuard::into_spent)
            .unwrap_or_default()
    }

    // ------------------------------------------------------------------------------------------ //
    // Atomic validation & append
    // ------------------------------------------------------------------------------------------ //

    /// Validates `records` atomically as a batch against cumulative intermediate state via a
    /// temporary `O(k)` [`LedgerUndoLog`], rolls back the validation undo log before mutating live
    /// state, stops on preflight, encodes sequential `XCRWAL02` frames, routes to an open stage,
    /// open group, or `sink.append_bytes(..., sync_now)`, and ONLY applies in-memory state after
    /// the sink write succeeds.
    pub fn validate_and_append_batch<S: WalByteSink>(
        &mut self,
        sink: &mut S,
        records: Vec<WalRecord>,
        sync_now: bool,
    ) -> Result<(), WalEngineError<S::Error>> {
        if records.is_empty() {
            return Ok(());
        }

        let mut staged_guard = self.spend_guard.clone();
        let mut validation_undo = self.state.begin_undo_log();
        let mut validation_res: Result<(), WalEngineError<S::Error>> = Ok(());

        for rec in &records {
            let step: Result<(), WalEngineError<S::Error>> = (|| {
                refuse_unknown_accounts_in(&self.state, rec)
                    .map_err(WalEngineError::UnknownAccount)?;
                self.state
                    .check_pq_pool_record(rec)
                    .map_err(|e| WalEngineError::PqPoolRefused(format!("{e}")))?;
                self.state
                    .refuse_epoch_settlement(rec)
                    .map_err(|e| WalEngineError::EpochSettlementRefused(format!("{e}")))?;
                if let Some(guard) = staged_guard.as_mut()
                    && let Err(blocked) = guard.check_record(&self.state, rec)
                {
                    self.spend_guard = staged_guard.take();
                    return Err(WalEngineError::SpendGuardBlocked(blocked));
                }
                self.state
                    .refuse_over_daily_limit(rec)
                    .map_err(|e| WalEngineError::DailyLimitExceeded(format!("{e}")))?;
                self.state
                    .refuse_free_transfer_off_seal_day(rec)
                    .map_err(|e| WalEngineError::FreeTransferOffSealDay(format!("{e}")))?;
                Ok(())
            })();

            if let Err(err) = step {
                validation_res = Err(err);
                break;
            }
            validation_undo.apply_in_memory(&mut self.state, rec.clone(), false);
        }

        // Always restore live state bit-for-bit before inspecting `validation_res` or mutating
        // state, stage, group, or sink.
        validation_undo.rollback(&mut self.state);
        validation_res?;
        self.spend_guard = staged_guard;

        if self.preflight {
            return Err(WalEngineError::PreflightStop);
        }

        // Route 1: Staged operation (validated + encoded, applied to in-memory state via stage
        // undo log without touching group or sink until `commit_stage_into`).
        if self.staged_op.is_some() {
            let base_seq = self.next_staged_seq();
            self.write_buf.clear();
            for (idx, rec) in records.iter().enumerate() {
                if encode_wal_record_frame_into(
                    rec,
                    base_seq.saturating_add(idx as u64),
                    &mut self.write_buf,
                )
                .is_err()
                {
                    self.write_buf.clear();
                    return Err(WalEngineError::FrameEncodeFailed);
                }
            }
            if let Some(staged) = self.staged_op.as_mut() {
                for rec in records {
                    staged.records.push(rec.clone());
                    staged.undo.apply_in_memory(&mut self.state, rec, true);
                }
            }
            return Ok(());
        }

        // Encode all frames atomically before touching pending group or durability sink.
        self.write_buf.clear();
        let total_hint: usize = records
            .iter()
            .map(|r| WAL_FRAME_OVERHEAD + r.payload_size_hint())
            .sum();
        self.write_buf.reserve(total_hint);
        let mut seq = self.next_seq;
        for rec in &records {
            if encode_wal_record_frame_into(rec, seq, &mut self.write_buf).is_err() {
                self.write_buf.clear();
                return Err(WalEngineError::FrameEncodeFailed);
            }
            seq = seq.saturating_add(1);
        }

        // Route 2: Open atomic group (buffered frames + tracked by `group.undo`).
        if let Some(group) = self.pending_group.as_mut() {
            group.frames.extend_from_slice(&self.write_buf);
            group.record_count = group.record_count.saturating_add(records.len());
            for rec in records {
                group.undo.apply_in_memory(&mut self.state, rec, true);
            }
            self.next_seq = seq;
            return Ok(());
        }

        // Route 3: Direct durability sink write; apply in-memory ONLY after sink succeeds.
        sink.append_bytes(&self.write_buf, sync_now)
            .map_err(WalEngineError::Sink)?;
        if sync_now {
            self.unflushed_count = 0;
        } else {
            self.unflushed_count = self.unflushed_count.saturating_add(records.len());
        }
        for rec in records {
            self.state.apply_in_memory(rec, true);
        }
        self.next_seq = seq;
        Ok(())
    }

    /// Convenience wrapper over [`Self::validate_and_append_batch`] for a single [`WalRecord`],
    /// returning the sequence number assigned to it.
    pub fn validate_and_append<S: WalByteSink>(
        &mut self,
        sink: &mut S,
        record: WalRecord,
        sync_now: bool,
    ) -> Result<u64, WalEngineError<S::Error>> {
        let assigned_seq = self.next_staged_seq();
        self.validate_and_append_batch(sink, vec![record], sync_now)?;
        Ok(assigned_seq)
    }

    /// Appends a snapshot-restore record (allowing [`WalRecord::SnapshotPqPool`] during catch-up
    /// snapshot import while routing all other records through [`Self::validate_and_append`]).
    pub fn append_snapshot_record<S: WalByteSink>(
        &mut self,
        sink: &mut S,
        record: WalRecord,
        sync_now: bool,
    ) -> Result<u64, WalEngineError<S::Error>> {
        if !matches!(record, WalRecord::SnapshotPqPool { .. }) {
            return self.validate_and_append(sink, record, sync_now);
        }
        if self.preflight {
            return Err(WalEngineError::PreflightStop);
        }
        if self.staged_op.is_some() {
            return Err(WalEngineError::PqPoolRefused(String::from(
                "SnapshotPqPool cannot run inside a staged operation",
            )));
        }
        let seq = self.next_seq;
        self.write_buf.clear();
        if encode_wal_record_frame_into(&record, seq, &mut self.write_buf).is_err() {
            self.write_buf.clear();
            return Err(WalEngineError::FrameEncodeFailed);
        }
        if let Some(group) = self.pending_group.as_mut() {
            group.frames.extend_from_slice(&self.write_buf);
            group.record_count = group.record_count.saturating_add(1);
            group
                .undo
                .apply_snapshot_record(&mut self.state, record, true);
            self.next_seq = seq.saturating_add(1);
            return Ok(seq);
        }
        sink.append_bytes(&self.write_buf, sync_now)
            .map_err(WalEngineError::Sink)?;
        if sync_now {
            self.unflushed_count = 0;
        } else {
            self.unflushed_count = self.unflushed_count.saturating_add(1);
        }
        self.state.apply_snapshot_record(record, true);
        self.next_seq = seq.saturating_add(1);
        Ok(seq)
    }

    // ------------------------------------------------------------------------------------------ //
    // Staged operations (`O(k)` undo-log rollback)
    // ------------------------------------------------------------------------------------------ //

    /// Begins a staged operation backed by an `O(k)` [`LedgerUndoLog`]. Subsequent appends mutate
    /// in-memory state without writing to the durability sink or open group until
    /// [`Self::commit_stage_into`] or [`Self::abort_stage`] is called.
    pub fn begin_stage(&mut self) -> Result<(), WalEngineError> {
        if self.staged_op.is_some() {
            return Err(WalEngineError::StageAlreadyOpen);
        }
        self.staged_op = Some(StagedOp {
            undo: self.state.begin_undo_log(),
            records: Vec::new(),
        });
        Ok(())
    }

    /// Aborts the open staged operation, restoring materialized state and `state_merkle_root()`
    /// bit-for-bit in `O(k log N)` via [`LedgerUndoLog::rollback`].
    pub fn abort_stage(&mut self) -> Result<(), WalEngineError> {
        let Some(staged) = self.staged_op.take() else {
            return Err(WalEngineError::NoStageOpen);
        };
        staged.undo.rollback(&mut self.state);
        Ok(())
    }

    /// Commits all buffered records from the open staged operation into the open group (if any) or
    /// directly to `sink` with `sync_now`.
    ///
    /// If preflight is active, encoding fails, or `sink.append_bytes` returns an error, all staged
    /// in-memory mutations are rolled back bit-for-bit via [`LedgerUndoLog::rollback`] before
    /// returning the error.
    pub fn commit_stage_into<S: WalByteSink>(
        &mut self,
        sink: &mut S,
        sync_now: bool,
    ) -> Result<(), WalEngineError<S::Error>> {
        let Some(staged) = self.staged_op.take() else {
            return Err(WalEngineError::NoStageOpen);
        };
        if self.preflight {
            staged.undo.rollback(&mut self.state);
            return Err(WalEngineError::PreflightStop);
        }
        if staged.records.is_empty() {
            staged.undo.commit();
            return Ok(());
        }

        // Encode all staged frames sequentially from `self.next_seq`.
        self.write_buf.clear();
        let total_hint: usize = staged
            .records
            .iter()
            .map(|r| WAL_FRAME_OVERHEAD + r.payload_size_hint())
            .sum();
        self.write_buf.reserve(total_hint);
        let mut seq = self.next_seq;
        for rec in &staged.records {
            if encode_wal_record_frame_into(rec, seq, &mut self.write_buf).is_err() {
                self.write_buf.clear();
                staged.undo.rollback(&mut self.state);
                return Err(WalEngineError::FrameEncodeFailed);
            }
            seq = seq.saturating_add(1);
        }

        // If an atomic group is open, roll back `staged.undo` and re-apply through `group.undo`
        // so `group.undo` holds the exact pre-images for all records in the group.
        if let Some(group) = self.pending_group.as_mut() {
            staged.undo.rollback(&mut self.state);
            group.frames.extend_from_slice(&self.write_buf);
            group.record_count = group.record_count.saturating_add(staged.records.len());
            for rec in staged.records {
                group.undo.apply_in_memory(&mut self.state, rec, true);
            }
            self.next_seq = seq;
            return Ok(());
        }

        // Otherwise persist directly to the durability sink; roll back on sink error so memory
        // and disk can never diverge.
        match sink.append_bytes(&self.write_buf, sync_now) {
            Ok(()) => {
                if sync_now {
                    self.unflushed_count = 0;
                } else {
                    self.unflushed_count =
                        self.unflushed_count.saturating_add(staged.records.len());
                }
                self.next_seq = seq;
                staged.undo.commit();
                Ok(())
            }
            Err(e) => {
                staged.undo.rollback(&mut self.state);
                Err(WalEngineError::Sink(e))
            }
        }
    }

    // ------------------------------------------------------------------------------------------ //
    // Atomic commit groups (`O(k)` undo-log rollback on abort or sink failure)
    // ------------------------------------------------------------------------------------------ //

    /// Begins an atomic WAL commit group backed by an `O(k)` [`LedgerUndoLog`]. Appended records
    /// update in-memory state immediately and buffer their encoded `XCRWAL02` frames until
    /// [`Self::commit_group`] writes them all together with `sync_now = true`.
    pub fn begin_group(&mut self) -> Result<(), WalEngineError> {
        if self.pending_group.is_some() {
            return Err(WalEngineError::GroupAlreadyOpen);
        }
        self.pending_group = Some(PendingGroup {
            frames: Vec::new(),
            record_count: 0,
            undo: self.state.begin_undo_log(),
            next_seq_before: self.next_seq,
        });
        Ok(())
    }

    /// Aborts the open atomic group without touching the durability sink, restoring in-memory
    /// state, `state_merkle_root()`, and `next_seq` bit-for-bit via [`LedgerUndoLog::rollback`].
    pub fn abort_group(&mut self) -> Result<(), WalEngineError> {
        let Some(group) = self.pending_group.take() else {
            return Err(WalEngineError::NoGroupOpen);
        };
        if let Some(staged) = self.staged_op.take() {
            staged.undo.rollback(&mut self.state);
        }
        group.undo.rollback(&mut self.state);
        self.next_seq = group.next_seq_before;
        Ok(())
    }

    /// Commits the open atomic group by writing its entire frame buffer to `sink` with
    /// `sync_now = true`.
    ///
    /// On any sink error, rolls back in-memory state, `state_merkle_root()`, and `next_seq`
    /// bit-for-bit via [`LedgerUndoLog::rollback`] so in-memory state and persisted WAL can never
    /// split-brain.
    pub fn commit_group<S: WalByteSink>(
        &mut self,
        sink: &mut S,
    ) -> Result<(), WalEngineError<S::Error>> {
        if self.staged_op.is_some() {
            return Err(WalEngineError::StageAlreadyOpen);
        }
        let Some(group) = self.pending_group.take() else {
            return Err(WalEngineError::NoGroupOpen);
        };
        if group.frames.is_empty() {
            group.undo.commit();
            return Ok(());
        }

        let PendingGroup {
            frames,
            record_count: _,
            undo,
            next_seq_before,
        } = group;

        match sink.append_bytes(&frames, true) {
            Ok(()) => {
                self.unflushed_count = 0;
                undo.commit();
                Ok(())
            }
            Err(e) => {
                undo.rollback(&mut self.state);
                self.next_seq = next_seq_before;
                Err(WalEngineError::Sink(e))
            }
        }
    }

    // ------------------------------------------------------------------------------------------ //
    // Durability flush
    // ------------------------------------------------------------------------------------------ //

    /// Durably flushes buffered non-synced writes via [`WalByteSink::sync_durably`] and zeroes
    /// `unflushed_count`.
    pub fn flush<S: WalByteSink>(&mut self, sink: &mut S) -> Result<(), WalEngineError<S::Error>> {
        sink.sync_durably().map_err(WalEngineError::Sink)?;
        self.unflushed_count = 0;
        Ok(())
    }
}

// ============================================================================================== //
// Pure `#![no_std]` mid-log damage vs. torn-tail classifier
// ============================================================================================== //

#[inline]
fn is_unrecoverable_parity_error(err: &DiskFormatError) -> bool {
    matches!(err, DiskFormatError::InvalidData(msg) if msg.contains("exceeds 2"))
}

#[inline]
fn parse_frame_header(hdr: &[u8]) -> Option<(u64, usize, u8)> {
    if hdr.len() < WAL_FRAME_HEADER_LEN {
        return None;
    }
    let seq = u64::from_le_bytes([
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
    ]);
    let payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    Some((seq, payload_len, hdr[12]))
}

/// Verifies that a candidate intact frame ending at `first_end` (`first_seq`) chains cleanly
/// through the remainder of `bytes` (allowing only a genuine torn tail at EOF), rejecting isolated
/// smuggled frames embedded inside user-controlled note or memo payloads.
fn candidate_chains_to_eof(bytes: &[u8], first_end: usize, first_seq: u64) -> bool {
    let mut off = first_end;
    let mut expected_seq = first_seq.saturating_add(1);
    let mut chained_after = 0usize;

    while off < bytes.len() {
        if chained_after >= 1 && off.saturating_sub(first_end) > MAX_WAL_PAYLOAD_LEN {
            return true;
        }
        if off.saturating_add(WAL_FRAME_OVERHEAD) > bytes.len() {
            return true;
        }
        let Some((seq, payload_len, tag)) =
            parse_frame_header(&bytes[off..off + WAL_FRAME_HEADER_LEN])
        else {
            return true;
        };
        if seq != expected_seq || payload_len > MAX_WAL_PAYLOAD_LEN {
            return chained_after >= 1 && off.saturating_add(4096) >= bytes.len();
        }
        let Some(frame_bytes) = WAL_FRAME_OVERHEAD.checked_add(payload_len) else {
            return false;
        };
        let Some(end) = off.checked_add(frame_bytes) else {
            return true;
        };
        if end > bytes.len() {
            return true;
        }
        let payload_start = off + WAL_FRAME_HEADER_LEN;
        let payload_end = payload_start + payload_len;
        let payload = &bytes[payload_start..payload_end];
        let checksum = &bytes[payload_end..end];
        if checksum != record_checksum_16(seq, tag, payload) {
            return chained_after >= 1 && end == bytes.len();
        }
        chained_after = chained_after.saturating_add(1);
        expected_seq = expected_seq.saturating_add(1);
        off = end;
    }
    true
}

/// Scans forward from `damage_offset + 1` (within bounded byte, hash, and probe budgets) to
/// distinguish mid-log corruption (an intact chained frame follows) from a torn tail at EOF.
fn find_intact_frame_bounded(
    bytes: &[u8],
    damage_offset: usize,
    expected_seq: u64,
    torn_outer_hdr: Option<(usize, u64, u8)>,
    max_scan_bytes: usize,
) -> Result<Option<(usize, u64)>, WalReplayError> {
    let from = damage_offset.saturating_add(1);
    if from >= bytes.len() {
        return Ok(None);
    }
    let min_seq = if torn_outer_hdr.is_some() {
        expected_seq.saturating_add(1)
    } else {
        expected_seq
    };
    let max_seq = min_seq.saturating_add(((bytes.len() - from) / WAL_FRAME_OVERHEAD) as u64);
    let scan_end = from.saturating_add(max_scan_bytes).min(bytes.len());

    let mut hashed_bytes = 0usize;
    let mut probe_count = 0usize;
    let mut off = from;

    while off.saturating_add(WAL_FRAME_OVERHEAD) <= bytes.len() && off < scan_end {
        if let Some((seq, payload_len, tag)) =
            parse_frame_header(&bytes[off..off + WAL_FRAME_HEADER_LEN])
            && (min_seq..=max_seq).contains(&seq)
            && payload_len <= MAX_WAL_PAYLOAD_LEN
            && let Some(frame_bytes) = WAL_FRAME_OVERHEAD.checked_add(payload_len)
            && let Some(cand_end) = off.checked_add(frame_bytes)
            && cand_end <= bytes.len()
        {
            probe_count = probe_count.saturating_add(1);
            hashed_bytes = hashed_bytes.saturating_add(payload_len);
            if probe_count > MAX_WAL_CANDIDATE_PROBES || hashed_bytes > MAX_WAL_DAMAGE_HASH_BYTES {
                return Err(WalReplayError::DamageScanBudgetExceeded {
                    offset: damage_offset,
                    remaining_bytes: bytes.len().saturating_sub(damage_offset),
                });
            }
            let payload_start = off + WAL_FRAME_HEADER_LEN;
            let payload_end = payload_start + payload_len;
            let payload = &bytes[payload_start..payload_end];
            let checksum = &bytes[payload_end..cand_end];
            if checksum == record_checksum_16(seq, tag, payload) {
                let outer_ok = if let Some((outer_off, outer_seq, outer_tag)) = torn_outer_hdr {
                    if off >= outer_off.saturating_add(WAL_FRAME_OVERHEAD) {
                        let prev_payload_len = off - outer_off - WAL_FRAME_OVERHEAD;
                        if prev_payload_len <= MAX_WAL_PAYLOAD_LEN {
                            let prev_start = outer_off + WAL_FRAME_HEADER_LEN;
                            let prev_end = prev_start + prev_payload_len;
                            let prev_payload = &bytes[prev_start..prev_end];
                            let prev_mac = &bytes[prev_end..off];
                            prev_mac == record_checksum_16(outer_seq, outer_tag, prev_payload)
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    true
                };
                if outer_ok && candidate_chains_to_eof(bytes, cand_end, seq) {
                    return Ok(Some((off, seq)));
                }
            }
        }
        off = off.saturating_add(1);
    }

    if scan_end < bytes.len() {
        return Err(WalReplayError::DamageScanBudgetExceeded {
            offset: damage_offset,
            remaining_bytes: bytes.len().saturating_sub(damage_offset),
        });
    }
    Ok(None)
}

// ============================================================================================== //
// Unit tests
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_formats::encode_wal_parity_sidecar;
    use crate::records::StoredPayChannel;
    use xcr_contracts::keys::account_keypair;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{AccountState, Amount, EpochId, Hash32};

    #[derive(Debug, Default)]
    struct MemWalSink {
        bytes: Vec<u8>,
        sync_calls: usize,
        fail_next_append: bool,
        fail_next_sync: bool,
    }

    impl MemWalSink {
        fn new_initialized() -> Self {
            Self {
                bytes: WAL_MAGIC.to_vec(),
                sync_calls: 0,
                fail_next_append: false,
                fail_next_sync: false,
            }
        }
    }

    impl WalByteSink for MemWalSink {
        type Error = &'static str;

        fn append_bytes(&mut self, bytes: &[u8], sync_now: bool) -> Result<(), Self::Error> {
            let pre_len = self.bytes.len();
            self.bytes.extend_from_slice(bytes);
            if self.fail_next_append {
                self.fail_next_append = false;
                // Sink contract: truncate back to pre-write length on error.
                self.bytes.truncate(pre_len);
                return Err("injected disk write failure");
            }
            if sync_now {
                self.sync_calls += 1;
            }
            Ok(())
        }

        fn sync_durably(&mut self) -> Result<(), Self::Error> {
            if self.fail_next_sync {
                self.fail_next_sync = false;
                return Err("injected fsync failure");
            }
            self.sync_calls += 1;
            Ok(())
        }
    }

    fn mk_account(seed_byte: u8, balance: u128, daily_limit: u128) -> (Address, WalRecord) {
        let kp = account_keypair(&[seed_byte; 32]);
        let addr = kp.address();
        let rec = WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_bits(balance), Amount::from_bits(daily_limit)),
        };
        (addr, rec)
    }

    fn mk_paychan_debit(
        id_byte: u8,
        payer: Address,
        payee: Address,
        new_payer_balance: u128,
        deposit: u128,
    ) -> WalRecord {
        WalRecord::UpsertPayChan {
            channel: StoredPayChannel {
                channel_id: Hash32([id_byte; 32]),
                payer,
                payer_pubkey: PublicKey {
                    scheme: SignatureScheme::Ed25519,
                    merkle_root: Hash32([id_byte; 32]),
                },
                payee,
                deposit: Amount::from_bits(deposit),
                expiry_unix: 2_000_000_000,
                closed: false,
                settled_amount: Amount::ZERO,
            },
            account_updates: vec![(payer, Amount::from_bits(new_payer_balance))],
            fee_burned: Amount::ZERO,
        }
    }

    #[test]
    fn atomic_batch_validation_rejects_bad_second_record_preserving_merkle_root() {
        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new_initialized();

        let (alice, alice_rec) = mk_account(0x11, 1_000, 500);
        let (bob, bob_rec) = mk_account(0x22, 100, 500);
        engine
            .validate_and_append(&mut sink, alice_rec, true)
            .unwrap();
        engine
            .validate_and_append(
                &mut sink,
                WalRecord::OpenSeal {
                    epoch: EpochId(1),
                    time_unix: 86_400 * 100,
                },
                true,
            )
            .unwrap();

        let root_before = engine.state().state_merkle_root();
        let seq_before = engine.next_seq();
        let sink_len_before = sink.bytes.len();

        // 1. Batch where record #1 creates Bob (valid) and record #2 targets an unknown account.
        let ghost = Address::from_bytes([0xEE; 32]);
        let bad_unknown = mk_paychan_debit(0x01, ghost, alice, 50, 50);
        let err = engine
            .validate_and_append_batch(&mut sink, vec![bob_rec.clone(), bad_unknown], true)
            .unwrap_err();
        assert_eq!(err, WalEngineError::UnknownAccount(ghost));
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert_eq!(sink.bytes.len(), sink_len_before);
        assert!(!engine.state().accounts.contains_key(&bob));

        // 2. Cumulative daily-limit breach across 2 records (300 + 300 = 600 > 500 daily_limit).
        let debit1 = mk_paychan_debit(0x02, alice, bob, 700, 300);
        let debit2 = mk_paychan_debit(0x03, alice, bob, 400, 300);
        let err = engine
            .validate_and_append_batch(&mut sink, vec![debit1, debit2], true)
            .unwrap_err();
        assert!(matches!(err, WalEngineError::DailyLimitExceeded(_)));
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert_eq!(sink.bytes.len(), sink_len_before);

        // 3. Cumulative valid batch: record #1 creates Bob, record #2 debits Bob (sees record #1!).
        let bob_debit = mk_paychan_debit(0x04, bob, alice, 60, 40);
        engine
            .validate_and_append_batch(&mut sink, vec![bob_rec, bob_debit], true)
            .unwrap();
        assert_ne!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before + 2);
        assert_eq!(
            engine.state().accounts[&bob].state.balance,
            Amount::from_bits(60)
        );
    }

    #[test]
    fn begin_stage_and_abort_stage_restores_merkle_root_bit_for_bit_in_ok() {
        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new_initialized();

        // Populate 64 untouched accounts to verify undo log scales with O(k), not |State|.
        let mut first_addr = Address::from_bytes([0u8; 32]);
        for i in 1u8..=64 {
            let (addr, rec) = mk_account(i, 2_000, 1_000);
            if i == 1 {
                first_addr = addr;
            }
            engine.validate_and_append(&mut sink, rec, false).unwrap();
        }
        engine.flush(&mut sink).unwrap();
        assert_eq!(engine.unflushed_count(), 0);

        let root_before = engine.state().state_merkle_root();
        let seq_before = engine.next_seq();
        let sink_len_before = sink.bytes.len();

        engine.begin_stage().unwrap();
        assert_eq!(engine.begin_stage(), Err(WalEngineError::StageAlreadyOpen));

        let (carol, carol_rec) = mk_account(0xCC, 500, 500);
        let debit_first = mk_paychan_debit(0x55, first_addr, carol, 1_800, 200);
        engine
            .validate_and_append_batch(&mut sink, vec![carol_rec, debit_first], true)
            .unwrap();

        assert_ne!(engine.state().state_merkle_root(), root_before);
        assert_eq!(sink.bytes.len(), sink_len_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert_eq!(engine.staged_record_count(), 2);
        // Undo entries are O(k) for the 2 touched records, far smaller than 64 accounts.
        assert!(engine.staged_undo_entry_count() < 20);

        engine.abort_stage().unwrap();
        assert_eq!(engine.abort_stage(), Err(WalEngineError::NoStageOpen));
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert_eq!(sink.bytes.len(), sink_len_before);
        assert!(!engine.state().accounts.contains_key(&carol));
        assert_eq!(
            engine.state().accounts[&first_addr].state.balance,
            Amount::from_bits(2_000)
        );

        // Verify commit_stage_into rolls back cleanly if sink fails, and persists cleanly on ok.
        let (dave, dave_rec) = mk_account(0xDD, 750, 750);
        engine.begin_stage().unwrap();
        engine
            .validate_and_append(&mut sink, dave_rec.clone(), true)
            .unwrap();
        sink.fail_next_append = true;
        let err = engine.commit_stage_into(&mut sink, true).unwrap_err();
        assert_eq!(err, WalEngineError::Sink("injected disk write failure"));
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert!(!engine.state().accounts.contains_key(&dave));

        engine.begin_stage().unwrap();
        engine
            .validate_and_append(&mut sink, dave_rec, true)
            .unwrap();
        engine.commit_stage_into(&mut sink, true).unwrap();
        assert!(engine.state().accounts.contains_key(&dave));
        assert_eq!(engine.next_seq(), seq_before + 1);
    }

    #[test]
    fn begin_group_sink_error_rolls_back_merkle_root_and_next_seq_bit_for_bit() {
        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new_initialized();

        let (alice, alice_rec) = mk_account(0x11, 5_000, 5_000);
        engine
            .validate_and_append(&mut sink, alice_rec, true)
            .unwrap();

        let root_before = engine.state().state_merkle_root();
        let seq_before = engine.next_seq();
        let sink_len_before = sink.bytes.len();

        engine.begin_group().unwrap();
        assert_eq!(engine.begin_group(), Err(WalEngineError::GroupAlreadyOpen));

        let (bob, bob_rec) = mk_account(0x22, 1_000, 1_000);
        let debit = mk_paychan_debit(0x77, alice, bob, 4_200, 800);
        engine
            .validate_and_append_batch(&mut sink, vec![bob_rec.clone(), debit.clone()], false)
            .unwrap();

        assert_ne!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before + 2);
        assert_eq!(engine.pending_group_record_count(), 2);
        assert_eq!(sink.bytes.len(), sink_len_before);

        // Inject sink failure on commit_group -> bit-for-bit rollback of state and next_seq.
        sink.fail_next_append = true;
        let err = engine.commit_group(&mut sink).unwrap_err();
        assert_eq!(err, WalEngineError::Sink("injected disk write failure"));
        assert!(!engine.has_open_group());
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert_eq!(sink.bytes.len(), sink_len_before);
        assert!(!engine.state().accounts.contains_key(&bob));
        assert_eq!(
            engine.state().accounts[&alice].state.balance,
            Amount::from_bits(5_000)
        );

        // Now commit the same group successfully and confirm replay matches state_merkle_root().
        engine.begin_group().unwrap();
        engine
            .validate_and_append_batch(&mut sink, vec![bob_rec, debit], false)
            .unwrap();
        let syncs_before = sink.sync_calls;
        engine.commit_group(&mut sink).unwrap();
        assert_eq!(sink.sync_calls, syncs_before + 1);
        assert_eq!(engine.unflushed_count(), 0);
        assert_eq!(engine.next_seq(), seq_before + 2);

        let replayed = WalEngine::from_replayed_wal_bytes(&sink.bytes, None).unwrap();
        assert_eq!(replayed.replayed_records, 3);
        assert_eq!(replayed.truncated_tail_bytes, 0);
        assert_eq!(
            replayed.engine.state().state_merkle_root(),
            engine.state().state_merkle_root()
        );
    }

    #[test]
    fn torn_trailing_frame_replays_cleanly_with_exact_truncation_offset_and_rejects_mid_damage() {
        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new_initialized();

        let (alice, alice_rec) = mk_account(0x31, 1_000, 1_000);
        let (bob, bob_rec) = mk_account(0x32, 2_000, 1_000);
        let debit = mk_paychan_debit(0x33, alice, bob, 750, 250);

        engine
            .validate_and_append(&mut sink, alice_rec, true)
            .unwrap();
        let offset_after_1 = sink.bytes.len();
        engine
            .validate_and_append(&mut sink, bob_rec, true)
            .unwrap();
        let offset_after_2 = sink.bytes.len();
        let root_after_2 = engine.state().state_merkle_root();
        engine.validate_and_append(&mut sink, debit, true).unwrap();
        let full_wal = sink.bytes.clone();

        // Test torn cuts across header, payload, and checksum of frame #3.
        for cut in [
            offset_after_2 + 1,
            offset_after_2 + 10,
            offset_after_2 + WAL_FRAME_HEADER_LEN + 5,
            full_wal.len() - 1,
        ] {
            let torn = &full_wal[..cut];
            let report = WalEngine::from_replayed_wal_bytes(torn, None).unwrap();
            assert_eq!(report.replayed_records, 2);
            assert_eq!(report.clean_truncate_offset, offset_after_2);
            assert_eq!(report.truncated_tail_bytes, cut - offset_after_2);
            assert_eq!(report.engine.next_seq(), 3);
            assert_eq!(report.engine.state().state_merkle_root(), root_after_2);
        }

        // Trailing random garbage after frame #2 also reports exact clean truncation offset.
        let mut with_garbage = full_wal[..offset_after_2].to_vec();
        with_garbage.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99]);
        let report = WalEngine::from_replayed_wal_bytes(&with_garbage, None).unwrap();
        assert_eq!(report.replayed_records, 2);
        assert_eq!(report.clean_truncate_offset, offset_after_2);
        assert_eq!(report.truncated_tail_bytes, 6);
        assert_eq!(report.engine.state().state_merkle_root(), root_after_2);

        // Mid-log damage: flip a byte inside frame #2 while frame #3 stays intact -> fail closed!
        let mut mid_damaged = full_wal.clone();
        mid_damaged[offset_after_1 + WAL_FRAME_HEADER_LEN] ^= 0xFF;
        let err = WalEngine::from_replayed_wal_bytes(&mid_damaged, None)
            .err()
            .expect("mid-log damage must fail closed");
        assert!(matches!(
            err,
            WalReplayError::MidLogDamage(WalMidLogDamage {
                offset,
                expected_seq: 2,
                intact_offset,
                intact_seq: 3,
                ..
            }) if offset == offset_after_1 && intact_offset == offset_after_2
        ));
    }

    #[test]
    fn raid6_parity_heals_corrupted_sectors_and_replays_bit_identically() {
        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new_initialized();

        // Write enough accounts to exceed 20 KiB (>= 5 sectors of 4 KiB in stripe 0).
        let mut count = 0usize;
        for i in 0u16..260 {
            let mut seed = [0u8; 32];
            seed[..2].copy_from_slice(&i.to_le_bytes());
            let kp = account_keypair(&seed);
            let rec = WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_bits(1_000 + u128::from(i)),
                    Amount::from_bits(5_000),
                ),
            };
            engine.validate_and_append(&mut sink, rec, false).unwrap();
            count += 1;
        }
        engine.flush(&mut sink).unwrap();
        assert!(sink.bytes.len() > 20_000);

        let clean_wal = sink.bytes.clone();
        let clean_root = engine.state().state_merkle_root();
        let parity = encode_wal_parity_sidecar(&clean_wal);

        // 1. Corrupt 2 distinct 4 KiB sectors (sector 0 including header/frames and sector 3).
        let mut damaged_dual = clean_wal.clone();
        damaged_dual[16..144].fill(0xAA);
        damaged_dual[3 * 4096 + 64..3 * 4096 + 256].fill(0x55);
        assert!(WalEngine::from_replayed_wal_bytes(&damaged_dual, None).is_err());

        let healed = WalEngine::from_replayed_wal_bytes(&damaged_dual, Some(&parity)).unwrap();
        assert_eq!(healed.healed_sectors, 2);
        assert_eq!(
            healed.healed_wal_bytes.as_deref(),
            Some(clean_wal.as_slice())
        );
        assert_eq!(healed.replayed_records, count);
        assert_eq!(healed.clean_truncate_offset, clean_wal.len());
        assert_eq!(healed.truncated_tail_bytes, 0);
        assert!(!healed.parity_sidecar_stale_or_corrupt);
        assert_eq!(healed.engine.state().state_merkle_root(), clean_root);

        // 2. Corrupt 3 sectors in the same stripe -> unrecoverable parity error (fail closed).
        let mut damaged_triple = clean_wal.clone();
        damaged_triple[32] ^= 0xFF;
        damaged_triple[4096 + 32] ^= 0xFF;
        damaged_triple[2 * 4096 + 32] ^= 0xFF;
        let err = WalEngine::from_replayed_wal_bytes(&damaged_triple, Some(&parity))
            .err()
            .expect("triple-sector corruption must fail closed");
        assert!(matches!(err, WalReplayError::UnrecoverableParity(_)));

        // 3. Intact WAL with tampered parity sidecar still replays cleanly and flags stale parity.
        let mut bad_parity = parity.clone();
        let last = bad_parity.len() - 1;
        bad_parity[last] ^= 0x01;
        let intact = WalEngine::from_replayed_wal_bytes(&clean_wal, Some(&bad_parity)).unwrap();
        assert_eq!(intact.healed_sectors, 0);
        assert!(intact.healed_wal_bytes.is_none());
        assert!(intact.parity_sidecar_stale_or_corrupt);
        assert_eq!(intact.engine.state().state_merkle_root(), clean_root);
    }

    #[test]
    fn spend_guard_preflight_and_seal_day_checks_enforce_invariants() {
        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new_initialized();

        let (alice, alice_rec) = mk_account(0x41, 1_000, 1_000);
        let (bob, bob_rec) = mk_account(0x42, 1_000, 1_000);
        engine
            .validate_and_append_batch(
                &mut sink,
                vec![
                    alice_rec,
                    bob_rec,
                    WalRecord::OpenSeal {
                        epoch: EpochId(3),
                        time_unix: 10 * 86_400 + 50,
                    },
                ],
                true,
            )
            .unwrap();

        let root_baseline = engine.state().state_merkle_root();

        // Forbid spending from Alice -> SpendGuardBlocked(alice).
        let mut forbidden = BTreeSet::new();
        forbidden.insert(alice);
        engine.forbid_debited_accounts(forbidden);
        let debit_alice = mk_paychan_debit(0x88, alice, bob, 900, 100);
        let err = engine
            .validate_and_append(&mut sink, debit_alice.clone(), true)
            .unwrap_err();
        assert_eq!(err, WalEngineError::SpendGuardBlocked(alice));
        let attempted = engine.end_spend_guard();
        assert!(attempted.contains(&alice));
        assert_eq!(engine.state().state_merkle_root(), root_baseline);

        // Allow only Bob -> Alice is blocked, Bob passes under preflight and is tracked.
        let mut allowed = BTreeSet::new();
        allowed.insert(bob);
        engine.restrict_debited_accounts(allowed);
        let debit_bob = mk_paychan_debit(0x89, bob, alice, 900, 100);
        let preflight_err = engine.run_preflight(|eng| {
            eng.validate_and_append(&mut sink, debit_bob, true)
                .unwrap_err()
        });
        assert_eq!(preflight_err, WalEngineError::PreflightStop);
        let tracked = engine.end_spend_guard();
        assert!(tracked.contains(&bob));
        assert_eq!(engine.state().state_merkle_root(), root_baseline);

        // Free transfer naming day 11 while seal day is 10 -> FreeTransferOffSealDay.
        let bad_free_tx = WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: Hash32([0x91; 32]),
            oracle_report: None,
            free_slot: Some((alice, 11, 1)),
            account_updates: vec![
                (alice, Amount::from_bits(950)),
                (bob, Amount::from_bits(1_050)),
            ],
            fee_burned: Amount::ZERO,
        };
        let err = engine
            .validate_and_append(&mut sink, bad_free_tx, true)
            .unwrap_err();
        assert!(matches!(err, WalEngineError::FreeTransferOffSealDay(_)));
        assert_eq!(engine.state().state_merkle_root(), root_baseline);

        // SnapshotPqPool is refused by normal validate_and_append, accepted by
        // append_snapshot_record, and replays cleanly.
        let snap = WalRecord::SnapshotPqPool {
            nullifiers: vec![],
            notes: vec![vec![1, 2, 3]],
            roots: vec![Hash32([0xA1; 32])],
            frontier: vec![9],
            pool_balance: Amount::from_bits(2_500),
        };
        let err = engine
            .validate_and_append(&mut sink, snap.clone(), true)
            .unwrap_err();
        assert!(matches!(err, WalEngineError::PqPoolRefused(_)));
        engine
            .append_snapshot_record(&mut sink, snap, true)
            .unwrap();
        assert_eq!(engine.state().pq_pool_balance, Amount::from_bits(2_500));

        let replayed = WalEngine::from_replayed_wal_bytes(&sink.bytes, None).unwrap();
        assert_eq!(
            replayed.engine.state().state_merkle_root(),
            engine.state().state_merkle_root()
        );
    }

    #[test]
    fn staged_operation_committed_into_group_rolls_back_on_group_abort() {
        let mut engine = WalEngine::new_empty();
        let mut sink = MemWalSink::new_initialized();

        let (alice, alice_rec) = mk_account(0x51, 3_000, 3_000);
        engine
            .validate_and_append(&mut sink, alice_rec, true)
            .unwrap();
        let root_before = engine.state().state_merkle_root();
        let seq_before = engine.next_seq();
        let sink_len_before = sink.bytes.len();

        engine.begin_group().unwrap();
        engine.begin_stage().unwrap();
        let (bob, bob_rec) = mk_account(0x52, 500, 500);
        let debit = mk_paychan_debit(0x53, alice, bob, 2_500, 500);
        engine
            .validate_and_append_batch(&mut sink, vec![bob_rec, debit], false)
            .unwrap();
        engine.commit_stage_into(&mut sink, false).unwrap();
        assert_ne!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.pending_group_record_count(), 2);
        assert_eq!(sink.bytes.len(), sink_len_before);

        engine.abort_group().unwrap();
        assert_eq!(engine.state().state_merkle_root(), root_before);
        assert_eq!(engine.next_seq(), seq_before);
        assert_eq!(sink.bytes.len(), sink_len_before);
        assert!(!engine.state().accounts.contains_key(&bob));
    }
}
