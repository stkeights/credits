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

//! Thin OS `File` + `sync_data` + atomic-replace adapter for the Credits ledger store, delegating
//! all pure WAL staging, atomic batch validation, `O(k)` [`xcr_state::LedgerUndoLog`] rollback,
//! sequential `XCRWAL02` frame emission, torn-tail replay, and RAID-6 ECC healing to
//! [`xcr_state::wal_engine::WalEngine`].
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Delegated to `xcr_state::wal_engine::WalEngine` (atomic batch
//!   validation order, unknown-account refusal, shielded-pool conservation, epoch-settlement
//!   guards, spend-guard semantics, daily-limit checks, seal-day free-transfer checks, and `O(k)`
//!   undo-log rollback).
//! - `[CUSTODY-STORAGE-FROZEN]`: Delegated to `xcr_state::wal_engine::WalEngine` for `XCRWAL02`
//!   sequential frame replay, torn-tail truncation bounds, mid-log damage detection, and RAID-6
//!   sector healing; this module owns only OS file handles, `sync_data()`, `.pending` group
//!   recovery, and atomic file replacement.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::{fs, io};

use xcr_primitives::Address;
use xcr_state::LedgerState;
use xcr_state::account_spending::{DailyLimitExceeded, FreeTransferOffSealDay, SealClock};
use xcr_state::wal_engine::{WalByteSink, WalEngine, WalEngineError, WalReplayError};

pub use xcr_state::wal_engine::{WalSpendGuard, refuse_unknown_accounts_in};

use crate::wal_frame_io::undecodable_wal_frame;
use crate::wal_record::{WAL_MAGIC, WalRecord};
use crate::{wal_damage, wal_raid6_ecc};

// ============================================================================================== //
// Error wrappers & classification helpers
// ============================================================================================== //

/// Wrapper preserving the exact [`Address`] and formatted refusal message when
/// [`WalEngineError::DailyLimitExceeded`] is returned from [`WalEngine`].
#[derive(Debug)]
struct DailyLimitRefusal {
    address: Address,
    message: String,
}

impl std::fmt::Display for DailyLimitRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DailyLimitRefusal {}

/// The Account an append was refused for because it would have gone over its daily limit, if
/// `error` is such a refusal.
pub fn over_daily_limit(error: &io::Error) -> Option<Address> {
    let inner = error.get_ref()?;
    if let Some(refused) = inner.downcast_ref::<DailyLimitExceeded>() {
        return Some(refused.address);
    }
    inner
        .downcast_ref::<DailyLimitRefusal>()
        .map(|refused| refused.address)
}

/// The sender of a free transfer an append was refused for because it named another day than
/// the seal's, if `error` is such a refusal.
pub fn free_transfer_off_seal_day(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<FreeTransferOffSealDay>())
        .map(|refused| refused.sender)
}

/// The error an append returns while [`PersistentLedger::preflight`] is running.
#[derive(Debug)]
pub(crate) struct PreflightStop;

impl std::fmt::Display for PreflightStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the ledger is only being checked: nothing may be appended")
    }
}

impl std::error::Error for PreflightStop {}

/// Whether `error` is an append refused because the ledger was only being checked
/// ([`PersistentLedger::preflight`]).
pub fn is_preflight_stop(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<PreflightStop>())
}

/// The error an append returns when it would lower the balance of an Account, or change how an
/// Account may spend, and the ledger was told that Account is not to be spent from
/// ([`PersistentLedger::restrict_debited_accounts`]).
#[derive(Debug)]
pub(crate) struct UndeclaredDebit(Address);

impl std::fmt::Display for UndeclaredDebit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Pocket {} is not among the Pockets this may spend from",
            self.0.short_hex()
        )
    }
}

impl std::error::Error for UndeclaredDebit {}

/// The Account an append was refused for because it was not among the Accounts the ledger was
/// allowed to spend from ([`PersistentLedger::restrict_debited_accounts`]), if `error` is such a
/// refusal.
pub fn undeclared_debit(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<UndeclaredDebit>())
        .map(|refused| refused.0)
}

/// The error an append returns when the record would set the balance of an Account the ledger
/// does not hold. Applying such a record would change nothing for that address, so whatever
/// the record meant to pay there would be lost.
#[derive(Debug)]
pub(crate) struct UnknownAccount(Address);

impl std::fmt::Display for UnknownAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "there is no Pocket {} to set a balance for",
            self.0.short_hex()
        )
    }
}

impl std::error::Error for UnknownAccount {}

/// The address an append was refused for because the record set a balance for it and the
/// ledger holds no Account there, if `error` is such a refusal.
pub fn unknown_account(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<UnknownAccount>())
        .map(|refused| refused.0)
}

// ============================================================================================== //
// Thin OS File durability sinks for `WalEngine`
// ============================================================================================== //

/// Thin OS `File` + `sync_data` durability adapter implementing [`WalByteSink`].
struct FileWalSink<'a> {
    wal_file: &'a mut Option<File>,
}

impl WalByteSink for FileWalSink<'_> {
    type Error = io::Error;

    fn append_bytes(&mut self, bytes: &[u8], sync_now: bool) -> io::Result<()> {
        let file = self
            .wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
        let len_before = file.metadata()?.len();
        let res = file
            .write_all(bytes)
            .and_then(|()| if sync_now { file.sync_data() } else { Ok(()) });
        if let Err(e) = res {
            let _ = file.set_len(len_before);
            let _ = file.seek(SeekFrom::End(0));
            return Err(e);
        }
        Ok(())
    }

    fn sync_durably(&mut self) -> io::Result<()> {
        let file = self
            .wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
        file.sync_data()
    }
}

/// Crash-safe multi-frame group commit sink: persists `<wal>.pending` durably before writing the
/// group bytes to the WAL and removes `<wal>.pending` once `sync_data()` completes.
struct GroupPendingWalSink<'a> {
    wal_path: &'a Path,
    wal_file: &'a mut Option<File>,
}

impl WalByteSink for GroupPendingWalSink<'_> {
    type Error = io::Error;

    fn append_bytes(&mut self, frames: &[u8], _sync_now: bool) -> io::Result<()> {
        let len_before = self
            .wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))?
            .metadata()?
            .len();
        let pending = group_pending_path(self.wal_path);
        let mut staged = Vec::with_capacity(8 + frames.len());
        staged.extend_from_slice(&len_before.to_le_bytes());
        staged.extend_from_slice(frames);
        xcr_durable_fs::replace_file_durably(&pending, &staged)?;
        let write_sync = {
            let file = self
                .wal_file
                .as_mut()
                .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
            file.write_all(frames).and_then(|()| file.sync_data())
        };
        if let Err(e) = write_sync {
            if let Some(file) = self.wal_file.as_mut() {
                let _ = file.set_len(len_before);
                let _ = file.seek(SeekFrom::End(0));
            }
            // Remove `.pending` so a rolled-back group is never replayed on next open.
            let _ = fs::remove_file(&pending);
            return Err(e);
        }
        // Trailing `sync_parent_dir` after unlinking `.pending` is unnecessary because
        // `recover_pending_group` is a safe no-op once the WAL holds all group bytes.
        let _ = fs::remove_file(&pending);
        Ok(())
    }

    fn sync_durably(&mut self) -> io::Result<()> {
        let file = self
            .wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
        file.sync_data()
    }
}

// ============================================================================================== //
// Lightweight batch error-address hints & error mapping
// ============================================================================================== //

/// Zero-allocation (for `<= 4` accounts) metadata captured before moving `records` into
/// [`WalEngine::validate_and_append_batch`] so [`over_daily_limit`] and
/// [`free_transfer_off_seal_day`] recover the exact offending [`Address`] on refusal.
struct BatchErrorHints {
    off_seal_day: Option<FreeTransferOffSealDay>,
    inline_addrs: [Option<Address>; 4],
    extra_addrs: Vec<Address>,
}

impl BatchErrorHints {
    fn from_records(state: &LedgerState, records: &[WalRecord]) -> Self {
        let mut clock = state.seal_clock;
        let mut off_seal_day = None;
        let mut inline_addrs = [None; 4];
        let mut inline_len = 0usize;
        let mut extra_addrs = Vec::new();

        for rec in records {
            match rec {
                WalRecord::OpenSeal { epoch, time_unix } => {
                    clock = Some(SealClock::at(*epoch, *time_unix));
                }
                WalRecord::UpsertPriceOrFreeTransfer {
                    free_slot: Some((sender, day, _)),
                    ..
                } if off_seal_day.is_none() => {
                    if let Some(c) = clock
                        && *day != c.day
                    {
                        off_seal_day = Some(FreeTransferOffSealDay {
                            sender: *sender,
                            day: *day,
                            seal_day: c.day,
                        });
                    }
                }
                _ => {}
            }
            for &(addr, _) in rec.account_updates() {
                if inline_addrs[..inline_len].contains(&Some(addr)) {
                    continue;
                }
                if inline_len < inline_addrs.len() {
                    inline_addrs[inline_len] = Some(addr);
                    inline_len += 1;
                } else if !extra_addrs.contains(&addr) {
                    extra_addrs.push(addr);
                }
            }
        }

        Self {
            off_seal_day,
            inline_addrs,
            extra_addrs,
        }
    }

    fn resolve_daily_limit_address(&self, state: &LedgerState, message: &str) -> Option<Address> {
        let matches =
            |addr: &Address| message.starts_with(&format!("Pocket {} ", addr.short_hex()));
        for addr in self.inline_addrs.iter().flatten() {
            if matches(addr) {
                return Some(*addr);
            }
        }
        for addr in &self.extra_addrs {
            if matches(addr) {
                return Some(*addr);
            }
        }
        state.accounts.keys().find(|addr| matches(addr)).copied()
    }
}

/// Maps a [`WalReplayError`] from [`WalEngine::from_replayed_wal_bytes_with_supply_floor`] into
/// the exact [`io::ErrorKind`] and operator-facing diagnostic message expected by callers.
fn map_replay_error(err: WalReplayError, wal_path: &Path) -> io::Error {
    match err {
        WalReplayError::InvalidMagic => {
            io::Error::new(io::ErrorKind::InvalidData, "invalid XCRWAL02 header magic")
        }
        WalReplayError::UnrecoverableParity(e) => {
            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
        }
        WalReplayError::MidLogDamage(d) => wal_damage::WalDamage {
            offset: d.offset as u64,
            expected_seq: d.expected_seq,
            intact_offset: d.intact_offset as u64,
            intact_seq: d.intact_seq,
            file_len: d.wal_len as u64,
        }
        .into_error(wal_path),
        WalReplayError::DamageScanBudgetExceeded {
            offset,
            remaining_bytes,
        } => io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "WAL damage scan at byte offset {offset} exceeded maximum scan bound \
                 ({remaining_bytes} unverified bytes remaining); refusing to truncate \
                 automatically — file left untouched"
            ),
        ),
        WalReplayError::RetiredTag { offset, seq, tag }
        | WalReplayError::UnknownTag { offset, seq, tag }
        | WalReplayError::UndecodablePayload { offset, seq, tag } => {
            undecodable_wal_frame(wal_path, offset as u64, seq, tag)
        }
        WalReplayError::PqPoolRefused {
            offset,
            seq,
            reason,
        }
        | WalReplayError::EpochSettlementRefused {
            offset,
            seq,
            reason,
        } => io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "WAL {} record seq {seq} (byte offset {offset}): {reason}; the file has been \
                 left untouched",
                wal_path.display()
            ),
        ),
    }
}

/// Maps a sink-free or `io::Error`-sink [`WalEngineError`] into the exact [`io::Error`] expected
/// by `xcr-wal-store` callers and downstream crates.
fn map_engine_error(
    err: WalEngineError<io::Error>,
    state: &LedgerState,
    hints: Option<&BatchErrorHints>,
    preflight_stopped: &mut Option<usize>,
) -> io::Error {
    match err {
        WalEngineError::UnknownAccount(addr) => {
            io::Error::new(io::ErrorKind::InvalidInput, UnknownAccount(addr))
        }
        WalEngineError::PqPoolRefused(msg) | WalEngineError::EpochSettlementRefused(msg) => {
            io::Error::new(io::ErrorKind::InvalidData, msg)
        }
        WalEngineError::SpendGuardBlocked(addr) => io::Error::other(UndeclaredDebit(addr)),
        WalEngineError::DailyLimitExceeded(message) => {
            let resolved = hints
                .and_then(|h| h.resolve_daily_limit_address(state, &message))
                .or_else(|| {
                    state
                        .accounts
                        .keys()
                        .find(|addr| message.starts_with(&format!("Pocket {} ", addr.short_hex())))
                        .copied()
                });
            match resolved {
                Some(address) => io::Error::new(
                    io::ErrorKind::InvalidInput,
                    DailyLimitRefusal { address, message },
                ),
                None => io::Error::new(io::ErrorKind::InvalidInput, message),
            }
        }
        WalEngineError::FreeTransferOffSealDay(message) => {
            match hints.and_then(|h| h.off_seal_day) {
                Some(refused) => io::Error::new(io::ErrorKind::InvalidInput, refused),
                None => io::Error::new(io::ErrorKind::InvalidInput, message),
            }
        }
        WalEngineError::PreflightStop => {
            if let Some(stopped) = preflight_stopped.as_mut() {
                *stopped += 1;
            }
            io::Error::other(PreflightStop)
        }
        WalEngineError::FrameEncodeFailed => io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write WAL record: frame encoding failed; nothing was written",
        ),
        WalEngineError::GroupAlreadyOpen
        | WalEngineError::NoGroupOpen
        | WalEngineError::StageAlreadyOpen
        | WalEngineError::NoStageOpen => {
            io::Error::new(io::ErrorKind::InvalidInput, err.to_string())
        }
        WalEngineError::Sink(io_err) => io_err,
    }
}

// ============================================================================================== //
// PersistentLedger
// ============================================================================================== //

/// Crash-safe WAL-backed materialized state store for a Credits node: delegates all pure state
/// transitions, validation, `O(k)` staging/grouping, torn-tail replay, and RAID-6 healing to
/// [`WalEngine`] while managing OS file handles, `sync_data()`, and atomic file replacement.
pub struct PersistentLedger {
    pub(crate) engine: WalEngine,
    pub(crate) wal_path: PathBuf,
    /// Open handle to `wal_path`; temporarily taken (`None`) during atomic file replacement so
    /// Windows allows replacing the path without sharing-violation errors (`WAL Audit C-4`).
    pub(crate) wal_file: Option<File>,
    /// Active stop counter for [`Self::preflight`], tracking whether an operation attempted any
    /// append while [`WalEngine::is_preflight`] was enabled.
    pub(crate) preflight_stopped: Option<usize>,
    /// Set if a nested [`Self::execute_atomic_operation`] returned `Err` inside an outer open
    /// stage so the outer stage fails closed rather than committing partial inner mutations.
    nested_stage_tainted: bool,
    /// The time last given to [`Self::prune_closed_contracts`].
    pub(crate) pruned_at_unix: u64,
}

impl std::ops::Deref for PersistentLedger {
    type Target = LedgerState;

    #[inline]
    fn deref(&self) -> &LedgerState {
        self.engine.state()
    }
}

impl std::ops::DerefMut for PersistentLedger {
    #[inline]
    fn deref_mut(&mut self) -> &mut LedgerState {
        self.engine.state_mut()
    }
}

impl PersistentLedger {
    /// Opens or creates a WAL file at `wal_path`, replaying all verified frames and automatically
    /// truncating any trailing torn write at EOF.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`], leaving the file untouched, when a frame in the
    /// middle of the log fails its check and an intact frame follows it: that is damage to data
    /// already on the disk, not a torn write, and cutting there would silently drop every record
    /// after it. [`crate::cut_wal_at_damage`] repairs such a log once an operator chooses to.
    ///
    /// Besides I/O errors and a bad header, this returns [`io::ErrorKind::InvalidData`] when a
    /// frame's checksum verifies but this build cannot decode it: either its tag is unknown (the WAL
    /// was written by a newer version of Credits) or its payload does not parse. Such a frame was
    /// written whole, so the file is left exactly as it is rather than truncated.
    pub fn open(wal_path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_legacy_supply_floor(wal_path, 0, 0)
    }

    /// Opens the log the way [`Self::open`] does, and checks each settlement against the supply
    /// floor `legacy_supply_floor_bps` from `legacy_supply_floor_from_epoch` onward. `0` is the
    /// networks that have no floor: their settlements replay exactly as before.
    pub fn open_with_legacy_supply_floor(
        wal_path: impl AsRef<Path>,
        legacy_supply_floor_bps: u16,
        legacy_supply_floor_from_epoch: u64,
    ) -> io::Result<Self> {
        let wal_path = wal_path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&wal_path)?;

        // A seal's records are one group. Finish or roll back a group a crash left half written
        // before any frame of it is replayed.
        if group_pending_path(&wal_path).exists() {
            recover_pending_group(&wal_path, &mut file)?;
        }

        let file_len = file.metadata()?.len();
        if file_len == 0 {
            file.write_all(&WAL_MAGIC)?;
            file.sync_data()?;
            // A new log's folder entry must reach the disk too, or a power cut can lose the
            // whole file along with every record later synced into it.
            xcr_durable_fs::sync_parent_dir(&wal_path)?;
            let engine = WalEngine::new_empty_with_supply_floor(
                legacy_supply_floor_bps,
                legacy_supply_floor_from_epoch,
            );
            return Ok(Self {
                engine,
                wal_path,
                wal_file: Some(file),
                preflight_stopped: None,
                nested_stage_tainted: false,
                pruned_at_unix: 0,
            });
        }

        file.seek(SeekFrom::Start(0))?;
        let mut wal_bytes = Vec::with_capacity(file_len as usize);
        file.read_to_end(&mut wal_bytes)?;

        let parity_path = wal_raid6_ecc::parity_sidecar_path(&wal_path);
        let parity_bytes = match fs::read(&parity_path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };

        let report = WalEngine::from_replayed_wal_bytes_with_supply_floor(
            &wal_bytes,
            parity_bytes.as_deref(),
            legacy_supply_floor_bps,
            legacy_supply_floor_from_epoch,
        )
        .map_err(|err| map_replay_error(err, &wal_path))?;

        if let Some(healed_bytes) = report.healed_wal_bytes {
            // Close open handle on `wal_path` before replacing it (required on Windows).
            drop(file);
            let clean_bytes = &healed_bytes[..report.clean_truncate_offset];
            xcr_durable_fs::replace_file_durably(&wal_path, clean_bytes)?;
            file = OpenOptions::new().read(true).write(true).open(&wal_path)?;
            file.seek(SeekFrom::End(0))?;
            file.sync_data()?;
        } else {
            if report.truncated_tail_bytes > 0 {
                file.set_len(report.clean_truncate_offset as u64)?;
            }
            file.seek(SeekFrom::End(0))?;
            file.sync_data()?;
        }

        if report.parity_sidecar_stale_or_corrupt {
            eprintln!(
                "[xcr-wal-store] WAL {} verified cleanly despite stale/corrupt parity sidecar; \
                 rebuilding parity",
                wal_path.display()
            );
            let _ = wal_raid6_ecc::write_wal_parity_sidecar(&wal_path);
        }

        Ok(Self {
            engine: report.engine,
            wal_path,
            wal_file: Some(file),
            preflight_stopped: None,
            nested_stage_tainted: false,
            pruned_at_unix: 0,
        })
    }

    /// Returns a shared reference to the underlying pure [`WalEngine`].
    #[inline]
    pub fn engine(&self) -> &WalEngine {
        &self.engine
    }

    /// Runs `operation` against the ledger without letting it change anything. The first
    /// record the operation tries to append stops it: the append fails with an error that
    /// [`is_preflight_stop`] recognises, which the operation is expected to pass up. Returns
    /// what the operation returned and whether it tried to append.
    ///
    /// Stopping at the first append matters: an operation that carried on would read the
    /// ledger back expecting to find what it had just written.
    pub fn preflight<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, bool) {
        let outer = self.preflight_stopped.replace(0);
        let prev_preflight = self.engine.is_preflight();
        self.engine.set_preflight(true);
        let out = operation(self);
        self.engine.set_preflight(prev_preflight);
        let stopped = self.preflight_stopped.take().unwrap_or(0);
        self.preflight_stopped = outer.map(|n| n + stopped);
        (out, stopped > 0)
    }

    /// From now until [`Self::end_spend_guard`], notes every Account an appended record spends
    /// from. Used with [`Self::preflight`] to learn which Accounts an operation would spend
    /// from without running it.
    pub fn track_debited_accounts(&mut self) {
        self.engine.track_debited_accounts();
    }

    /// From now until [`Self::end_spend_guard`], refuses any record that spends from an Account
    /// outside `allowed`, with an error [`undeclared_debit`] recognises. Nothing of a refused
    /// record is applied.
    ///
    /// A node sets this while it runs the operations of a seal, to the Accounts the seal
    /// reserves. Those Accounts stand exactly alike on every node when the seal runs; any other
    /// Account may have an instant payment on its way that some nodes have applied and others
    /// have not, so an operation that took money from it would succeed on one node and fail on
    /// another. Refusing it everywhere keeps every node the same.
    pub fn restrict_debited_accounts(&mut self, allowed: BTreeSet<Address>) {
        self.engine.restrict_debited_accounts(allowed);
    }

    /// Stops watching or limiting spenders and returns the Accounts that were spent from, or
    /// that a refused record tried to spend from, since the guard was set.
    pub fn end_spend_guard(&mut self) -> BTreeSet<Address> {
        self.engine.end_spend_guard()
    }

    /// The number of records appended to this ledger since it was created (`next_seq`).
    #[inline]
    pub fn record_count(&self) -> u64 {
        self.engine.next_seq()
    }

    /// Begins a staged operation backed by an `O(k)` [`xcr_state::LedgerUndoLog`], delegated to
    /// [`WalEngine::begin_stage`].
    pub fn begin_stage(&mut self) -> io::Result<()> {
        self.engine.begin_stage().map_err(|e| {
            map_engine_error(
                e.widen(),
                self.engine.state(),
                None,
                &mut self.preflight_stopped,
            )
        })
    }

    /// Aborts the open staged operation, restoring materialized state bit-for-bit via
    /// [`WalEngine::abort_stage`].
    pub fn abort_stage(&mut self) -> io::Result<()> {
        self.engine.abort_stage().map_err(|e| {
            map_engine_error(
                e.widen(),
                self.engine.state(),
                None,
                &mut self.preflight_stopped,
            )
        })
    }

    /// Commits all buffered records from the open staged operation into the open group (if any) or
    /// directly to the WAL file with `sync_now`, delegated to [`WalEngine::commit_stage_into`].
    pub fn commit_stage(&mut self, sync_now: bool) -> io::Result<()> {
        let mut sink = FileWalSink {
            wal_file: &mut self.wal_file,
        };
        self.engine
            .commit_stage_into(&mut sink, sync_now)
            .map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })
    }

    /// Evaluates `operation` across **all** WAL records it emits using an `O(k)`
    /// [`xcr_state::LedgerUndoLog`], restoring `self.engine.state()` bit-for-bit afterwards
    /// without cloning [`LedgerState`] or touching disk (`NODE-01`, `WAL Audit C-1`). Unlike
    /// [`Self::preflight`], multi-record operations run to completion so every intermediate
    /// spender and every subsequent record's guards are checked.
    pub fn dry_run_operation<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, usize) {
        self.nested_stage_tainted = false;
        self.engine
            .begin_stage()
            .expect("dry_run_operation called with a stage already open");
        let out = operation(self);
        let count = self.engine.staged_record_count();
        self.nested_stage_tainted = false;
        self.engine
            .abort_stage()
            .expect("dry_run_operation stage initialized");
        (out, count)
    }

    /// Runs `operation` against an `O(k)` [`xcr_state::LedgerUndoLog`] and, only if `operation`
    /// succeeds (`Ok`), commits all emitted records atomically via [`WalEngine::commit_stage_into`]
    /// (`NODE-01`, `WAL Audit C-1`). On any error, in-memory state and `credit.wal` remain
    /// completely untouched without cloning [`LedgerState`].
    pub fn execute_atomic_operation<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.engine.has_open_stage() {
            let res = operation(self);
            if res.is_err() {
                self.nested_stage_tainted = true;
            }
            return res;
        }
        self.nested_stage_tainted = false;
        self.begin_stage()?;
        let result = operation(self);
        let tainted = self.nested_stage_tainted;
        self.nested_stage_tainted = false;
        match result {
            Ok(val) if !tainted => {
                self.commit_stage(false)?;
                Ok(val)
            }
            Ok(_) => {
                let _ = self.abort_stage();
                Err(io::Error::other(
                    "nested atomic operation failed inside staged transaction",
                ))
            }
            Err(e) => {
                let _ = self.abort_stage();
                Err(e)
            }
        }
    }

    /// The Accounts `record` spends from: those whose balance it lowers, and one it replaces
    /// with anything but the same Account holding more.
    #[cfg_attr(not(test), allow(dead_code))]
    #[inline]
    pub(crate) fn debited_accounts_of(&self, record: &WalRecord) -> Vec<Address> {
        xcr_state::debited_accounts_of_record(self.engine.state(), record)
    }

    /// Starts a group: until [`Self::commit_group`], appended records change the ledger in
    /// memory at once (tracked by an `O(k)` [`xcr_state::LedgerUndoLog`]) but are written to the
    /// WAL together. If disk commit fails, in-memory state and `next_seq` roll back bit-for-bit
    /// (`WAL Audit H-5`).
    pub fn begin_group(&mut self) {
        debug_assert!(!self.engine.has_open_group(), "a group is already open");
        let _ = self.engine.begin_group();
    }

    /// Aborts the open atomic group without touching disk, restoring in-memory state and
    /// `next_seq` bit-for-bit via [`WalEngine::abort_group`].
    pub fn abort_group(&mut self) -> io::Result<()> {
        self.engine.abort_group().map_err(|e| {
            map_engine_error(
                e.widen(),
                self.engine.state(),
                None,
                &mut self.preflight_stopped,
            )
        })
    }

    /// Discards an open group without touching disk, restoring in-memory state and `next_seq`
    /// bit-for-bit via [`WalEngine::abort_group`].
    pub fn rollback_group(&mut self) {
        let _ = self.engine.abort_group();
    }

    /// Writes the open group's records to the WAL and waits for them to reach the disk.
    ///
    /// The whole group lands, or none of it does: if any disk write or sync fails, any partial
    /// WAL tail and `.pending` sidecar are rolled back and in-memory state is restored bit-for-bit
    /// via [`WalEngine::commit_group`] (`WAL Audit H-5`). Single-frame groups bypass `.pending` so
    /// the entire group (plus any prior buffered `append_nosync` frames) commits in one
    /// `sync_data()`.
    pub fn commit_group(&mut self) -> io::Result<()> {
        if !self.engine.has_open_group() {
            return Ok(());
        }
        if self.engine.pending_group_record_count() <= 1 {
            let mut sink = FileWalSink {
                wal_file: &mut self.wal_file,
            };
            self.engine.commit_group(&mut sink).map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })
        } else {
            // H-1: Flush prior `append_nosync` frames (if any) before snapshotting `len_before`.
            if let Err(e) = self.flush_wal() {
                let _ = self.engine.abort_group();
                return Err(e);
            }
            let mut sink = GroupPendingWalSink {
                wal_path: &self.wal_path,
                wal_file: &mut self.wal_file,
            };
            self.engine.commit_group(&mut sink).map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })
        }
    }

    /// Appends `record` to the WAL, waits for it to reach the disk (`fsync`), and updates the
    /// materialized state.
    pub fn append(&mut self, record: WalRecord) -> io::Result<u64> {
        let assigned_seq = self.engine.next_staged_seq();
        self.append_batch_internal(vec![record], true)?;
        Ok(assigned_seq)
    }

    /// Appends `record` to the OS kernel WAL buffer (`~5 us`) and updates materialized state
    /// immediately; pair with periodic `flush_wal()` for high-throughput group-commit `fsync`.
    pub fn append_nosync(&mut self, record: WalRecord) -> io::Result<u64> {
        let assigned_seq = self.engine.next_staged_seq();
        self.append_batch_internal(vec![record], false)?;
        Ok(assigned_seq)
    }

    /// Appends a snapshot-restore record during catch-up state sync without syncing the WAL yet.
    ///
    /// Unlike [`Self::append_nosync`], accepts [`WalRecord::SnapshotPqPool`] (mirroring WAL replay)
    /// so certified peer snapshots restore the shielded pool before state-root verification. All
    /// other records go through [`Self::append_nosync`].
    pub fn append_snapshot_nosync(&mut self, record: WalRecord) -> io::Result<u64> {
        if !matches!(record, WalRecord::SnapshotPqPool { .. }) {
            return self.append_nosync(record);
        }
        let mut sink = FileWalSink {
            wal_file: &mut self.wal_file,
        };
        self.engine
            .append_snapshot_record(&mut sink, record, false)
            .map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })
    }

    /// Issues a single hardware `sync_data()` (`fsync`) if any group-commit records are buffered,
    /// delegated to [`WalEngine::flush`].
    pub fn flush_wal(&mut self) -> io::Result<()> {
        if self.engine.unflushed_count() > 0 {
            let mut sink = FileWalSink {
                wal_file: &mut self.wal_file,
            };
            self.engine.flush(&mut sink).map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })?;
        }
        Ok(())
    }

    /// Appends a batch of WAL records in a single buffered write + single `sync_data()` (`fsync`).
    /// All of the batch is written or none of it: every frame is checked across cumulative staged
    /// state via an `O(k)` [`xcr_state::LedgerUndoLog`] (`NODE-11`, `WAL Audit C-1`) and encoded
    /// before the first one is written or applied.
    pub fn append_batch(&mut self, records: Vec<WalRecord>) -> io::Result<()> {
        self.append_batch_internal(records, true)
    }

    fn append_batch_internal(&mut self, records: Vec<WalRecord>, sync_now: bool) -> io::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let hints = BatchErrorHints::from_records(self.engine.state(), &records);
        let mut sink = FileWalSink {
            wal_file: &mut self.wal_file,
        };
        self.engine
            .validate_and_append_batch(&mut sink, records, sync_now)
            .map_err(|e| {
                map_engine_error(
                    e,
                    self.engine.state(),
                    Some(&hints),
                    &mut self.preflight_stopped,
                )
            })
    }
}

/// `<wal>.pending`: the last group commit, kept until that group is synced into the log.
pub(crate) fn group_pending_path(wal_path: &Path) -> PathBuf {
    let mut name = wal_path.as_os_str().to_owned();
    name.push(".pending");
    PathBuf::from(name)
}

/// Finishes a group commit a crash interrupted. The pending file holds the log's length
/// before the group and the group's bytes. When the log already ends with those bytes, the
/// pending file is only removed. When the log holds a prefix of them, it is cut back and the
/// whole group is written. A pending file that does not match this log is removed and the
/// log is left as it is.
fn recover_pending_group(wal_path: &Path, file: &mut File) -> io::Result<()> {
    let pending = group_pending_path(wal_path);
    let raw = match fs::read(&pending) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if raw.len() < 8 {
        let _ = fs::remove_file(&pending);
        return Ok(());
    }
    let len_before = u64::from_le_bytes(raw[..8].try_into().expect("8 bytes"));
    let group = &raw[8..];
    let wal_len = file.metadata()?.len();
    if group.is_empty() || !pending_group_matches(file, wal_len, len_before, group)? {
        let _ = fs::remove_file(&pending);
        return Ok(());
    }
    let end = len_before.saturating_add(group.len() as u64);
    if wal_len < end {
        file.set_len(len_before)?;
        file.seek(SeekFrom::Start(len_before))?;
        file.write_all(group)?;
        file.sync_data()?;
    }
    let _ = fs::remove_file(&pending);
    let _ = xcr_durable_fs::sync_parent_dir(wal_path);
    Ok(())
}

/// `true` when every byte of the log past `len_before`, up to the group's length, is that
/// group's prefix. A log shorter than `len_before` does not match.
fn pending_group_matches(
    file: &mut File,
    wal_len: u64,
    len_before: u64,
    group: &[u8],
) -> io::Result<bool> {
    if wal_len < len_before {
        return Ok(false);
    }
    let have = ((wal_len - len_before) as usize).min(group.len());
    file.seek(SeekFrom::Start(len_before))?;
    let mut got = vec![0u8; have];
    file.read_exact(&mut got)?;
    Ok(got == group[..have])
}
