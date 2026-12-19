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

//! The ledger store: opening and replaying the log, and appending records to it.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::{fs, io};

use xcr_primitives::Address;

use crate::wal_frame_io::{WalFrame, undecodable_wal_frame};
use crate::wal_record::{WAL_MAGIC, WalRecord};
use crate::{wal_damage, wal_raid6_ecc};
use xcr_state::account_spending::{DailyLimitExceeded, FreeTransferOffSealDay};
use xcr_state::{LedgerState, LedgerUndoLog};

/// A record the ledger rules refused, as an input error.
fn refused_input(refusal: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, refusal)
}

/// A record the ledger rules refused because it could only come from damage or a faulty
/// build, as a data error.
fn refused_data(refusal: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, refusal)
}

/// The Account an append was refused for because it would have gone over its daily limit, if
/// `error` is such a refusal.
pub fn over_daily_limit(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<DailyLimitExceeded>())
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

impl std::ops::Deref for PersistentLedger {
    type Target = LedgerState;

    fn deref(&self) -> &LedgerState {
        &self.state
    }
}

impl std::ops::DerefMut for PersistentLedger {
    fn deref_mut(&mut self) -> &mut LedgerState {
        &mut self.state
    }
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

/// The error an append returns when it would lower the balance of an Account, or change how a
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
/// allowed to spend from ([`PersistentLedger::restrict_debited_accounts`]), if `error` is such a refusal.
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

/// Which Accounts appended records may spend from, and which they did
/// ([`PersistentLedger::track_debited_accounts`], [`PersistentLedger::restrict_debited_accounts`]).
#[derive(Debug, Default)]
pub(crate) struct SpendGuard {
    /// The only Accounts that may be spent from; `None` lets any be.
    allowed: Option<BTreeSet<Address>>,
    /// The Accounts records spent from, or tried to, since the guard was set.
    spent: BTreeSet<Address>,
}

/// Staged operation buffer backed by an `O(k)` [`LedgerUndoLog`] (`WAL Audit C-1`).
pub(crate) struct StagedOp {
    undo: LedgerUndoLog,
    records: Vec<WalRecord>,
}

/// Open group buffer backed by an `O(k)` [`LedgerUndoLog`] so a failed `commit_group` rolls back
/// in-memory state bit-for-bit (`WAL Audit H-5`).
pub(crate) struct PendingGroup {
    frames: Vec<u8>,
    record_count: usize,
    undo: LedgerUndoLog,
    next_seq_before: u64,
}

fn is_unrecoverable_parity_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::InvalidData && err.to_string().contains("exceeds 2")
}

/// Crash-safe WAL-backed materialized state store for a Credits node: the ledger state
/// ([`LedgerState`], which it dereferences to) and the log it is kept in.
pub struct PersistentLedger {
    pub(crate) state: LedgerState,
    pub(crate) wal_path: PathBuf,
    /// Open handle to `wal_path`; temporarily taken (`None`) during atomic file replacement so
    /// Windows allows replacing the path without sharing-violation errors (`WAL Audit C-4`).
    pub(crate) wal_file: Option<File>,
    pub(crate) write_buf: Vec<u8>,
    pub(crate) next_seq: u64,
    pub(crate) unflushed_count: usize,
    /// Set while a caller only wants to know whether an operation would change the ledger
    /// ([`Self::preflight`]): appends are refused, and counted.
    pub(crate) preflight_records: Option<usize>,
    /// The frames and undo log of the group being built ([`Self::begin_group`]), not yet written.
    pub(crate) group: Option<PendingGroup>,
    /// The time last given to [`Self::prune_closed_contracts`].
    pub(crate) pruned_at_unix: u64,
    /// Buffer used by [`Self::dry_run_operation`] and [`Self::execute_atomic_operation`] to
    /// evaluate multi-record operations sequentially on staged state without touching disk.
    pub(crate) staged_op: Option<StagedOp>,
    /// Set while the Accounts that appended records spend from are watched or limited.
    pub(crate) spend_guard: Option<SpendGuard>,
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

        let mut parity_err: Option<io::Error> = None;
        if wal_path.exists() {
            // Heal bit-rot when the parity sidecar can. Defer surfacing any parity error until
            // `walk_wal` runs so a stale or corrupt `.parity` sidecar never blocks startup when
            // the WAL itself verifies cleanly (`WAL Audit C-7`).
            if let Err(e) = wal_raid6_ecc::verify_and_heal_wal_file(&wal_path) {
                parity_err = Some(e);
            }
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&wal_path)?;

        // A seal's records are one group. Finish or roll back a group a crash left half
        // written before any frame of it is replayed (unless parity already reported unrecoverable
        // stripe damage, in which case we inspect the WAL read-only first).
        if !parity_err
            .as_ref()
            .is_some_and(is_unrecoverable_parity_error)
        {
            recover_pending_group(&wal_path, &mut file)?;
        }

        let file_len = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;

        let mut ledger = Self {
            wal_path,
            wal_file: Some(file),
            write_buf: Vec::with_capacity(512),
            next_seq: 1,
            unflushed_count: 0,
            preflight_records: None,
            group: None,
            pruned_at_unix: 0,
            staged_op: None,
            spend_guard: None,
            state: {
                let mut state = LedgerState::new();
                state.legacy_supply_floor_bps = legacy_supply_floor_bps;
                state.legacy_supply_floor_from_epoch = legacy_supply_floor_from_epoch;
                state
            },
        };

        if file_len == 0 {
            {
                let wf = ledger.wal_file_mut()?;
                wf.write_all(&WAL_MAGIC)?;
                wf.sync_data()?;
            }
            // A new log's folder entry must reach the disk too, or a power cut can lose the
            // whole file along with every record later synced into it.
            xcr_durable_fs::sync_parent_dir(&ledger.wal_path)?;
            return Ok(ledger);
        }

        if file_len < WAL_MAGIC.len() as u64 {
            if let Some(e) = parity_err
                && is_unrecoverable_parity_error(&e)
            {
                return Err(e);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XCRWAL02 header magic",
            ));
        }

        // Replay every verified frame. A frame that fails its check ends the log if nothing
        // intact follows it (a torn tail, cut off below); if an intact frame does follow, the
        // log was damaged in the middle and the node stops rather than drop the records after
        // the damage (`wal_damage`).
        let replay_file = ledger.wal_file_mut()?.try_clone()?;
        let wal_path = ledger.wal_path.clone();
        let walk = match wal_damage::walk_wal(&replay_file, file_len, |frame| {
            let (offset, seq, tag) = (frame.offset, frame.seq, frame.tag);
            // The checksum verifies, so this frame was written whole: it is not a torn tail and
            // must never be cut off. A record this build cannot read stops the node instead.
            let Some(record) = WalRecord::decode(tag, frame.payload) else {
                return Err(undecodable_wal_frame(&wal_path, offset, seq, tag));
            };
            // A record that would create money in the shielded pool stops the node: the
            // WAL is damaged or was written by a faulty build (E18). Compacted checkpoints
            // restate the shielded pool with `SnapshotPqPool`, which is accepted here on replay.
            if matches!(record, WalRecord::SnapshotPqPool { .. }) {
                ledger.apply_snapshot_record(record, false);
            } else {
                ledger.check_pq_pool_record(&record).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "WAL {} record seq {seq} (byte offset {offset}): {e}; the file has been \
                             left untouched",
                            wal_path.display()
                        ),
                    )
                })?;
                ledger.refuse_epoch_settlement(&record).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "WAL {} record seq {seq} (byte offset {offset}): {e}; the file has been \
                             left untouched",
                            wal_path.display()
                        ),
                    )
                })?;
                ledger.apply_in_memory(record, false);
            }
            ledger.next_seq = seq.saturating_add(1);
            Ok(())
        }) {
            Ok(walk) => walk,
            Err(walk_err) => {
                drop(replay_file);
                if let Some(e) = parity_err
                    && is_unrecoverable_parity_error(&e)
                {
                    return Err(e);
                }
                return Err(walk_err);
            }
        };
        drop(replay_file);
        if let Some(damage) = walk.damage {
            if let Some(e) = parity_err
                && is_unrecoverable_parity_error(&e)
            {
                return Err(e);
            }
            return Err(damage.into_error(&ledger.wal_path));
        }
        let valid_offset = walk.valid_end;
        if valid_offset < file_len
            && parity_err
                .as_ref()
                .is_some_and(is_unrecoverable_parity_error)
        {
            // Parity reported >2 corrupted sectors in a stripe AND the WAL itself has unverified
            // bytes remaining: fail closed without truncating.
            return Err(parity_err.expect("checked Some"));
        }

        ledger.recompute_state_tree();

        {
            let wf = ledger.wal_file_mut()?;
            if valid_offset < file_len {
                wf.set_len(valid_offset)?;
            }
            wf.seek(SeekFrom::End(0))?;
            wf.sync_data()?;
        }

        if let Some(e) = parity_err {
            // `walk_wal` verified every WAL frame cleanly, so the `.parity` sidecar was stale or
            // corrupt rather than the WAL itself (`WAL Audit C-7`). Log and rebuild parity.
            eprintln!(
                "[xcr-wal-store] WAL {} verified cleanly despite stale/corrupt parity sidecar ({e}); rebuilding parity",
                ledger.wal_path.display()
            );
            let _ = wal_raid6_ecc::write_wal_parity_sidecar(&ledger.wal_path);
        }
        Ok(ledger)
    }

    #[inline]
    pub(crate) fn wal_file_mut(&mut self) -> io::Result<&mut File> {
        self.wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))
    }

    /// Runs `operation` against the ledger without letting it change anything. The first
    /// record the operation tries to append stops it: the append fails with an error that
    /// [`is_preflight_stop`] recognises, which the operation is expected to pass up. Returns
    /// what the operation returned and whether it tried to append.
    ///
    /// Stopping at the first append matters: an operation that carried on would read the
    /// ledger back expecting to find what it had just written.
    pub fn preflight<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, bool) {
        let outer = self.preflight_records.replace(0);
        let out = operation(self);
        let stopped = self.preflight_records.take().unwrap_or(0);
        self.preflight_records = outer.map(|n| n + stopped);
        (out, stopped > 0)
    }

    /// Refuses an append while [`Self::preflight`] is running.
    pub(crate) fn stop_if_preflight(&mut self) -> io::Result<()> {
        match self.preflight_records.as_mut() {
            Some(stopped) => {
                *stopped += 1;
                Err(io::Error::other(PreflightStop))
            }
            None => Ok(()),
        }
    }

    /// From now until [`Self::end_spend_guard`], notes every Account an appended record spends
    /// from. Used with [`Self::preflight`] to learn which Accounts an operation would spend
    /// from without running it.
    pub fn track_debited_accounts(&mut self) {
        self.spend_guard = Some(SpendGuard::default());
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
        self.spend_guard = Some(SpendGuard {
            allowed: Some(allowed),
            spent: BTreeSet::new(),
        });
    }

    /// Stops watching or limiting spenders and returns the Accounts that were spent from, or
    /// that a refused record tried to spend from, since the guard was set.
    pub fn end_spend_guard(&mut self) -> BTreeSet<Address> {
        self.spend_guard
            .take()
            .map(|guard| guard.spent)
            .unwrap_or_default()
    }

    /// The number of records appended to this ledger since it was created.
    pub fn record_count(&self) -> u64 {
        self.next_seq
    }

    /// Evaluates `operation` across **all** WAL records it emits using an `O(k)`
    /// [`LedgerUndoLog`], restoring `self.state` bit-for-bit afterwards without cloning
    /// [`LedgerState`] or touching disk (`NODE-01`, `WAL Audit C-1`). Unlike [`Self::preflight`],
    /// multi-record operations run to completion so every intermediate spender and every
    /// subsequent record's guards are checked.
    pub fn dry_run_operation<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, usize) {
        let outer = self.staged_op.take();
        self.staged_op = Some(StagedOp {
            undo: self.state.begin_undo_log(),
            records: Vec::new(),
        });
        let out = operation(self);
        let staged = self.staged_op.take().expect("staged_op initialized");
        let count = staged.records.len();
        staged.undo.rollback(&mut self.state);
        self.staged_op = outer;
        (out, count)
    }

    /// Runs `operation` against an `O(k)` [`LedgerUndoLog`] and, only if `operation` succeeds
    /// (`Ok`), commits all emitted records atomically via [`Self::append_batch_internal`]
    /// (`NODE-01`, `WAL Audit C-1`). On any error, `self.state` and `credit.wal` remain completely
    /// untouched without cloning [`LedgerState`].
    pub fn execute_atomic_operation<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        let outer = self.staged_op.take();
        self.staged_op = Some(StagedOp {
            undo: self.state.begin_undo_log(),
            records: Vec::new(),
        });
        let result = operation(self);
        let staged = self.staged_op.take().expect("staged_op initialized");
        staged.undo.rollback(&mut self.state);
        self.staged_op = outer;
        match result {
            Ok(val) => {
                if !staged.records.is_empty() {
                    self.append_batch_internal(staged.records, false)?;
                }
                Ok(val)
            }
            Err(e) => Err(e),
        }
    }

    /// The Accounts `record` spends from relative to `state`, delegated to the canonical
    /// `xcr_state` implementation (`Boundary Audit P0.2`).
    #[inline]
    pub(crate) fn debited_accounts_of_state(
        state: &LedgerState,
        record: &WalRecord,
    ) -> Vec<Address> {
        xcr_state::debited_accounts_of_record(state, record)
    }

    /// The Accounts `record` spends from: those whose balance it lowers, and one it replaces
    /// with anything but the same Account holding more.
    #[cfg_attr(not(test), allow(dead_code))]
    #[inline]
    pub(crate) fn debited_accounts_of(&self, record: &WalRecord) -> Vec<Address> {
        xcr_state::debited_accounts_of_record(&self.state, record)
    }

    /// Refuses `record` if it sets the balance of an Account `state` does not hold.
    fn refuse_unknown_accounts_in(state: &LedgerState, record: &WalRecord) -> io::Result<()> {
        match record
            .account_updates()
            .iter()
            .find(|(address, _)| !state.accounts.contains_key(address))
        {
            Some((address, _)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                UnknownAccount(*address),
            )),
            None => Ok(()),
        }
    }

    /// Refuses `record` if it sets the balance of an Account this ledger does not hold. A record
    /// read back from the WAL is not checked: it was checked when it was appended.
    fn refuse_unknown_accounts(&self, record: &WalRecord) -> io::Result<()> {
        Self::refuse_unknown_accounts_in(&self.state, record)
    }

    /// Applies the spend guard against `state` for `record`.
    fn guard_spending_with_state(
        guard_opt: &mut Option<SpendGuard>,
        state: &LedgerState,
        record: &WalRecord,
    ) -> io::Result<()> {
        let Some(guard) = guard_opt.as_mut() else {
            return Ok(());
        };
        let spenders = Self::debited_accounts_of_state(state, record);
        let refused = spenders.iter().copied().find(|address| {
            guard
                .allowed
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(address))
        });
        guard.spent.extend(spenders);
        match refused {
            Some(address) => Err(io::Error::other(UndeclaredDebit(address))),
            None => Ok(()),
        }
    }

    /// Applies the spend guard to `record` before it is appended.
    fn guard_spending(&mut self, record: &WalRecord) -> io::Result<()> {
        Self::guard_spending_with_state(&mut self.spend_guard, &self.state, record)
    }

    /// Starts a group: until [`Self::commit_group`], appended records change the ledger in
    /// memory at once (tracked by an `O(k)` [`LedgerUndoLog`]) but are written to the WAL
    /// together. If disk commit fails, in-memory state and `next_seq` roll back bit-for-bit
    /// (`WAL Audit H-5`).
    pub fn begin_group(&mut self) {
        debug_assert!(self.group.is_none(), "a group is already open");
        if self.group.is_none() {
            self.group = Some(PendingGroup {
                frames: Vec::new(),
                record_count: 0,
                undo: self.state.begin_undo_log(),
                next_seq_before: self.next_seq,
            });
        }
    }

    /// Discards an open group without touching disk, restoring in-memory state and `next_seq`
    /// bit-for-bit via [`LedgerUndoLog`].
    pub fn rollback_group(&mut self) {
        if let Some(group) = self.group.take() {
            group.undo.rollback(&mut self.state);
            self.next_seq = group.next_seq_before;
        }
    }

    /// Writes the open group's records to the WAL and waits for them to reach the disk.
    ///
    /// The whole group lands, or none of it does: if any disk write or sync fails, any partial
    /// WAL tail and `.pending` sidecar are rolled back and in-memory state is restored bit-for-bit
    /// via [`LedgerUndoLog`] (`WAL Audit H-5`). Single-frame groups bypass `.pending` so the
    /// entire group (plus any prior buffered `append_nosync` frames) commits in one `sync_data()`.
    pub fn commit_group(&mut self) -> io::Result<()> {
        let Some(group) = self.group.take() else {
            return Ok(());
        };
        if group.frames.is_empty() {
            group.undo.commit();
            return Ok(());
        }
        let PendingGroup {
            frames,
            record_count,
            undo,
            next_seq_before,
        } = group;

        let commit_res: io::Result<()> = if record_count <= 1 {
            // A single `XCRWAL02` frame is self-atomic via its trailing 16-byte MAC: any torn
            // tail is truncated on reopen. Coalesce prior buffered frames + this group into one
            // `sync_data()`.
            let file = self.wal_file_mut()?;
            let len_before = file.metadata()?.len();
            if let Err(e) = file.write_all(&frames).and_then(|()| file.sync_data()) {
                let _ = file.set_len(len_before);
                let _ = file.seek(SeekFrom::End(0));
                Err(e)
            } else {
                self.unflushed_count = 0;
                Ok(())
            }
        } else {
            (|| {
                // H-1: Flush prior `append_nosync` frames (if any) before snapshotting `len_before`.
                self.flush_wal()?;
                let len_before = self.wal_file_mut()?.metadata()?.len();
                let pending = group_pending_path(&self.wal_path);
                let mut staged = Vec::with_capacity(8 + frames.len());
                staged.extend_from_slice(&len_before.to_le_bytes());
                staged.extend_from_slice(&frames);
                xcr_durable_fs::replace_file_durably(&pending, &staged)?;
                let write_sync = {
                    let file = self.wal_file_mut()?;
                    file.write_all(&frames).and_then(|()| file.sync_data())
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
                self.unflushed_count = 0;
                Ok(())
            })()
        };

        match commit_res {
            Ok(()) => {
                undo.commit();
                Ok(())
            }
            Err(e) => {
                undo.rollback(&mut self.state);
                self.next_seq = next_seq_before;
                Err(e)
            }
        }
    }

    /// Encodes `record`'s frame where it will be written from: the open group if there is one,
    /// otherwise the (cleared) write buffer. Returns its sequence number and whether it went to
    /// a group. A record that could not be read back is refused here, before it has changed
    /// anything (`WalRecord::encode_frame_into`).
    fn stage_frame(&mut self, record: &WalRecord) -> io::Result<(u64, bool)> {
        let seq = self.next_seq;
        match self.group.as_mut() {
            Some(group) => record
                .encode_frame_into(seq, &mut group.frames)
                .map(|()| (seq, true)),
            None => {
                self.write_buf.clear();
                record
                    .encode_frame_into(seq, &mut self.write_buf)
                    .map(|()| (seq, false))
            }
        }
    }

    /// Appends `record` to the WAL, waits for it to reach the disk (`fsync`), and updates the
    /// materialized state.
    pub fn append(&mut self, record: WalRecord) -> io::Result<u64> {
        self.refuse_unknown_accounts(&record)?;
        self.check_pq_pool_record(&record).map_err(refused_data)?;
        self.refuse_epoch_settlement(&record)
            .map_err(refused_data)?;
        self.guard_spending(&record)?;
        self.refuse_over_daily_limit(&record)
            .map_err(refused_input)?;
        self.refuse_free_transfer_off_seal_day(&record)
            .map_err(refused_input)?;
        self.stop_if_preflight()?;
        if self.staged_op.is_some() {
            self.write_buf.clear();
            let seq = self.next_seq.saturating_add(
                self.staged_op
                    .as_ref()
                    .map_or(0, |s| s.records.len() as u64),
            );
            record.encode_frame_into(seq, &mut self.write_buf)?;
            if let Some(staged) = self.staged_op.as_mut() {
                staged.records.push(record.clone());
                staged.undo.apply_in_memory(&mut self.state, record, false);
            }
            return Ok(seq);
        }
        let (seq, grouped) = self.stage_frame(&record)?;
        if !grouped {
            let file = self
                .wal_file
                .as_mut()
                .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
            let len_before = file.metadata()?.len();
            if let Err(e) = file
                .write_all(&self.write_buf)
                .and_then(|()| file.sync_data())
            {
                let _ = file.set_len(len_before);
                let _ = file.seek(SeekFrom::End(0));
                return Err(e);
            }
            self.unflushed_count = 0;
            self.state.apply_in_memory(record, true);
        } else if let Some(group) = self.group.as_mut() {
            group.undo.apply_in_memory(&mut self.state, record, true);
            group.record_count = group.record_count.saturating_add(1);
        }
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(seq)
    }

    /// Appends `record` to the OS kernel WAL buffer (`~5 us`) and updates materialized state
    /// immediately; pair with periodic `flush_wal()` for high-throughput group-commit `fsync`.
    pub fn append_nosync(&mut self, record: WalRecord) -> io::Result<u64> {
        self.refuse_unknown_accounts(&record)?;
        self.check_pq_pool_record(&record).map_err(refused_data)?;
        self.refuse_epoch_settlement(&record)
            .map_err(refused_data)?;
        self.guard_spending(&record)?;
        self.refuse_over_daily_limit(&record)
            .map_err(refused_input)?;
        self.refuse_free_transfer_off_seal_day(&record)
            .map_err(refused_input)?;
        self.stop_if_preflight()?;
        if self.staged_op.is_some() {
            self.write_buf.clear();
            let seq = self.next_seq.saturating_add(
                self.staged_op
                    .as_ref()
                    .map_or(0, |s| s.records.len() as u64),
            );
            record.encode_frame_into(seq, &mut self.write_buf)?;
            if let Some(staged) = self.staged_op.as_mut() {
                staged.records.push(record.clone());
                staged.undo.apply_in_memory(&mut self.state, record, false);
            }
            return Ok(seq);
        }
        let (seq, grouped) = self.stage_frame(&record)?;
        if !grouped {
            let file = self
                .wal_file
                .as_mut()
                .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
            let len_before = file.metadata()?.len();
            if let Err(e) = file.write_all(&self.write_buf) {
                let _ = file.set_len(len_before);
                let _ = file.seek(SeekFrom::End(0));
                return Err(e);
            }
            self.unflushed_count = self.unflushed_count.saturating_add(1);
            self.state.apply_in_memory(record, true);
        } else if let Some(group) = self.group.as_mut() {
            group.undo.apply_in_memory(&mut self.state, record, true);
            group.record_count = group.record_count.saturating_add(1);
        }
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(seq)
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
        self.stop_if_preflight()?;
        if self.staged_op.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SnapshotPqPool cannot run inside a staged operation",
            ));
        }
        let (seq, grouped) = self.stage_frame(&record)?;
        if !grouped {
            let file = self
                .wal_file
                .as_mut()
                .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
            let len_before = file.metadata()?.len();
            if let Err(e) = file.write_all(&self.write_buf) {
                let _ = file.set_len(len_before);
                let _ = file.seek(SeekFrom::End(0));
                return Err(e);
            }
            self.unflushed_count = self.unflushed_count.saturating_add(1);
            self.state.apply_snapshot_record(record, true);
        } else if let Some(group) = self.group.as_mut() {
            group
                .undo
                .apply_snapshot_record(&mut self.state, record, true);
            group.record_count = group.record_count.saturating_add(1);
        }
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(seq)
    }

    /// Issues a single hardware `sync_data()` (`fsync`) if any group-commit records are buffered.
    pub fn flush_wal(&mut self) -> io::Result<()> {
        if self.unflushed_count > 0 {
            self.wal_file_mut()?.sync_data()?;
            self.unflushed_count = 0;
        }
        Ok(())
    }

    /// Appends a batch of WAL records in a single buffered write + single `sync_data()` (`fsync`).
    /// All of the batch is written or none of it: every frame is checked across cumulative staged
    /// state via an `O(k)` [`LedgerUndoLog`] (`NODE-11`, `WAL Audit C-1`) and encoded before the
    /// first one is written or applied.
    pub fn append_batch(&mut self, records: Vec<WalRecord>) -> io::Result<()> {
        self.append_batch_internal(records, true)
    }

    fn append_batch_internal(&mut self, records: Vec<WalRecord>, sync_now: bool) -> io::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut staged_guard = self.spend_guard.as_ref().map(|g| SpendGuard {
            allowed: g.allowed.clone(),
            spent: g.spent.clone(),
        });
        let mut validation_undo = self.state.begin_undo_log();
        let mut validation_res: io::Result<()> = Ok(());
        for rec in &records {
            let step = (|| {
                Self::refuse_unknown_accounts_in(&self.state, rec)?;
                self.state.check_pq_pool_record(rec).map_err(refused_data)?;
                self.state
                    .refuse_epoch_settlement(rec)
                    .map_err(refused_data)?;
                if let Err(e) = Self::guard_spending_with_state(&mut staged_guard, &self.state, rec)
                {
                    self.spend_guard = staged_guard.take();
                    return Err(e);
                }
                self.state
                    .refuse_over_daily_limit(rec)
                    .map_err(refused_input)?;
                self.state
                    .refuse_free_transfer_off_seal_day(rec)
                    .map_err(refused_input)?;
                Ok(())
            })();
            if let Err(e) = step {
                validation_res = Err(e);
                break;
            }
            validation_undo.apply_in_memory(&mut self.state, rec.clone(), false);
        }
        validation_undo.rollback(&mut self.state);
        validation_res?;
        self.spend_guard = staged_guard;
        self.stop_if_preflight()?;
        if self.staged_op.is_some() {
            let base_seq = self.next_seq.saturating_add(
                self.staged_op
                    .as_ref()
                    .map_or(0, |s| s.records.len() as u64),
            );
            self.write_buf.clear();
            for (idx, rec) in records.iter().enumerate() {
                rec.encode_frame_into(base_seq.saturating_add(idx as u64), &mut self.write_buf)?;
            }
            if let Some(staged) = self.staged_op.as_mut() {
                for rec in records {
                    staged.records.push(rec.clone());
                    staged.undo.apply_in_memory(&mut self.state, rec, false);
                }
            }
            return Ok(());
        }
        self.write_buf.clear();
        let total_hint: usize = records.iter().map(|r| 29 + r.payload_size_hint()).sum();
        self.write_buf.reserve(total_hint);
        let mut seq = self.next_seq;
        for rec in &records {
            rec.encode_frame_into(seq, &mut self.write_buf)?;
            seq = seq.saturating_add(1);
        }
        match self.group.as_mut() {
            Some(group) => {
                group.frames.extend_from_slice(&self.write_buf);
                group.record_count = group.record_count.saturating_add(records.len());
                for rec in records {
                    group.undo.apply_in_memory(&mut self.state, rec, true);
                }
            }
            None => {
                let file = self
                    .wal_file
                    .as_mut()
                    .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
                let len_before = file.metadata()?.len();
                if let Err(e) = file
                    .write_all(&self.write_buf)
                    .and_then(|()| if sync_now { file.sync_data() } else { Ok(()) })
                {
                    let _ = file.set_len(len_before);
                    let _ = file.seek(SeekFrom::End(0));
                    return Err(e);
                }
                if sync_now {
                    self.unflushed_count = 0;
                } else {
                    self.unflushed_count = self.unflushed_count.saturating_add(records.len());
                }
                for rec in records {
                    self.state.apply_in_memory(rec, true);
                }
            }
        }
        self.next_seq = seq;
        Ok(())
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
