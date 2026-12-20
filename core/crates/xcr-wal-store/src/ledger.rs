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

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fs, io};

use xcr_primitives::Address;
use xcr_state::LedgerState;
use xcr_state::account_spending::{DailyLimitExceeded, FreeTransferOffSealDay, SealClock};
use xcr_state::disk_formats::{WAL_FRAME_CHECKSUM_LEN, WAL_FRAME_HEADER_LEN};
use xcr_state::store::BatchOp;
use xcr_state::wal_engine::{WalByteSink, WalEngine, WalEngineError, WalReplayError};
use xcr_state::wal_header::record_checksum_16;
use xcr_state::wal_record::TAG_UPSERT_ACCOUNT;

pub use xcr_state::wal_engine::{WalSpendGuard, refuse_unknown_accounts_in};

use crate::disk_state_store::{DiskRangePage, DiskStateStore, DiskStateStoreConfig, StagedSstInfo};
use crate::records::StoredAccount;
use crate::wal_frame_io::undecodable_wal_frame;
use crate::wal_record::{WAL_MAGIC, WalRecord};
use crate::{wal_damage, wal_raid6_ecc};

/// Key prefix for cold-spilled [`StoredAccount`] records in [`DiskStateStore`] (`b"acct:" || addr[32]`).
pub const COLD_ACCOUNT_PREFIX: &[u8] = b"acct:";
/// Exclusive upper bound for scanning [`COLD_ACCOUNT_PREFIX`] (`b"acct;"`).
pub(crate) const COLD_ACCOUNT_END: &[u8] = b"acct;";
/// Key prefix for cold-spilled shielded-pool notes in [`DiskStateStore`] (`b"note:" || idx_be[8]`).
pub const COLD_PQ_NOTE_PREFIX: &[u8] = b"note:";
/// Key prefix for cold-spilled spent nullifiers in [`DiskStateStore`] (`b"null:" || nf[32]`).
pub const COLD_NULLIFIER_PREFIX: &[u8] = b"null:";

/// Target bounded byte size per `DiskStateStore::put_batch` call during cold-state spillover (`512 KiB`).
const COLD_SPILL_BATCH_TARGET_BYTES: usize = 512 * 1024;

/// Summary returned by [`PersistentLedger::flush_cold_state_to_disk`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ColdSpillReport {
    pub accounts_written: usize,
    pub pq_notes_written: usize,
    pub nullifiers_written: usize,
    pub batches_committed: usize,
}

#[inline]
pub(crate) fn cold_account_key(address: &Address) -> [u8; 37] {
    let mut k = [0u8; 37];
    k[..5].copy_from_slice(COLD_ACCOUNT_PREFIX);
    k[5..37].copy_from_slice(address.as_bytes());
    k
}

#[inline]
fn cold_pq_note_key(global_index: u64) -> [u8; 13] {
    let mut k = [0u8; 13];
    k[..5].copy_from_slice(COLD_PQ_NOTE_PREFIX);
    k[5..13].copy_from_slice(&global_index.to_be_bytes());
    k
}

#[inline]
fn cold_nullifier_key(nf: &xcr_primitives::Hash32) -> [u8; 37] {
    let mut k = [0u8; 37];
    k[..5].copy_from_slice(COLD_NULLIFIER_PREFIX);
    k[5..37].copy_from_slice(nf.as_bytes());
    k
}

pub(crate) fn encode_cold_account(address: Address, stored: &StoredAccount) -> Vec<u8> {
    let rec = WalRecord::UpsertAccount {
        address,
        public_key: stored.public_key,
        state: stored.state.clone(),
    };
    let mut buf = Vec::with_capacity(256);
    let _tag = rec.encode_payload_into(&mut buf);
    buf
}

pub(crate) fn decode_cold_account(bytes: &[u8]) -> io::Result<(Address, StoredAccount)> {
    match WalRecord::decode(TAG_UPSERT_ACCOUNT, bytes) {
        Some(WalRecord::UpsertAccount {
            address,
            public_key,
            state,
        }) => Ok((address, StoredAccount { public_key, state })),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt cold StoredAccount payload in DiskStateStore",
        )),
    }
}

#[inline]
pub(crate) fn rebase_seq(engine_seq: u64, seq_offset: i128) -> io::Result<u64> {
    let rebased = (engine_seq as i128)
        .checked_add(seq_offset)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "WAL sequence rebase overflow")
        })?;
    u64::try_from(rebased).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "WAL sequence rebase out of u64 range",
        )
    })
}

/// Rewrites each `XCRWAL02` frame's `seq` by `seq_offset` and recomputes its 16-byte MAC.
/// Zero-copy fast path whenever `seq_offset == 0`.
pub(crate) fn rebase_wal_frames(bytes: &[u8], seq_offset: i128) -> io::Result<Cow<'_, [u8]>> {
    if seq_offset == 0 || bytes.is_empty() {
        return Ok(Cow::Borrowed(bytes));
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        let hdr_end = pos.checked_add(WAL_FRAME_HEADER_LEN).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "WAL frame header overflow")
        })?;
        let hdr = bytes.get(pos..hdr_end).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated WAL frame during rebase",
            )
        })?;
        let orig_seq = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let payload_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        let tag = hdr[12];
        let payload_end = hdr_end
            .checked_add(payload_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WAL payload overflow"))?;
        let frame_end = payload_end
            .checked_add(WAL_FRAME_CHECKSUM_LEN)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WAL checksum overflow"))?;
        let payload = bytes.get(hdr_end..payload_end).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated WAL payload during rebase",
            )
        })?;
        if frame_end > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated WAL checksum during rebase",
            ));
        }
        let new_seq = rebase_seq(orig_seq, seq_offset)?;
        let mac = record_checksum_16(new_seq, tag, payload);
        out.extend_from_slice(&new_seq.to_le_bytes());
        out.extend_from_slice(&(payload_len as u32).to_le_bytes());
        out.push(tag);
        out.extend_from_slice(payload);
        out.extend_from_slice(&mac);
        pos = frame_end;
    }
    Ok(Cow::Owned(out))
}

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

/// No-op sink used to reset `WalEngine::unflushed_count` after an already-fsynced compaction or
/// batched group-commit flush without issuing a duplicate `sync_data()`.
pub(crate) struct NoopWalSink;

impl WalByteSink for NoopWalSink {
    type Error = io::Error;

    fn append_bytes(&mut self, _bytes: &[u8], _sync_now: bool) -> io::Result<()> {
        Ok(())
    }

    fn sync_durably(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Thin OS `File` + `sync_data` durability adapter implementing [`WalByteSink`].
/// Automatically rebases frame sequence numbers after streaming compaction and drains any
/// buffered group-commit frames ahead of the new frames so on-disk sequence numbers remain
/// strictly contiguous.
struct FileWalSink<'a> {
    wal_file: &'a mut Option<File>,
    pending_batch_bytes: &'a mut Vec<u8>,
    pending_batch_records: &'a mut usize,
    pending_batch_since: &'a mut Option<Instant>,
    seq_offset: i128,
}

impl WalByteSink for FileWalSink<'_> {
    type Error = io::Error;

    fn append_bytes(&mut self, bytes: &[u8], sync_now: bool) -> io::Result<()> {
        let rebased = rebase_wal_frames(bytes, self.seq_offset)?;
        let file = self
            .wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
        let len_before = file.metadata()?.len();
        let res = (|| -> io::Result<()> {
            if !self.pending_batch_bytes.is_empty() {
                file.write_all(self.pending_batch_bytes)?;
            }
            file.write_all(&rebased)?;
            if sync_now {
                file.sync_data()?;
            }
            Ok(())
        })();
        if let Err(e) = res {
            let _ = file.set_len(len_before);
            let _ = file.seek(SeekFrom::End(0));
            return Err(e);
        }
        if !self.pending_batch_bytes.is_empty() {
            self.pending_batch_bytes.clear();
            *self.pending_batch_records = 0;
            *self.pending_batch_since = None;
        }
        Ok(())
    }

    fn sync_durably(&mut self) -> io::Result<()> {
        let file = self
            .wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
        let len_before = file.metadata()?.len();
        let res = (|| -> io::Result<()> {
            if !self.pending_batch_bytes.is_empty() {
                file.write_all(self.pending_batch_bytes)?;
            }
            file.sync_data()
        })();
        if let Err(e) = res {
            let _ = file.set_len(len_before);
            let _ = file.seek(SeekFrom::End(0));
            return Err(e);
        }
        if !self.pending_batch_bytes.is_empty() {
            self.pending_batch_bytes.clear();
            *self.pending_batch_records = 0;
            *self.pending_batch_since = None;
        }
        Ok(())
    }
}

/// Zero-syscall in-memory buffer sink for high-throughput batched WAL group-commit
/// (`[S2-EXIST-4]`, `[S3-05]`). Frames are accumulated and flushed in a single `write_all` +
/// `sync_data()` by [`PersistentLedger::flush_pending_group_commit`].
struct BufferedGroupWalSink<'a> {
    pending_batch_bytes: &'a mut Vec<u8>,
    pending_batch_records: &'a mut usize,
    pending_batch_since: &'a mut Option<Instant>,
    seq_offset: i128,
    record_count_in_call: usize,
}

impl WalByteSink for BufferedGroupWalSink<'_> {
    type Error = io::Error;

    fn append_bytes(&mut self, bytes: &[u8], _sync_now: bool) -> io::Result<()> {
        let rebased = rebase_wal_frames(bytes, self.seq_offset)?;
        self.pending_batch_bytes.extend_from_slice(&rebased);
        *self.pending_batch_records = self
            .pending_batch_records
            .saturating_add(self.record_count_in_call);
        if self.pending_batch_since.is_none() {
            *self.pending_batch_since = Some(Instant::now());
        }
        Ok(())
    }

    fn sync_durably(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Crash-safe multi-frame group commit sink: persists `<wal>.pending` durably before writing the
/// group bytes to the WAL and removes `<wal>.pending` once `sync_data()` completes.
struct GroupPendingWalSink<'a> {
    wal_path: &'a Path,
    wal_file: &'a mut Option<File>,
    seq_offset: i128,
}

impl WalByteSink for GroupPendingWalSink<'_> {
    type Error = io::Error;

    fn append_bytes(&mut self, frames: &[u8], _sync_now: bool) -> io::Result<()> {
        let rebased = rebase_wal_frames(frames, self.seq_offset)?;
        let len_before = self
            .wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))?
            .metadata()?
            .len();
        let pending = group_pending_path(self.wal_path);
        let mut staged = Vec::with_capacity(8 + rebased.len());
        staged.extend_from_slice(&len_before.to_le_bytes());
        staged.extend_from_slice(&rebased);
        xcr_durable_fs::replace_file_durably(&pending, &staged)?;
        let write_sync = {
            let file = self
                .wal_file
                .as_mut()
                .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
            file.write_all(&rebased).and_then(|()| file.sync_data())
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
    /// Signed offset (`disk_seq - engine_seq`) maintained across zero-reload streaming compactions
    /// (`[S2-EXIST-4]`) so subsequent WAL frames write contiguous on-disk sequence numbers without
    /// ever reloading a second `LedgerState` or recomputing the Merkle tree.
    pub(crate) seq_offset: i128,
    /// Optional disk-backed LSM cold-state store (`[S2-EXIST-2]`) enabling bounded-RAM hot sets
    /// and streaming Merkle-range sync at 1B+ accounts.
    pub(crate) disk_state: Option<Arc<DiskStateStore>>,
    /// True once [`Self::evict_cold_accounts_keeping_hot`] has evicted at least one account from
    /// hot RAM into `disk_state`, signaling checkpoint/snapshot streamers to merge cold accounts.
    pub(crate) has_cold_evicted_accounts: bool,
    /// Accumulated encoded `XCRWAL02` frames awaiting batched group-commit flush (`[S2-EXIST-4]`).
    pub(crate) pending_batch_bytes: Vec<u8>,
    /// Number of WAL records buffered inside `pending_batch_bytes`.
    pub(crate) pending_batch_records: usize,
    /// Timestamp when the oldest buffered frame entered `pending_batch_bytes`.
    pub(crate) pending_batch_since: Option<Instant>,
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

    /// Opens the WAL at `wal_path` and attaches a disk-backed V2 LSM [`DiskStateStore`] at
    /// `disk_state_dir` for cold-account spillover, bounded hot-set eviction, and streaming
    /// Merkle-range state sync (`[S2-EXIST-2]`).
    pub fn open_with_disk_state(
        wal_path: impl AsRef<Path>,
        disk_state_dir: impl AsRef<Path>,
        config: DiskStateStoreConfig,
    ) -> io::Result<Self> {
        let mut ledger = Self::open(wal_path)?;
        let store = Arc::new(DiskStateStore::open(disk_state_dir, config)?);
        ledger.disk_state = Some(store);
        Ok(ledger)
    }

    /// Attaches an already-open [`DiskStateStore`] to this ledger (`[S2-EXIST-2]`).
    #[inline]
    pub fn attach_disk_state(&mut self, store: Arc<DiskStateStore>) {
        self.disk_state = Some(store);
    }

    /// Returns the attached [`DiskStateStore`], if configured (`[S2-EXIST-2]`).
    #[inline]
    pub fn disk_state_store(&self) -> Option<&Arc<DiskStateStore>> {
        self.disk_state.as_ref()
    }

    /// Returns `true` if one or more accounts have been evicted from hot RAM into `disk_state`.
    #[inline]
    pub fn has_cold_evicted_accounts(&self) -> bool {
        self.has_cold_evicted_accounts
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
                seq_offset: 0,
                disk_state: None,
                has_cold_evicted_accounts: false,
                pending_batch_bytes: Vec::new(),
                pending_batch_records: 0,
                pending_batch_since: None,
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
            seq_offset: 0,
            disk_state: None,
            has_cold_evicted_accounts: false,
            pending_batch_bytes: Vec::new(),
            pending_batch_records: 0,
            pending_batch_since: None,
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

    /// The number of records appended to this ledger since it was created or last compacted
    /// (`next_seq` on disk).
    #[inline]
    pub fn record_count(&self) -> u64 {
        let rebased = (self.engine.next_seq() as i128).saturating_add(self.seq_offset);
        u64::try_from(rebased).unwrap_or(0)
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
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            seq_offset: self.seq_offset,
        };
        self.engine
            .commit_stage_into(&mut sink, sync_now)
            .map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })
    }

    /// Commits all buffered records from the open staged operation into the in-memory group-commit
    /// buffer (zero syscalls / zero `fsync`), returning the number of records buffered (`[S2-EXIST-4]`).
    /// Call [`Self::flush_pending_group_commit`] on a 25 ms timer or batch threshold to fsync all
    /// accumulated batches in a single `write_all` + `sync_data()`.
    pub fn commit_stage_buffered(&mut self) -> io::Result<usize> {
        let staged_count = self.engine.staged_record_count();
        let mut sink = BufferedGroupWalSink {
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            seq_offset: self.seq_offset,
            record_count_in_call: staged_count,
        };
        self.engine
            .commit_stage_into(&mut sink, false)
            .map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })?;
        Ok(staged_count)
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

    /// Like [`Self::execute_atomic_operation`], but commits validated records into the in-memory
    /// batched WAL group-commit buffer (zero syscalls / zero `fsync`) instead of issuing per-tx
    /// disk writes (`[S2-EXIST-4]`, `[S3-05]`). Pair with [`Self::flush_pending_group_commit`].
    pub fn execute_atomic_operation_buffered<T>(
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
                self.commit_stage_buffered()?;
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
                pending_batch_bytes: &mut self.pending_batch_bytes,
                pending_batch_records: &mut self.pending_batch_records,
                pending_batch_since: &mut self.pending_batch_since,
                seq_offset: self.seq_offset,
            };
            self.engine.commit_group(&mut sink).map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })
        } else {
            // H-1: Flush prior `append_nosync` / buffered frames before snapshotting `len_before`.
            if let Err(e) = self.flush_wal() {
                let _ = self.engine.abort_group();
                return Err(e);
            }
            let mut sink = GroupPendingWalSink {
                wal_path: &self.wal_path,
                wal_file: &mut self.wal_file,
                seq_offset: self.seq_offset,
            };
            self.engine.commit_group(&mut sink).map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })
        }
    }

    /// Appends `record` to the WAL, waits for it to reach the disk (`fsync`), and updates the
    /// materialized state.
    pub fn append(&mut self, record: WalRecord) -> io::Result<u64> {
        let assigned_seq = rebase_seq(self.engine.next_staged_seq(), self.seq_offset)?;
        self.append_batch_internal(vec![record], true)?;
        Ok(assigned_seq)
    }

    /// Appends `record` to the OS kernel WAL buffer (`~5 us`) and updates materialized state
    /// immediately; pair with periodic `flush_wal()` for high-throughput group-commit `fsync`.
    pub fn append_nosync(&mut self, record: WalRecord) -> io::Result<u64> {
        let assigned_seq = rebase_seq(self.engine.next_staged_seq(), self.seq_offset)?;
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
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            seq_offset: self.seq_offset,
        };
        let engine_seq = self
            .engine
            .append_snapshot_record(&mut sink, record, false)
            .map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })?;
        rebase_seq(engine_seq, self.seq_offset)
    }

    /// Validates `records` atomically and appends their encoded `XCRWAL02` frames into an
    /// in-memory group-commit batch buffer without issuing any `write()` or `fsync()` syscalls
    /// (`[S2-EXIST-4]`, `[S3-05]`).
    ///
    /// Pair with [`Self::flush_pending_group_commit`] (e.g. every 25 ms or every 256 records) to
    /// amortize one `sync_data()` across hundreds of transactions (`10,000+ TPS`), while keeping
    /// consensus votes and epoch seals on strict synchronous [`Self::append`] / [`Self::commit_group`].
    ///
    /// Note: buffered frames are not durable until [`Self::flush_pending_group_commit`] (or a
    /// subsequent synchronous append / [`Self::flush_wal`]) succeeds.
    pub fn append_group_buffered(&mut self, records: Vec<WalRecord>) -> io::Result<usize> {
        if records.is_empty() {
            return Ok(0);
        }
        let count = records.len();
        let hints = BatchErrorHints::from_records(self.engine.state(), &records);
        let mut sink = BufferedGroupWalSink {
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            seq_offset: self.seq_offset,
            record_count_in_call: count,
        };
        self.engine
            .validate_and_append_batch(&mut sink, records, false)
            .map_err(|e| {
                map_engine_error(
                    e,
                    self.engine.state(),
                    Some(&hints),
                    &mut self.preflight_stopped,
                )
            })?;
        Ok(count)
    }

    /// Writes all frames accumulated by [`Self::append_group_buffered`] /
    /// [`Self::commit_stage_buffered`] in a single `write_all` + single `sync_data()` (`fsync`)
    /// and returns the number of buffered records flushed (`[S2-EXIST-4]`, `[S3-05]`).
    pub fn flush_pending_group_commit(&mut self) -> io::Result<usize> {
        let buffered_records = self.pending_batch_records;
        if self.pending_batch_bytes.is_empty() {
            self.flush_wal()?;
            return Ok(0);
        }
        let file = self
            .wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
        let len_before = file.metadata()?.len();
        let res = file
            .write_all(&self.pending_batch_bytes)
            .and_then(|()| file.sync_data());
        if let Err(e) = res {
            let _ = file.set_len(len_before);
            let _ = file.seek(SeekFrom::End(0));
            return Err(e);
        }
        self.pending_batch_bytes.clear();
        self.pending_batch_records = 0;
        self.pending_batch_since = None;
        if self.engine.unflushed_count() > 0 {
            let _ = self.engine.flush(&mut NoopWalSink);
        }
        Ok(buffered_records)
    }

    /// Returns `(pending_record_count, pending_byte_len)` currently queued for the next
    /// [`Self::flush_pending_group_commit`].
    #[inline]
    pub fn pending_group_commit_len(&self) -> (usize, usize) {
        (self.pending_batch_records, self.pending_batch_bytes.len())
    }

    /// Returns `true` when buffered group-commit frames should be flushed based on record count,
    /// byte volume, or maximum batch latency (e.g. `Duration::from_millis(25)`).
    pub fn should_flush_pending_group_commit(
        &self,
        max_records: usize,
        max_bytes: usize,
        max_age: Duration,
    ) -> bool {
        if self.pending_batch_bytes.is_empty() {
            return false;
        }
        if self.pending_batch_records >= max_records.max(1)
            || self.pending_batch_bytes.len() >= max_bytes.max(1)
        {
            return true;
        }
        self.pending_batch_since
            .is_some_and(|since| since.elapsed() >= max_age)
    }

    /// Issues a single hardware `sync_data()` (`fsync`) if any group-commit or `append_nosync`
    /// records are buffered, delegated to [`WalEngine::flush`].
    pub fn flush_wal(&mut self) -> io::Result<()> {
        if !self.pending_batch_bytes.is_empty() {
            let _ = self.flush_pending_group_commit()?;
            return Ok(());
        }
        if self.engine.unflushed_count() > 0 {
            let mut sink = FileWalSink {
                wal_file: &mut self.wal_file,
                pending_batch_bytes: &mut self.pending_batch_bytes,
                pending_batch_records: &mut self.pending_batch_records,
                pending_batch_since: &mut self.pending_batch_since,
                seq_offset: self.seq_offset,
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
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            seq_offset: self.seq_offset,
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

    // ------------------------------------------------------------------------------------------ //
    // DiskStateStore cold-state spillover, hot-set eviction & streaming sync (`[S2-EXIST-2]`)
    // ------------------------------------------------------------------------------------------ //

    /// Streams hot accounts, shielded-pool notes, and spent nullifiers in bounded `<= 512 KiB`
    /// batches into the attached [`DiskStateStore`] (`[S2-EXIST-2]`).
    pub fn flush_cold_state_to_disk(&mut self) -> io::Result<ColdSpillReport> {
        let store = self.disk_state.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "DiskStateStore is not attached to PersistentLedger",
            )
        })?;
        let state = self.engine.state();
        let mut report = ColdSpillReport::default();
        let mut batch: Vec<BatchOp> = Vec::new();
        let mut batch_bytes = 0usize;

        let flush_batch = |batch: &mut Vec<BatchOp>,
                           batch_bytes: &mut usize,
                           report: &mut ColdSpillReport|
         -> io::Result<()> {
            if batch.is_empty() {
                return Ok(());
            }
            let ops = std::mem::take(batch);
            store.try_put_batch(&ops)?;
            *batch_bytes = 0;
            report.batches_committed = report.batches_committed.saturating_add(1);
            Ok(())
        };

        for (&addr, stored) in &state.accounts {
            let k = cold_account_key(&addr).to_vec();
            let v = encode_cold_account(addr, stored);
            batch_bytes = batch_bytes.saturating_add(k.len() + v.len());
            batch.push(BatchOp::Put(k, v));
            report.accounts_written = report.accounts_written.saturating_add(1);
            if batch_bytes >= COLD_SPILL_BATCH_TARGET_BYTES {
                flush_batch(&mut batch, &mut batch_bytes, &mut report)?;
            }
        }

        let base_note_idx = state.pq_pool_notes_window_start;
        for (offset, note) in state.pq_pool_notes.iter().enumerate() {
            let global_idx = base_note_idx.saturating_add(offset as u64);
            let k = cold_pq_note_key(global_idx).to_vec();
            let v = note.clone();
            batch_bytes = batch_bytes.saturating_add(k.len() + v.len());
            batch.push(BatchOp::Put(k, v));
            report.pq_notes_written = report.pq_notes_written.saturating_add(1);
            if batch_bytes >= COLD_SPILL_BATCH_TARGET_BYTES {
                flush_batch(&mut batch, &mut batch_bytes, &mut report)?;
            }
        }

        for nf in &state.spent_nullifiers {
            let k = cold_nullifier_key(nf).to_vec();
            batch_bytes = batch_bytes.saturating_add(k.len());
            batch.push(BatchOp::Put(k, Vec::new()));
            report.nullifiers_written = report.nullifiers_written.saturating_add(1);
            if batch_bytes >= COLD_SPILL_BATCH_TARGET_BYTES {
                flush_batch(&mut batch, &mut batch_bytes, &mut report)?;
            }
        }

        flush_batch(&mut batch, &mut batch_bytes, &mut report)?;
        Ok(report)
    }

    /// Durably spills the coldest non-pinned accounts into the attached [`DiskStateStore`] and
    /// evicts them from hot `LedgerState::accounts` RAM until at most `max_hot_accounts` (plus any
    /// `pinned` addresses) remain in RAM (`[S2-EXIST-2]`).
    ///
    /// Preserves `state_merkle_root()` and `accounts_total_bits` bit-for-bit because `state_tree`
    /// and incremental balance totals remain exact. Call [`Self::promote_cold_account`] before
    /// executing a state mutation against a cold address.
    pub fn evict_cold_accounts_keeping_hot(
        &mut self,
        max_hot_accounts: usize,
        pinned: &BTreeSet<Address>,
    ) -> io::Result<usize> {
        let store = self
            .disk_state
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DiskStateStore is not attached to PersistentLedger",
                )
            })?
            .clone();
        let current_len = self.engine.state().accounts.len();
        if current_len <= max_hot_accounts {
            return Ok(0);
        }
        let target_evict = current_len.saturating_sub(max_hot_accounts);
        let mut candidates: Vec<(u64, u64, Address)> = self
            .engine
            .state()
            .accounts
            .iter()
            .filter(|(addr, _)| !pinned.contains(*addr))
            .map(|(&addr, acct)| (acct.state.current_day, acct.state.nonce, addr))
            .collect();
        if candidates.is_empty() {
            return Ok(0);
        }
        candidates.sort_unstable();
        candidates.truncate(target_evict);

        let mut batch: Vec<BatchOp> = Vec::new();
        let mut batch_bytes = 0usize;
        let mut evicted_addrs: Vec<Address> = Vec::with_capacity(candidates.len());
        for (_, _, addr) in candidates {
            if let Some(stored) = self.engine.state().accounts.get(&addr) {
                let k = cold_account_key(&addr).to_vec();
                let v = encode_cold_account(addr, stored);
                batch_bytes = batch_bytes.saturating_add(k.len() + v.len());
                batch.push(BatchOp::Put(k, v));
                evicted_addrs.push(addr);
                if batch_bytes >= COLD_SPILL_BATCH_TARGET_BYTES {
                    let ops = std::mem::take(&mut batch);
                    store.try_put_batch(&ops)?;
                    batch_bytes = 0;
                }
            }
        }
        if !batch.is_empty() {
            store.try_put_batch(&batch)?;
        }

        // Only remove from hot RAM AFTER every evicted account is durably persisted in `DiskStateStore`.
        let accounts = &mut self.engine.state_mut().accounts;
        let mut evicted = 0usize;
        for addr in evicted_addrs {
            if accounts.remove(&addr).is_some() {
                evicted += 1;
            }
        }
        if evicted > 0 {
            self.has_cold_evicted_accounts = true;
        }
        Ok(evicted)
    }

    /// Reads `address` from hot RAM if resident, falling back to `O(log B)` V2 SSTable lookup in
    /// the attached [`DiskStateStore`] (`[S2-EXIST-2]`).
    pub fn load_account_cold_or_hot(&self, address: &Address) -> io::Result<Option<StoredAccount>> {
        if let Some(hot) = self.engine.state().accounts.get(address) {
            return Ok(Some(hot.clone()));
        }
        let Some(store) = self.disk_state.as_ref() else {
            return Ok(None);
        };
        let key = cold_account_key(address);
        let Some(raw) = store.try_get(&key)? else {
            return Ok(None);
        };
        let (decoded_addr, stored) = decode_cold_account(&raw)?;
        if decoded_addr != *address {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cold account address mismatch in DiskStateStore",
            ));
        }
        Ok(Some(stored))
    }

    /// Promotes a cold-evicted account from [`DiskStateStore`] back into hot `LedgerState::accounts`
    /// RAM so subsequent mutations see it with zero change to `accounts_total_bits` or
    /// `state_merkle_root()`. Returns `Ok(true)` if promoted from disk, `Ok(false)` if already hot
    /// or nonexistent.
    pub fn promote_cold_account(&mut self, address: &Address) -> io::Result<bool> {
        if self.engine.state().accounts.contains_key(address) {
            return Ok(false);
        }
        let Some(stored) = self.load_account_cold_or_hot(address)? else {
            return Ok(false);
        };
        self.engine.state_mut().accounts.insert(*address, stored);
        Ok(true)
    }

    /// Convenience batch variant of [`Self::promote_cold_account`], returning the count of
    /// addresses promoted from disk.
    pub fn promote_cold_accounts(&mut self, addresses: &[Address]) -> io::Result<usize> {
        let mut promoted = 0usize;
        for addr in addresses {
            if self.promote_cold_account(addr)? {
                promoted += 1;
            }
        }
        Ok(promoted)
    }

    /// Reads shielded-pool note `global_index` from hot RAM if inside the retained window,
    /// otherwise falls back to the attached [`DiskStateStore`] (`[S2-EXIST-2]`).
    pub fn load_pq_pool_note_cold_or_hot(&self, global_index: u64) -> io::Result<Option<Vec<u8>>> {
        let state = self.engine.state();
        if let Some(rel) = global_index.checked_sub(state.pq_pool_notes_window_start)
            && let Some(hot) = state.pq_pool_notes.get(rel as usize)
        {
            return Ok(Some(hot.clone()));
        }
        let Some(store) = self.disk_state.as_ref() else {
            return Ok(None);
        };
        let key = cold_pq_note_key(global_index);
        store.try_get(&key)
    }

    /// Streams a bounded sorted key-value page directly from the attached [`DiskStateStore`] in
    /// `O(limit)` RAM (`[S2-EXIST-2]`).
    pub fn snapshot_range_stream(
        &self,
        start_key: Option<&[u8]>,
        end_key_exclusive: Option<&[u8]>,
        limit: usize,
    ) -> io::Result<DiskRangePage> {
        let store = self.disk_state.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "DiskStateStore is not attached to PersistentLedger",
            )
        })?;
        store.scan_range_stream(start_key, end_key_exclusive, limit)
    }

    /// Streams verified state-sync `(key, value)` records straight into a staged V2 SSTable inside
    /// the attached [`DiskStateStore`] in `O(1)` RAM (`[S2-EXIST-2]`).
    pub fn stage_verified_sync_records<I, K, V>(
        &self,
        staging_id: u64,
        sorted_records: I,
    ) -> io::Result<Option<StagedSstInfo>>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<[u8]>,
        V: AsRef<[u8]>,
    {
        let store = self.disk_state.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "DiskStateStore is not attached to PersistentLedger",
            )
        })?;
        store.write_verified_sync_chunk_to_staging_sst(
            staging_id,
            sorted_records
                .into_iter()
                .map(|(k, v)| (k.as_ref().to_vec(), v.as_ref().to_vec())),
        )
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
