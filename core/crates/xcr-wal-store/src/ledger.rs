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
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{fs, io};

use xcr_primitives::{Address, DigestWidth, StateCommitment};
use xcr_state::LedgerState;
use xcr_state::account_spending::{DailyLimitExceeded, FreeTransferOffSealDay, SealClock};
use xcr_state::archival::ArchiveRecord;
use xcr_state::disk_formats::{
    DiskFormatError, WAL_FRAME_CHECKSUM_LEN, WAL_FRAME_HEADER_LEN, WAL_PENDING_V2_MAGIC,
    decode_pending_wal_group_v2, encode_pending_wal_group_v2,
};
use xcr_state::store::BatchOp;
use xcr_state::wal_engine::{WalByteSink, WalEngine, WalEngineError};
use xcr_state::wal_header::record_checksum_16;
use xcr_state::wal_record::{TAG_ARCHIVE_ROOT_ONLY, TAG_UPSERT_ACCOUNT, TAG_UPSERT_PQ_POOL};

pub use xcr_state::wal_engine::{WalSpendGuard, refuse_unknown_accounts_in};

use crate::disk_state_store::{DiskRangePage, DiskStateStore, DiskStateStoreConfig, StagedSstInfo};
use crate::pool_merkle_index::{self, EraPoolWitness, POOL_MERKLE_DEPTH};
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
        let orig_seq = u64::from_le_bytes([
            hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
        ]);
        let payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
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

/// Side-effect metadata captured directly from encoded `XCRWAL02` frames written to a WAL sink
/// (`RB2-E1`):
/// - Archived account addresses from `WalRecord::ArchiveRootOnly` / `WalRecord::Archive` so
///   [`DiskStateStore`] tombstones every archived account committed through `with_engine_and_sink`,
///   `with_engine_and_buffered_sink`, `commit_stage`, or `commit_group`.
/// - Shielded-pool note commitments from `WalRecord::UpsertPqPool` so even `> 4,096` notes
///   committed inside a single driver closure or group are persisted to `.pool_notes.e<era>`.
#[derive(Default)]
struct SinkSideEffectCapture {
    capture_archived: bool,
    capture_pool_notes: bool,
    archived_addrs: Vec<Address>,
    pool_notes: Vec<(xcr_primitives::Hash32, Vec<[u8; 32]>)>,
}

impl SinkSideEffectCapture {
    fn new(capture_archived: bool, capture_pool_notes: bool) -> Self {
        Self {
            capture_archived,
            capture_pool_notes,
            archived_addrs: Vec::new(),
            pool_notes: Vec::new(),
        }
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.capture_archived || self.capture_pool_notes
    }
}

/// Scans packed `XCRWAL02` frames in `bytes` in `O(frames)` time, decoding ONLY archival
/// (`TAG_ARCHIVE` / `TAG_ARCHIVE_ROOT_ONLY`) or shielded-pool (`TAG_UPSERT_PQ_POOL`) frames when
/// requested (`RB2-E1`). Zero allocations and zero decoding on all other record tags.
fn scan_encoded_wal_frames_for_side_effects(
    bytes: &[u8],
    capture: &mut SinkSideEffectCapture,
) -> io::Result<()> {
    if !capture.is_active() || bytes.is_empty() {
        return Ok(());
    }
    let mut pos = 0usize;
    while pos < bytes.len() {
        let hdr_end = pos.checked_add(WAL_FRAME_HEADER_LEN).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "WAL frame header overflow")
        })?;
        let hdr = bytes.get(pos..hdr_end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated WAL frame header")
        })?;
        let payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let tag = hdr[12];
        let payload_end = hdr_end
            .checked_add(payload_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WAL payload overflow"))?;
        let frame_end = payload_end
            .checked_add(WAL_FRAME_CHECKSUM_LEN)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WAL checksum overflow"))?;
        if frame_end > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated WAL frame body",
            ));
        }
        if capture.capture_archived
            && (tag == xcr_state::archival::TAG_ARCHIVE || tag == TAG_ARCHIVE_ROOT_ONLY)
        {
            if let Some(rec) = WalRecord::decode(tag, &bytes[hdr_end..payload_end]) {
                collect_archived_account_addresses(&rec, &mut capture.archived_addrs);
            }
        } else if capture.capture_pool_notes
            && tag == TAG_UPSERT_PQ_POOL
            && let Some(WalRecord::UpsertPqPool { tx_id, notes, .. }) =
                WalRecord::decode(tag, &bytes[hdr_end..payload_end])
            && !notes.is_empty()
        {
            let mut cms = Vec::with_capacity(notes.len());
            for note in notes {
                if let Some(cm_slice) = note.get(..32) {
                    let mut cm = [0u8; 32];
                    cm.copy_from_slice(cm_slice);
                    cms.push(cm);
                }
            }
            if !cms.is_empty() {
                capture.pool_notes.push((tx_id, cms));
            }
        }
        pos = frame_end;
    }
    Ok(())
}

/// Thin OS `File` + `sync_data` durability adapter implementing [`WalByteSink`].
/// Automatically rebases frame sequence numbers after streaming replay/compaction and drains any
/// buffered group-commit frames ahead of the new frames so on-disk sequence numbers remain
/// strictly contiguous.
pub struct PersistentWalSink<'a> {
    wal_file: &'a mut Option<File>,
    pending_batch_bytes: &'a mut Vec<u8>,
    pending_batch_records: &'a mut usize,
    pending_batch_since: &'a mut Option<Instant>,
    unflushed_since: &'a mut Option<Instant>,
    seq_offset: i128,
    capture: Option<SinkSideEffectCapture>,
}

type FileWalSink<'a> = PersistentWalSink<'a>;

impl WalByteSink for PersistentWalSink<'_> {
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
        if let Some(cap) = self.capture.as_mut() {
            scan_encoded_wal_frames_for_side_effects(&rebased, cap)?;
        }
        if !self.pending_batch_bytes.is_empty() {
            self.pending_batch_bytes.clear();
            *self.pending_batch_records = 0;
            *self.pending_batch_since = None;
        }
        if sync_now {
            *self.unflushed_since = None;
        } else if self.unflushed_since.is_none() {
            *self.unflushed_since = Some(Instant::now());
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
        *self.unflushed_since = None;
        Ok(())
    }
}

/// Group-commit aware [`WalByteSink`] for batched Sans-I/O drivers
/// (`with_engine_and_buffered_sink`, `RB1-M1`): ALWAYS appends encoded frames into
/// `pending_batch_bytes` (zero syscalls / zero per-tx `fsync`, even when a protocol driver like
/// `apply_certified_fast_pay_into_wal` passes `sync_now = true`), deferring the single batched
/// `write_all` + `sync_data()` to [`Self::sync_durably`] /
/// [`PersistentLedger::flush_pending_group_commit`].
///
/// Only callers whose client finality replies wait for `flush_pending_group_commit()` (such as
/// FastPay finality with `pending_durable_receipts`) should use this sink; synchronous
/// write-before-sign paths MUST use [`PersistentWalSink`] via
/// [`PersistentLedger::with_engine_and_sink`].
pub struct BufferedGroupCommitSink<'a> {
    wal_file: &'a mut Option<File>,
    pending_batch_bytes: &'a mut Vec<u8>,
    pending_batch_records: &'a mut usize,
    pending_batch_since: &'a mut Option<Instant>,
    unflushed_since: &'a mut Option<Instant>,
    seq_offset: i128,
    capture: Option<SinkSideEffectCapture>,
}

impl WalByteSink for BufferedGroupCommitSink<'_> {
    type Error = io::Error;

    fn append_bytes(&mut self, bytes: &[u8], _sync_now: bool) -> io::Result<()> {
        let rebased = rebase_wal_frames(bytes, self.seq_offset)?;
        let frame_count = count_encoded_wal_frames(&rebased)?;
        if let Some(cap) = self.capture.as_mut() {
            scan_encoded_wal_frames_for_side_effects(&rebased, cap)?;
        }
        self.pending_batch_bytes.extend_from_slice(&rebased);
        *self.pending_batch_records = self.pending_batch_records.saturating_add(frame_count);
        let now = Instant::now();
        if self.pending_batch_since.is_none() {
            *self.pending_batch_since = Some(now);
        }
        if self.unflushed_since.is_none() {
            *self.unflushed_since = Some(now);
        }
        Ok(())
    }

    fn sync_durably(&mut self) -> io::Result<()> {
        let mut direct = PersistentWalSink {
            wal_file: self.wal_file,
            pending_batch_bytes: self.pending_batch_bytes,
            pending_batch_records: self.pending_batch_records,
            pending_batch_since: self.pending_batch_since,
            unflushed_since: self.unflushed_since,
            seq_offset: self.seq_offset,
            capture: None,
        };
        direct.sync_durably()
    }
}

/// Counts how many complete `XCRWAL02` frames are packed in `bytes` (used by
/// [`BufferedGroupCommitSink`] to keep `pending_batch_records` exact).
fn count_encoded_wal_frames(bytes: &[u8]) -> io::Result<usize> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < bytes.len() {
        let hdr_end = pos.checked_add(WAL_FRAME_HEADER_LEN).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "WAL frame header overflow")
        })?;
        let hdr = bytes.get(pos..hdr_end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated buffered WAL frame")
        })?;
        let payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let frame_end = hdr_end
            .checked_add(payload_len)
            .and_then(|v| v.checked_add(WAL_FRAME_CHECKSUM_LEN))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "WAL frame length overflow")
            })?;
        if frame_end > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated buffered WAL frame body",
            ));
        }
        pos = frame_end;
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// Zero-syscall in-memory buffer sink for high-throughput batched WAL group-commit
/// (`[S2-EXIST-4]`, `[S3-05]`). Frames are accumulated and flushed in a single `write_all` +
/// `sync_data()` by [`PersistentLedger::flush_pending_group_commit`].
struct BufferedGroupWalSink<'a> {
    pending_batch_bytes: &'a mut Vec<u8>,
    pending_batch_records: &'a mut usize,
    pending_batch_since: &'a mut Option<Instant>,
    unflushed_since: &'a mut Option<Instant>,
    seq_offset: i128,
    record_count_in_call: usize,
    capture: Option<SinkSideEffectCapture>,
}

impl WalByteSink for BufferedGroupWalSink<'_> {
    type Error = io::Error;

    fn append_bytes(&mut self, bytes: &[u8], _sync_now: bool) -> io::Result<()> {
        let rebased = rebase_wal_frames(bytes, self.seq_offset)?;
        if let Some(cap) = self.capture.as_mut() {
            scan_encoded_wal_frames_for_side_effects(&rebased, cap)?;
        }
        self.pending_batch_bytes.extend_from_slice(&rebased);
        *self.pending_batch_records = self
            .pending_batch_records
            .saturating_add(self.record_count_in_call);
        let now = Instant::now();
        if self.pending_batch_since.is_none() {
            *self.pending_batch_since = Some(now);
        }
        if self.unflushed_since.is_none() {
            *self.unflushed_since = Some(now);
        }
        Ok(())
    }

    fn sync_durably(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Collects every [`Address`] whose entry in `LedgerState::accounts` may be read, mutated,
/// upserted, rewarded, rotated, archived, or revived by `record` (`C-C01`).
fn collect_record_account_addresses(record: &WalRecord, out: &mut Vec<Address>) {
    for &(addr, _) in record.account_updates() {
        out.push(addr);
    }
    match record {
        WalRecord::UpsertAccount { address, .. }
        | WalRecord::PublishKeyBundle { address, .. }
        | WalRecord::SetKeyRecord { address, .. } => out.push(*address),
        WalRecord::RecordFastFinality { sender, .. } => {
            if *sender != Address::from_bytes([0u8; 32]) {
                out.push(*sender);
            }
        }
        WalRecord::ClaimStealthUtxo {
            claimant_account, ..
        } => out.push(*claimant_account),
        WalRecord::SettleCheck {
            auto_onboard_account: Some((addr, _, _)),
            ..
        }
        | WalRecord::UpsertHeldFundsOrBurn {
            auto_onboard_account: Some((addr, _, _)),
            ..
        }
        | WalRecord::UpsertOfflineAllowance {
            auto_onboard_account: Some((addr, _, _)),
            ..
        } => out.push(*addr),
        WalRecord::Archive(ArchiveRecord::Archive { addresses, .. })
        | WalRecord::ArchiveRootOnly { addresses, .. } => out.extend_from_slice(addresses),
        WalRecord::Archive(ArchiveRecord::Revive { leaf, .. })
        | WalRecord::ReviveRootOnly { leaf, .. } => out.push(leaf.address),
        WalRecord::UpsertVault { owner, .. }
        | WalRecord::UpsertVaultState { owner, .. }
        | WalRecord::UpsertLegacyState { owner, .. }
        | WalRecord::UpsertEstateEscrow { owner, .. }
        | WalRecord::UpsertAgentQuotaPolicy { owner, .. }
        | WalRecord::RecordAgentQuotaSpend { owner, .. } => out.push(*owner),
        _ => {}
    }
}

/// Collects every [`Address`] removed from hot `LedgerState::accounts` by an archival record so
/// [`DiskStateStore`] can tombstone any cold copy and prevent resurrection (`C-C01`).
fn collect_archived_account_addresses(record: &WalRecord, out: &mut Vec<Address>) {
    match record {
        WalRecord::Archive(ArchiveRecord::Archive { addresses, .. })
        | WalRecord::ArchiveRootOnly { addresses, .. } => out.extend_from_slice(addresses),
        _ => {}
    }
}

/// Captures `(era, local_pos, commitment_32)` for every shielded-pool note introduced by
/// `records` BEFORE `validate_and_append_batch` slides the `4,096`-note hot RAM window (`CR-16`).
fn collect_pool_note_commitments_from_records(
    state: &LedgerState,
    records: &[WalRecord],
) -> Vec<(u32, u64, [u8; 32])> {
    let mut out = Vec::new();
    let mut next_global = state.pq_pool_total_notes;
    let mut seen_tx_ids: BTreeSet<xcr_primitives::Hash32> = BTreeSet::new();
    for rec in records {
        if let WalRecord::UpsertPqPool { tx_id, notes, .. } = rec {
            if state.spent_nullifiers.contains(tx_id) || !seen_tx_ids.insert(*tx_id) {
                continue;
            }
            for note in notes {
                if let Some(cm_slice) = note.get(..32) {
                    let mut cm = [0u8; 32];
                    cm.copy_from_slice(cm_slice);
                    let era = (next_global >> POOL_MERKLE_DEPTH) as u32;
                    let local_pos = next_global & 0xFFFF_FFFF;
                    out.push((era, local_pos, cm));
                }
                next_global = next_global.saturating_add(1);
            }
        }
    }
    out
}

/// Persists contiguous hot-window shielded-pool note commitments in
/// `[already_indexed_total.max(window_start) .. pq_pool_total_notes)` into
/// `<wal_path>.pool_notes.e<era>` (`CR-16`).
pub(crate) fn persist_pool_notes_from_state(
    wal_path: &Path,
    state: &LedgerState,
    already_indexed_total: u64,
) -> io::Result<()> {
    let total = state.pq_pool_total_notes;
    let window_start = state.pq_pool_notes_window_start;
    let window_end = window_start.saturating_add(state.pq_pool_notes.len() as u64);
    let end = total.min(window_end);
    let mut cursor = already_indexed_total.max(window_start);
    if cursor >= end {
        return Ok(());
    }
    while cursor < end {
        let era = (cursor >> POOL_MERKLE_DEPTH) as u32;
        let start_local = cursor & 0xFFFF_FFFF;
        let mut run: Vec<[u8; 32]> = Vec::new();
        while cursor < end && ((cursor >> POOL_MERKLE_DEPTH) as u32) == era {
            let rel = (cursor - window_start) as usize;
            let Some(note) = state.pq_pool_notes.get(rel) else {
                break;
            };
            let Some(cm_slice) = note.get(..32) else {
                break;
            };
            let mut cm = [0u8; 32];
            cm.copy_from_slice(cm_slice);
            run.push(cm);
            cursor = cursor.saturating_add(1);
        }
        if !run.is_empty() {
            pool_merkle_index::append_note_commitments(wal_path, era, start_local, &run)?;
        } else {
            break;
        }
    }
    Ok(())
}

/// Companion exclusive OS lock file `<wal_path>.lock` (`13 H-02`).
pub fn wal_lock_path(wal_path: &Path) -> PathBuf {
    let mut name = wal_path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// Opens (or creates) `lock_path` without following symlinks and acquires a non-blocking
/// exclusive OS file lock (`13 H-02`). Returns `io::ErrorKind::WouldBlock` when another live
/// writer or maintenance tool already holds the lock.
pub(crate) fn open_and_lock_exclusively(lock_path: &Path) -> io::Result<File> {
    match xcr_durable_fs::is_symlink_or_reparse(lock_path) {
        Ok(true) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to acquire WAL lock on symbolic link or reparse point {}",
                    lock_path.display()
                ),
            ));
        }
        Ok(false) => {
            let meta = fs::symlink_metadata(lock_path)?;
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to acquire WAL lock on non-regular path {}",
                        lock_path.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let mut flags = 0i32;
        if let Some(nofollow) = xcr_secrets::owner_only::unix_o_nofollow() {
            flags |= nofollow;
        }
        if let Some(nonblock) = xcr_secrets::owner_only::unix_o_nonblock() {
            flags |= nonblock;
        }
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        xcr_durable_fs::open_options_nofollow(&mut opts);
    }
    let lock_file = opts.open(lock_path)?;
    let opened = lock_file.metadata()?;
    if !opened.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "WAL lock path {} is not a regular file",
                lock_path.display()
            ),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (opened.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "WAL lock path {} is a Windows reparse point",
                    lock_path.display()
                ),
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let seen = fs::symlink_metadata(lock_path)?;
        if seen.file_type().is_symlink() || (opened.dev(), opened.ino()) != (seen.dev(), seen.ino())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "WAL lock path {} changed or became a symlink while opening",
                    lock_path.display()
                ),
            ));
        }
    }
    match lock_file.try_lock() {
        Ok(()) => Ok(lock_file),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "lock {} is already held by another open writer or maintenance tool",
                lock_path.display()
            ),
        )),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// Acquires a non-blocking exclusive OS file lock on [`wal_lock_path`] using safe stdlib
/// `File::try_lock()` (`13 H-02`). Returns `io::ErrorKind::WouldBlock` if another process already
/// holds the lock.
pub(crate) fn acquire_wal_lock(wal_path: &Path) -> io::Result<File> {
    if let Some(parent) = wal_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let lock_path = wal_lock_path(wal_path);
    open_and_lock_exclusively(&lock_path)
}

/// Deterministic crash-recovery backup sidecar `<wal_path>.bak` used ONLY if direct atomic
/// overwrite-rename fails on Windows (`13 H-06`), ensuring `open()` never sees a missing WAL and
/// boots an empty Genesis log after a mid-swap crash.
pub(crate) fn wal_backup_path(wal_path: &Path) -> PathBuf {
    let mut name = wal_path.as_os_str().to_owned();
    name.push(".bak");
    PathBuf::from(name)
}

/// Restores `<wal_path>.bak` -> `wal_path` if a Windows mid-swap crash left `wal_path` absent or
/// zero-length while `<wal_path>.bak` holds a complete WAL; cleans up any leftover `.bak` once
/// `wal_path` is intact (`13 H-06`).
pub(crate) fn recover_wal_backup_if_missing(wal_path: &Path) -> io::Result<()> {
    let bak = wal_backup_path(wal_path);
    let _ = xcr_durable_fs::recover_backup_if_missing(wal_path, &bak, WAL_MAGIC.len() as u64)?;
    Ok(())
}

/// Crash-safe multi-frame group commit sink: persists an authenticated V2 `<wal>.pending` durably
/// before writing the group bytes to the WAL, durably unlinks + directory-syncs `.pending` on
/// failure so rolled-back groups can never resurrect on reboot (`13 H-04`), and removes
/// `<wal>.pending` once `sync_data()` completes.
struct GroupPendingWalSink<'a> {
    wal_path: &'a Path,
    wal_file: &'a mut Option<File>,
    seq_offset: i128,
    capture: Option<SinkSideEffectCapture>,
}

impl WalByteSink for GroupPendingWalSink<'_> {
    type Error = io::Error;

    fn append_bytes(&mut self, frames: &[u8], _sync_now: bool) -> io::Result<()> {
        let rebased = rebase_wal_frames(frames, self.seq_offset)?;
        let (len_before, pre_tail_len, pre_tail) = {
            let file = self
                .wal_file
                .as_mut()
                .ok_or_else(|| io::Error::other("WAL file handle is closed"))?;
            let len_before = file.metadata()?.len();
            let tail_len = if len_before >= WAL_FRAME_CHECKSUM_LEN as u64 {
                WAL_FRAME_CHECKSUM_LEN
            } else {
                len_before as usize
            };
            let mut tail = [0u8; WAL_FRAME_CHECKSUM_LEN];
            if tail_len > 0 {
                file.seek(SeekFrom::Start(len_before - tail_len as u64))?;
                file.read_exact(&mut tail[..tail_len])?;
                file.seek(SeekFrom::End(0))?;
            }
            (len_before, tail_len as u8, tail)
        };
        let pending = group_pending_path(self.wal_path);
        let staged = encode_pending_wal_group_v2(
            len_before,
            &pre_tail[..usize::from(pre_tail_len)],
            &rebased,
        )
        .map_err(|err| match err {
            DiskFormatError::InvalidInput(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
            DiskFormatError::InvalidData(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
        })?;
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
                let _ = file.set_len(len_before).and_then(|()| file.sync_data());
                let _ = file.seek(SeekFrom::End(0));
            }
            // `13 H-04`: Durably unlink `.pending` AND sync parent directory so a rolled-back
            // group cannot resurrect on reboot. If cleanup itself fails, fail closed loudly.
            let unlink_res = match fs::remove_file(&pending) {
                Ok(()) => Ok(()),
                Err(rm_err) if rm_err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(rm_err) => Err(rm_err),
            }
            .and_then(|()| xcr_durable_fs::sync_parent_dir(self.wal_path));
            if let Err(cleanup_err) = unlink_res {
                return Err(io::Error::other(format!(
                    "WAL group commit failed ({e}) and failed to durably remove .pending sidecar ({cleanup_err})"
                )));
            }
            return Err(e);
        }
        if let Some(cap) = self.capture.as_mut() {
            scan_encoded_wal_frames_for_side_effects(&rebased, cap)?;
        }
        let _ = fs::remove_file(&pending);
        let _ = xcr_durable_fs::sync_parent_dir(self.wal_path);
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

#[inline]
fn is_unrecoverable_parity_io_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::InvalidData && err.to_string().contains("exceeds 2")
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
        WalEngineError::ApplyRefused => io::Error::new(
            io::ErrorKind::InvalidData,
            "WAL record refused during in-memory state application",
        ),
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
        WalEngineError::SequenceOverflow => io::Error::other(err.to_string()),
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
    /// Exclusive OS kernel lock handle on `<wal_path>.lock` held for the lifetime of this ledger
    /// (`13 H-02`), preventing concurrent processes or `repair-wal`/`compact-wal` from corrupting
    /// the live WAL.
    pub(crate) wal_lock: Option<File>,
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
    /// Explicit safety guard controlling whether [`Self::evict_cold_accounts_keeping_hot`] may
    /// evict accounts out of hot `LedgerState::accounts` (`C-C01`, `RB1-CRIT-04`). Defaults to
    /// `false` everywhere (including [`Self::open_with_disk_state`] and
    /// [`Self::attach_disk_state`]) until explicitly opted in via
    /// [`Self::set_cold_eviction_enabled`].
    pub(crate) cold_eviction_enabled: bool,
    /// True once [`Self::evict_cold_accounts_keeping_hot`] has evicted at least one account from
    /// hot RAM into `disk_state`, signaling checkpoint/snapshot streamers to merge cold accounts.
    pub(crate) has_cold_evicted_accounts: bool,
    /// Archived addresses pending cold-store deletion once the active stage commits (`C-C01`).
    pub(crate) pending_staged_cold_tombstones: Vec<Address>,
    /// Archived addresses pending cold-store deletion once the active group commits (`C-C01`).
    pub(crate) pending_group_cold_tombstones: Vec<Address>,
    /// Archived addresses whose post-sink cold-store tombstone write failed inside a generic-error
    /// `with_engine_and_sink` closure and MUST be retried before compaction (`RB2-E1`).
    pub(crate) pending_retry_cold_tombstones: Vec<Address>,
    /// Accumulated encoded `XCRWAL02` frames awaiting batched group-commit flush (`[S2-EXIST-4]`).
    pub(crate) pending_batch_bytes: Vec<u8>,
    /// Number of WAL records buffered inside `pending_batch_bytes`.
    pub(crate) pending_batch_records: usize,
    /// Timestamp when the oldest buffered frame entered `pending_batch_bytes`.
    pub(crate) pending_batch_since: Option<Instant>,
    /// Timestamp when the oldest unflushed frame (`append_nosync` or buffered group-commit)
    /// became pending for `sync_data()`.
    pub(crate) unflushed_since: Option<Instant>,
    /// Serializes lazy/eager updates and reads on the persistent shielded-pool Merkle index files
    /// (`<wal_path>.pool_notes.e<era>` and `<wal_path>.pool_mmr.e<era>`, `CR-16`).
    pub(crate) pool_merkle_lock: Arc<Mutex<()>>,
    /// Highest `pq_pool_total_notes` count already synced to `<wal_path>.pool_notes.e<era>`.
    pub(crate) pool_merkle_indexed_total: u64,
    /// `true` for live ledgers (`open()`), `false` for transient staging verification handles
    /// (`open_internal(..., acquire_lock = false)`) so temp files never leave sidecar files.
    pub(crate) pool_merkle_enabled: bool,
    /// Pre-captured `(era, local_pos, cm)` entries for oversized single batches adding more than
    /// `MAX_HOT_POOL_NOTE_CIPHERTEXTS` notes inside a stage/group/batch before eviction.
    pub(crate) pending_staged_pool_notes: Vec<(u32, u64, [u8; 32])>,
    pub(crate) pending_group_pool_notes: Vec<(u32, u64, [u8; 32])>,
    /// `pq_pool_total_notes` snapshot when the open stage began (for post-stage frame capture).
    pub(crate) stage_pool_total_before: u64,
    /// `pq_pool_total_notes` snapshot when the open group began (for post-group frame capture).
    pub(crate) group_pool_total_before: u64,
}

impl std::ops::Deref for PersistentLedger {
    type Target = LedgerState;

    #[inline]
    fn deref(&self) -> &LedgerState {
        self.engine.state()
    }
}

impl Drop for PersistentLedger {
    fn drop(&mut self) {
        if self.wal_file.is_some()
            && !self.engine.has_open_stage()
            && !self.engine.has_open_group()
            && (!self.pending_batch_bytes.is_empty() || self.engine.unflushed_count() > 0)
        {
            // Best-effort flush on drop so buffered `append_nosync` / group-commit frames are
            // persisted if a caller drops the ledger during graceful shutdown or unwinding.
            let _ = self.flush_wal();
        }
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
    /// Merkle-range state sync (`[S2-EXIST-2]`, `RB1-CRIT-04`).
    ///
    /// Reconciles and purges any stale `b"acct:*"` keys in `DiskStateStore` not present in the
    /// authoritative replayed WAL (preventing resurrection of archived or pre-sync cold accounts
    /// after a crash between WAL swap/commit and disk purge). Keeps `cold_eviction_enabled = false`
    /// by default until explicitly enabled via [`Self::set_cold_eviction_enabled`].
    pub fn open_with_disk_state(
        wal_path: impl AsRef<Path>,
        disk_state_dir: impl AsRef<Path>,
        config: DiskStateStoreConfig,
    ) -> io::Result<Self> {
        let mut ledger = Self::open(wal_path)?;
        let store = Arc::new(DiskStateStore::open(disk_state_dir, config)?);
        ledger.disk_state = Some(store);
        ledger.cold_eviction_enabled = false;
        let _ = ledger.reconcile_disk_state_accounts()?;
        Ok(ledger)
    }

    /// Attaches an already-open [`DiskStateStore`] to this ledger (`[S2-EXIST-2]`, `RB1-CRIT-04`).
    /// Keeps `cold_eviction_enabled = false` by default; call
    /// [`Self::reconcile_disk_state_accounts`] before enabling eviction if `store` may contain
    /// pre-crash keys.
    #[inline]
    pub fn attach_disk_state(&mut self, store: Arc<DiskStateStore>) {
        self.disk_state = Some(store);
        self.cold_eviction_enabled = false;
    }

    /// Reconciles `b"acct:*"` entries in the attached [`DiskStateStore`] against the authoritative
    /// replayed WAL accounts currently resident in hot RAM, deleting any stale archived, reverted,
    /// malformed, or pre-sync keys in bounded paginated batches so they can NEVER resurrect after
    /// a crash between WAL commit/swap and disk purge (`RB1-CRIT-04`).
    ///
    /// Safe no-op (`Ok(0)`) if no [`DiskStateStore`] is attached or if cold accounts have already
    /// been evicted out of hot RAM in the current session.
    pub fn reconcile_disk_state_accounts(&self) -> io::Result<usize> {
        if self.has_cold_evicted_accounts {
            return Ok(0);
        }
        let Some(store) = self.disk_state.as_ref() else {
            return Ok(0);
        };
        let live_accounts = &self.engine.state().accounts;
        let mut cursor: Option<Vec<u8>> = Some(COLD_ACCOUNT_PREFIX.to_vec());
        let mut purged = 0usize;
        const PAGE_LIMIT: usize = 2048;
        loop {
            let page =
                store.scan_range_stream(cursor.as_deref(), Some(COLD_ACCOUNT_END), PAGE_LIMIT)?;
            let mut ops: Vec<BatchOp> = Vec::new();
            for (key, _val) in page.entries {
                let is_live = if key.len() == 37 && key.starts_with(COLD_ACCOUNT_PREFIX) {
                    let mut raw = [0u8; 32];
                    raw.copy_from_slice(&key[5..37]);
                    let addr = Address::from_bytes(raw);
                    live_accounts.contains_key(&addr)
                } else {
                    false
                };
                if !is_live {
                    ops.push(BatchOp::Delete(key));
                }
            }
            if !ops.is_empty() {
                purged = purged.saturating_add(ops.len());
                store.try_put_batch(&ops)?;
            }
            if !page.has_more {
                break;
            }
            cursor = page.next_start_key;
        }
        Ok(purged)
    }

    /// Returns whether cold-account eviction into [`DiskStateStore`] is currently enabled (`C-C01`).
    #[inline]
    pub fn cold_eviction_enabled(&self) -> bool {
        self.cold_eviction_enabled && self.disk_state.is_some()
    }

    /// Explicitly enables or disables cold-account eviction into [`DiskStateStore`] (`C-C01`).
    /// When disabled (or when no [`DiskStateStore`] is attached),
    /// [`Self::evict_cold_accounts_keeping_hot`] is a safe no-op returning `Ok(0)`.
    #[inline]
    pub fn set_cold_eviction_enabled(&mut self, enabled: bool) {
        self.cold_eviction_enabled = enabled;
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
    ///
    /// Acquires an exclusive non-blocking OS file lock (`<wal_path>.lock`, `13 H-02`) and streams
    /// both RAID-6 healing and `XCRWAL02` frame replay in bounded `64 KiB` chunks (`13 H-03`).
    pub fn open_with_legacy_supply_floor(
        wal_path: impl AsRef<Path>,
        legacy_supply_floor_bps: u16,
        legacy_supply_floor_from_epoch: u64,
    ) -> io::Result<Self> {
        Self::open_internal(
            wal_path.as_ref(),
            legacy_supply_floor_bps,
            legacy_supply_floor_from_epoch,
            true,
        )
    }

    /// Internal streaming open helper used by [`Self::open_with_legacy_supply_floor`] (with
    /// `acquire_lock = true`) and pre-swap staging verification (`acquire_lock = false`, avoiding
    /// leftover `.lock` sidecars next to temporary staging files).
    pub(crate) fn open_internal(
        wal_path: &Path,
        legacy_supply_floor_bps: u16,
        legacy_supply_floor_from_epoch: u64,
        acquire_lock: bool,
    ) -> io::Result<Self> {
        let wal_path = wal_path.to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        // `13 H-02`: Hold exclusive OS lock before touching or recovering the WAL file.
        let wal_lock = if acquire_lock {
            Some(acquire_wal_lock(&wal_path)?)
        } else {
            None
        };

        // `13 H-06`: Restore `<wal_path>.bak` if a Windows mid-swap crash left `wal_path` absent.
        recover_wal_backup_if_missing(&wal_path)?;

        let mut file = xcr_durable_fs::open_or_create_rw_nofollow(&wal_path)?;

        // A seal's records are one group. Finish or roll back a group a crash left half written
        // before any frame of it is replayed.
        if fs::symlink_metadata(group_pending_path(&wal_path)).is_ok() {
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
            if acquire_lock {
                pool_merkle_index::reconcile_for_wal(&wal_path, engine.state())?;
            }
            return Ok(Self {
                engine,
                wal_path,
                wal_file: Some(file),
                wal_lock,
                preflight_stopped: None,
                nested_stage_tainted: false,
                pruned_at_unix: 0,
                seq_offset: 0,
                disk_state: None,
                cold_eviction_enabled: false,
                has_cold_evicted_accounts: false,
                pending_staged_cold_tombstones: Vec::new(),
                pending_group_cold_tombstones: Vec::new(),
                pending_retry_cold_tombstones: Vec::new(),
                pending_batch_bytes: Vec::new(),
                pending_batch_records: 0,
                pending_batch_since: None,
                unflushed_since: None,
                pool_merkle_lock: Arc::new(Mutex::new(())),
                pool_merkle_indexed_total: 0,
                pool_merkle_enabled: acquire_lock,
                pending_staged_pool_notes: Vec::new(),
                pending_group_pool_notes: Vec::new(),
                stage_pool_total_before: 0,
                group_pool_total_before: 0,
            });
        }

        // `13 H-03`: Stream RAID-6 parity scrub/heal in bounded 64 KiB stripes without loading the
        // entire WAL + `.parity` + `.to_vec()` clone (`2.14x |WAL|`) into RAM. Close `file` first
        // so Windows permits atomic replacement if sectors are healed.
        drop(file);
        let mut parity_err: Option<io::Error> = None;
        match wal_raid6_ecc::verify_and_heal_wal_file(&wal_path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                // Defer surfacing parity errors until the streaming WAL walk finishes so a stale
                // or corrupt parity sidecar never blocks startup when the WAL itself verifies.
                parity_err = Some(e);
            }
            Err(e) => return Err(e),
        }

        let mut file = xcr_durable_fs::open_rw_nofollow(&wal_path)?;
        let file_len = file.metadata()?.len();
        let unrecoverable_parity = parity_err
            .as_ref()
            .is_some_and(is_unrecoverable_parity_io_err);

        let mut engine = WalEngine::new_empty_with_supply_floor(
            legacy_supply_floor_bps,
            legacy_supply_floor_from_epoch,
        );
        if acquire_lock {
            pool_merkle_index::remove_corrupt_note_headers_for_wal(&wal_path)?;
        }
        let mut replayed_records = 0u64;
        let mut replay_pool_indexed_total = 0u64;
        let mut awaiting_snapshot_pool_meta = false;
        let sync_replayed_pool_notes = |state: &LedgerState, indexed: &mut u64| -> io::Result<()> {
            if !acquire_lock || state.pq_pool_total_notes <= *indexed {
                return Ok(());
            }
            persist_pool_notes_from_state(&wal_path, state, *indexed)?;
            *indexed = state.pq_pool_total_notes;
            Ok(())
        };
        let walk_res = wal_damage::walk_wal(&file, file_len, |frame| {
            let Some(record) = WalRecord::decode(frame.tag, frame.payload) else {
                return Err(undecodable_wal_frame(
                    &wal_path,
                    frame.offset,
                    frame.seq,
                    frame.tag,
                ));
            };
            if matches!(record, WalRecord::SnapshotPqPool { .. }) {
                awaiting_snapshot_pool_meta = true;
                if !engine.state_mut().apply_snapshot_record(record, false) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "WAL {} record seq {} (byte offset {}): snapshot pool record was rejected; the file has been left untouched",
                            wal_path.display(),
                            frame.seq,
                            frame.offset,
                        ),
                    ));
                }
            } else {
                let is_pool_meta = matches!(record, WalRecord::SetPqPoolMeta { .. });
                engine.state().check_pq_pool_record(&record).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "WAL {} record seq {} (byte offset {}): {e}; the file has been left untouched",
                            wal_path.display(),
                            frame.seq,
                            frame.offset,
                        ),
                    )
                })?;
                engine
                    .state()
                    .refuse_epoch_settlement(&record)
                    .and_then(|()| engine.state().refuse_unburnable_record(&record))
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "WAL {} record seq {} (byte offset {}): {e}; the file has been left untouched",
                                wal_path.display(),
                                frame.seq,
                                frame.offset,
                            ),
                        )
                    })?;
                engine.state_mut().apply_in_memory(record, false);
                if is_pool_meta {
                    awaiting_snapshot_pool_meta = false;
                }
                if !awaiting_snapshot_pool_meta {
                    sync_replayed_pool_notes(engine.state(), &mut replay_pool_indexed_total)?;
                }
            }
            replayed_records = replayed_records.saturating_add(1);
            Ok(())
        });

        let walk = match walk_res {
            Ok(w) => w,
            Err(e) => {
                if unrecoverable_parity && let Some(pe) = parity_err {
                    return Err(pe);
                }
                return Err(e);
            }
        };

        if let Some(damage) = walk.damage {
            if unrecoverable_parity && let Some(pe) = parity_err {
                return Err(pe);
            }
            return Err(damage.into_error(&wal_path));
        }

        if walk.valid_end < file_len {
            if unrecoverable_parity && let Some(pe) = parity_err {
                return Err(pe);
            }
            file.set_len(walk.valid_end)?;
        }

        engine.state_mut().recompute_state_tree();
        if acquire_lock {
            // `RB2-H1`: Reconcile `.pool_notes.e*` and `.pool_mmr.e*` immediately after WAL replay
            // (and any torn-tail or `cut_wal_at_damage` truncation): truncate active era to exact
            // `pq_pool_total_notes`, delete stray higher-era files, and reset corrupt `.pool_mmr`
            // headers so they auto-rebuild cleanly from `.pool_notes`.
            pool_merkle_index::reconcile_for_wal(&wal_path, engine.state())?;
            if engine.state().pq_pool_total_notes > 0 {
                persist_pool_notes_from_state(&wal_path, engine.state(), 0)?;
                replay_pool_indexed_total = engine.state().pq_pool_total_notes;
            } else {
                replay_pool_indexed_total = 0;
            }
        }
        file.seek(SeekFrom::End(0))?;
        file.sync_data()?;

        if parity_err.is_some() {
            eprintln!(
                "[xcr-wal-store] WAL {} verified cleanly despite stale/corrupt parity sidecar; \
                 rebuilding parity",
                wal_path.display()
            );
            let _ = wal_raid6_ecc::write_wal_parity_sidecar(&wal_path);
        }

        let seq_offset = replayed_records as i128;

        Ok(Self {
            engine,
            wal_path,
            wal_file: Some(file),
            wal_lock,
            preflight_stopped: None,
            nested_stage_tainted: false,
            pruned_at_unix: 0,
            seq_offset,
            disk_state: None,
            cold_eviction_enabled: false,
            has_cold_evicted_accounts: false,
            pending_staged_cold_tombstones: Vec::new(),
            pending_group_cold_tombstones: Vec::new(),
            pending_retry_cold_tombstones: Vec::new(),
            pending_batch_bytes: Vec::new(),
            pending_batch_records: 0,
            pending_batch_since: None,
            unflushed_since: None,
            pool_merkle_lock: Arc::new(Mutex::new(())),
            pool_merkle_indexed_total: replay_pool_indexed_total,
            pool_merkle_enabled: acquire_lock,
            pending_staged_pool_notes: Vec::new(),
            pending_group_pool_notes: Vec::new(),
            stage_pool_total_before: 0,
            group_pool_total_before: 0,
        })
    }

    /// Runs a pure `#![no_std]` `xcr-protocol` Sans-I/O driver closure directly against this
    /// ledger's underlying [`WalEngine`] and OS durability [`PersistentWalSink`] (`BI-H07`,
    /// `RB2-E1`), preserving sequence rebasing, group-commit draining, cold-store archival
    /// tombstoning (`ArchiveRootOnly` / `Archive`), and shielded-pool note commitment indexing
    /// (even when `> 4,096` pool notes commit inside one closure).
    pub fn with_engine_and_sink<T, E>(
        &mut self,
        f: impl FnOnce(&mut WalEngine, &mut PersistentWalSink<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let pool_total_before = self.engine.state().pq_pool_total_notes;
        let capture =
            SinkSideEffectCapture::new(self.disk_state.is_some(), self.pool_merkle_enabled);
        let mut sink = PersistentWalSink {
            wal_file: &mut self.wal_file,
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            unflushed_since: &mut self.unflushed_since,
            seq_offset: self.seq_offset,
            capture: Some(capture),
        };
        let res = f(&mut self.engine, &mut sink);
        if let Some(cap) = sink.capture.take()
            && let Err(err) = self.apply_captured_sink_side_effects(cap, pool_total_before)
        {
            eprintln!("[xcr-wal-store] post-sink side-effect sync deferred/failed: {err}");
        }
        res
    }

    /// Like [`Self::with_engine_and_sink`], routing frames through [`BufferedGroupCommitSink`]
    /// (zero syscalls / zero per-tx `fsync` until [`Self::flush_pending_group_commit`] or
    /// `sync_durably()`, `RB1-M1`), while preserving cold-store archival tombstoning and
    /// shielded-pool note commitment indexing (`RB2-E1`).
    pub fn with_engine_and_buffered_sink<T, E>(
        &mut self,
        f: impl FnOnce(&mut WalEngine, &mut BufferedGroupCommitSink<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let pool_total_before = self.engine.state().pq_pool_total_notes;
        let capture =
            SinkSideEffectCapture::new(self.disk_state.is_some(), self.pool_merkle_enabled);
        let mut sink = BufferedGroupCommitSink {
            wal_file: &mut self.wal_file,
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            unflushed_since: &mut self.unflushed_since,
            seq_offset: self.seq_offset,
            capture: Some(capture),
        };
        let res = f(&mut self.engine, &mut sink);
        if let Some(cap) = sink.capture.take()
            && let Err(err) = self.apply_captured_sink_side_effects(cap, pool_total_before)
        {
            eprintln!("[xcr-wal-store] post-buffered-sink side-effect sync deferred/failed: {err}");
        }
        res
    }

    /// Applies archival cold-store tombstones and shielded-pool note commitment updates captured
    /// from committed WAL frames written to a sink (`RB2-E1`).
    fn apply_captured_sink_side_effects(
        &mut self,
        cap: SinkSideEffectCapture,
        pool_total_before: u64,
    ) -> io::Result<()> {
        if !cap.archived_addrs.is_empty() {
            let evicted: Vec<Address> = cap
                .archived_addrs
                .into_iter()
                .filter(|addr| !self.engine.state().accounts.contains_key(addr))
                .collect();
            if !evicted.is_empty()
                && let Err(err) = self.record_committed_or_pending_cold_tombstones(evicted.clone())
            {
                self.pending_retry_cold_tombstones.extend(evicted);
                return Err(err);
            }
        }
        if !self.engine.has_open_stage() && !self.engine.has_open_group() {
            if !cap.pool_notes.is_empty() {
                let expected_delta = self
                    .engine
                    .state()
                    .pq_pool_total_notes
                    .saturating_sub(pool_total_before);
                let mut seen_tx_ids: BTreeSet<xcr_primitives::Hash32> = BTreeSet::new();
                let mut indexed_notes: Vec<(u32, u64, [u8; 32])> = Vec::new();
                let mut next_global = pool_total_before;
                for (tx_id, cms) in cap.pool_notes {
                    if !seen_tx_ids.insert(tx_id) {
                        continue;
                    }
                    for cm in cms {
                        let era = (next_global >> POOL_MERKLE_DEPTH) as u32;
                        let local_pos = next_global & 0xFFFF_FFFF;
                        indexed_notes.push((era, local_pos, cm));
                        next_global = next_global.saturating_add(1);
                    }
                }
                if (indexed_notes.len() as u64) == expected_delta && !indexed_notes.is_empty() {
                    self.persist_captured_pool_notes(&indexed_notes)?;
                }
            }
            self.sync_pool_note_commitments()?;
        }
        Ok(())
    }

    /// Maps a [`WalEngineError<io::Error>`] returned by a direct Sans-I/O driver invocation (via
    /// [`Self::with_engine_and_sink`]) into the exact structured [`io::Error`] expected by
    /// `xcr-wal-store` callers (`over_daily_limit`, `free_transfer_off_seal_day`,
    /// `is_preflight_stop`, `undeclared_debit`, `unknown_account`).
    pub fn map_wal_engine_error_with_hint(
        &mut self,
        err: WalEngineError<io::Error>,
        off_seal_day: Option<FreeTransferOffSealDay>,
    ) -> io::Error {
        let hints = BatchErrorHints {
            off_seal_day,
            inline_addrs: [None; 4],
            extra_addrs: Vec::new(),
        };
        map_engine_error(
            err,
            self.engine.state(),
            Some(&hints),
            &mut self.preflight_stopped,
        )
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
        let total_before = self.engine.state().pq_pool_total_notes;
        self.engine.begin_stage().map_err(|e| {
            map_engine_error(
                e.widen(),
                self.engine.state(),
                None,
                &mut self.preflight_stopped,
            )
        })?;
        self.stage_pool_total_before = total_before;
        Ok(())
    }

    /// Aborts the open staged operation, restoring materialized state bit-for-bit via
    /// [`WalEngine::abort_stage`].
    pub fn abort_stage(&mut self) -> io::Result<()> {
        self.pending_staged_cold_tombstones.clear();
        self.pending_staged_pool_notes.clear();
        self.stage_pool_total_before = 0;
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
        let pool_total_before = self.stage_pool_total_before;
        let capture =
            SinkSideEffectCapture::new(self.disk_state.is_some(), self.pool_merkle_enabled);
        let mut sink = FileWalSink {
            wal_file: &mut self.wal_file,
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            unflushed_since: &mut self.unflushed_since,
            seq_offset: self.seq_offset,
            capture: Some(capture),
        };
        self.engine
            .commit_stage_into(&mut sink, sync_now)
            .map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })?;
        let captured = sink.capture.take();
        self.stage_pool_total_before = 0;
        self.flush_or_promote_staged_cold_tombstones()?;
        self.flush_or_promote_staged_pool_notes()?;
        if let Some(cap) = captured {
            self.apply_captured_sink_side_effects(cap, pool_total_before)?;
        }
        Ok(())
    }

    /// Commits all buffered records from the open staged operation into the in-memory group-commit
    /// buffer (zero syscalls / zero `fsync`), returning the number of records buffered (`[S2-EXIST-4]`).
    /// Call [`Self::flush_pending_group_commit`] on a 25 ms timer or batch threshold to fsync all
    /// accumulated batches in a single `write_all` + `sync_data()`.
    pub fn commit_stage_buffered(&mut self) -> io::Result<usize> {
        let staged_count = self.engine.staged_record_count();
        let pool_total_before = self.stage_pool_total_before;
        let capture =
            SinkSideEffectCapture::new(self.disk_state.is_some(), self.pool_merkle_enabled);
        let mut sink = BufferedGroupWalSink {
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            unflushed_since: &mut self.unflushed_since,
            seq_offset: self.seq_offset,
            record_count_in_call: staged_count,
            capture: Some(capture),
        };
        self.engine
            .commit_stage_into(&mut sink, false)
            .map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })?;
        let captured = sink.capture.take();
        self.stage_pool_total_before = 0;
        self.flush_or_promote_staged_cold_tombstones()?;
        self.flush_or_promote_staged_pool_notes()?;
        if let Some(cap) = captured {
            self.apply_captured_sink_side_effects(cap, pool_total_before)?;
        }
        Ok(staged_count)
    }

    /// Test-only panicking convenience wrapper over [`Self::try_dry_run_operation`].
    #[cfg(test)]
    pub fn dry_run_operation<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, usize) {
        self.nested_stage_tainted = false;
        self.engine
            .begin_stage()
            .expect("dry_run_operation called with a stage already open");
        let out = operation(self);
        let count = self.engine.staged_record_count();
        self.nested_stage_tainted = false;
        self.pending_staged_cold_tombstones.clear();
        self.pending_staged_pool_notes.clear();
        self.engine
            .abort_stage()
            .expect("dry_run_operation stage initialized");
        (out, count)
    }

    /// Non-panicking variant of [`Self::dry_run_operation`] returning `Err(InvalidInput)` if a
    /// staged operation is already open (`13 M-02`).
    pub fn try_dry_run_operation<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> T,
    ) -> io::Result<(T, usize)> {
        if self.engine.has_open_stage() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dry_run_operation called while a stage is already open",
            ));
        }
        self.nested_stage_tainted = false;
        self.begin_stage()?;
        let out = operation(self);
        let count = self.engine.staged_record_count();
        self.nested_stage_tainted = false;
        self.abort_stage()?;
        Ok((out, count))
    }

    /// Runs `operation` against an `O(k)` [`xcr_state::LedgerUndoLog`] and, only if `operation`
    /// succeeds (`Ok`), commits all emitted records atomically via [`WalEngine::commit_stage_into`]
    /// (`NODE-01`, `WAL Audit C-1`). On any error, in-memory state and `credit.wal` remain
    /// completely untouched without cloning [`LedgerState`].
    pub fn execute_atomic_operation<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        self.execute_atomic_operation_inner(operation, false)
    }

    /// Like [`Self::execute_atomic_operation`], committing with `sync_now = true` inside the same
    /// atomic [`WalEngine::commit_stage_into`] boundary (`13 H-05`): if `sync_data()` fails when
    /// running outside an open group, the WAL is truncated and in-memory state rolls back
    /// bit-for-bit before returning `Err`, eliminating memory/disk split-brain.
    pub fn execute_atomic_operation_synced<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        self.execute_atomic_operation_inner(operation, true)
    }

    fn execute_atomic_operation_inner<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> io::Result<T>,
        sync_now: bool,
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
                self.commit_stage(sync_now)?;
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
        let total_before = self.engine.state().pq_pool_total_notes;
        if self.engine.begin_group().is_ok() {
            self.group_pool_total_before = total_before;
        }
    }

    /// Aborts the open atomic group without touching disk, restoring in-memory state and
    /// `next_seq` bit-for-bit via [`WalEngine::abort_group`].
    pub fn abort_group(&mut self) -> io::Result<()> {
        self.pending_group_cold_tombstones.clear();
        self.pending_group_pool_notes.clear();
        self.group_pool_total_before = 0;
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
        self.pending_group_cold_tombstones.clear();
        self.pending_group_pool_notes.clear();
        self.group_pool_total_before = 0;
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
        let pool_total_before = self.group_pool_total_before;
        let capture =
            SinkSideEffectCapture::new(self.disk_state.is_some(), self.pool_merkle_enabled);
        let (commit_res, captured) = if self.engine.pending_group_record_count() <= 1 {
            let mut sink = FileWalSink {
                wal_file: &mut self.wal_file,
                pending_batch_bytes: &mut self.pending_batch_bytes,
                pending_batch_records: &mut self.pending_batch_records,
                pending_batch_since: &mut self.pending_batch_since,
                unflushed_since: &mut self.unflushed_since,
                seq_offset: self.seq_offset,
                capture: Some(capture),
            };
            let res = self.engine.commit_group(&mut sink).map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            });
            (res, sink.capture.take())
        } else {
            // H-1: Flush prior `append_nosync` / buffered frames before snapshotting `len_before`.
            if let Err(e) = self.flush_wal() {
                self.pending_group_cold_tombstones.clear();
                self.pending_group_pool_notes.clear();
                self.group_pool_total_before = 0;
                let _ = self.engine.abort_group();
                return Err(e);
            }
            let mut sink = GroupPendingWalSink {
                wal_path: &self.wal_path,
                wal_file: &mut self.wal_file,
                seq_offset: self.seq_offset,
                capture: Some(capture),
            };
            let res = self.engine.commit_group(&mut sink).map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            });
            (res, sink.capture.take())
        };
        if let Err(e) = commit_res {
            self.pending_group_cold_tombstones.clear();
            self.pending_group_pool_notes.clear();
            self.group_pool_total_before = 0;
            return Err(e);
        }
        self.unflushed_since = None;
        self.group_pool_total_before = 0;
        let tombstones = std::mem::take(&mut self.pending_group_cold_tombstones);
        if !tombstones.is_empty() {
            self.tombstone_cold_accounts(&tombstones)?;
        }
        let group_notes = std::mem::take(&mut self.pending_group_pool_notes);
        if !group_notes.is_empty() {
            self.persist_captured_pool_notes(&group_notes)?;
        }
        if let Some(cap) = captured {
            self.apply_captured_sink_side_effects(cap, pool_total_before)?;
        } else {
            self.sync_pool_note_commitments()?;
        }
        Ok(())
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
            unflushed_since: &mut self.unflushed_since,
            seq_offset: self.seq_offset,
            capture: None,
        };
        let engine_seq = self
            .engine
            .append_snapshot_record(&mut sink, record, false)
            .map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })?;
        if !self.engine.has_open_stage() && !self.engine.has_open_group() {
            self.sync_pool_note_commitments()?;
        }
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
        // `C-C01`: Automatically promote any cold-evicted accounts touched by `records` BEFORE
        // validation/mutation so balances are never wiped and `state_tree` never gets duplicates.
        self.promote_cold_accounts_for_records(&records)?;
        let archived_addrs = self.collect_archived_if_disk_attached(&records);
        let captured_pool_notes =
            collect_pool_note_commitments_from_records(self.engine.state(), &records);
        let count = records.len();
        let hints = BatchErrorHints::from_records(self.engine.state(), &records);
        let mut sink = BufferedGroupWalSink {
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            unflushed_since: &mut self.unflushed_since,
            seq_offset: self.seq_offset,
            record_count_in_call: count,
            capture: None,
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
        self.record_committed_or_pending_cold_tombstones(archived_addrs)?;
        self.record_committed_or_pending_pool_notes(captured_pool_notes)?;
        Ok(count)
    }

    /// Writes all frames accumulated by [`Self::append_group_buffered`] /
    /// [`Self::commit_stage_buffered`] (and any unflushed `append_nosync` frames) in a single
    /// `write_all` + single `sync_data()` (`fsync`) and returns the number of flushed records
    /// (`[S2-EXIST-4]`, `[S3-05]`).
    pub fn flush_pending_group_commit(&mut self) -> io::Result<usize> {
        let buffered_records = self.pending_batch_records;
        let unflushed_engine = self.engine.unflushed_count();
        if self.pending_batch_bytes.is_empty() {
            self.flush_wal()?;
            return Ok(unflushed_engine);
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
        self.unflushed_since = None;
        if self.engine.unflushed_count() > 0 {
            let _ = self.engine.flush(&mut NoopWalSink);
        }
        Ok(buffered_records.max(unflushed_engine))
    }

    /// Returns `(pending_record_count, pending_byte_len)` currently queued for the next
    /// [`Self::flush_pending_group_commit`].
    #[inline]
    pub fn pending_group_commit_len(&self) -> (usize, usize) {
        (self.pending_batch_records, self.pending_batch_bytes.len())
    }

    /// Returns `true` when buffered group-commit frames or unflushed `append_nosync` records
    /// should be flushed based on record count, byte volume, or maximum batch latency (e.g.
    /// `Duration::from_millis(25)`).
    pub fn should_flush_pending_group_commit(
        &self,
        max_records: usize,
        max_bytes: usize,
        max_age: Duration,
    ) -> bool {
        let total_records = self
            .pending_batch_records
            .max(self.engine.unflushed_count());
        if self.pending_batch_bytes.is_empty() && total_records == 0 {
            return false;
        }
        if total_records >= max_records.max(1) || self.pending_batch_bytes.len() >= max_bytes.max(1)
        {
            return true;
        }
        self.pending_batch_since
            .or(self.unflushed_since)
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
                unflushed_since: &mut self.unflushed_since,
                seq_offset: self.seq_offset,
                capture: None,
            };
            self.engine.flush(&mut sink).map_err(|e| {
                map_engine_error(e, self.engine.state(), None, &mut self.preflight_stopped)
            })?;
        }
        self.unflushed_since = None;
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
        // `C-C01`: Automatically promote any cold-evicted accounts touched by `records` BEFORE
        // validation/mutation so balances are never wiped and `state_tree` never gets duplicates.
        self.promote_cold_accounts_for_records(&records)?;
        let archived_addrs = self.collect_archived_if_disk_attached(&records);
        let captured_pool_notes =
            collect_pool_note_commitments_from_records(self.engine.state(), &records);
        let hints = BatchErrorHints::from_records(self.engine.state(), &records);
        let mut sink = FileWalSink {
            wal_file: &mut self.wal_file,
            pending_batch_bytes: &mut self.pending_batch_bytes,
            pending_batch_records: &mut self.pending_batch_records,
            pending_batch_since: &mut self.pending_batch_since,
            unflushed_since: &mut self.unflushed_since,
            seq_offset: self.seq_offset,
            capture: None,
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
            })?;
        self.record_committed_or_pending_cold_tombstones(archived_addrs)?;
        self.record_committed_or_pending_pool_notes(captured_pool_notes)?;
        Ok(())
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
    /// `pinned` addresses) remain in RAM (`[S2-EXIST-2]`, `C-C01`).
    ///
    /// Safe no-op (`Ok(0)`) when [`Self::cold_eviction_enabled`] is `false`, when no
    /// [`DiskStateStore`] is attached, or while an atomic stage or group is open.
    ///
    /// Preserves `state_merkle_root()` and `accounts_total_bits` bit-for-bit because `state_tree`
    /// and incremental balance totals remain exact; subsequent WAL mutations, archivals, and
    /// revivals automatically promote touched cold accounts via
    /// [`Self::promote_cold_account_if_needed`] before executing.
    pub fn evict_cold_accounts_keeping_hot(
        &mut self,
        max_hot_accounts: usize,
        pinned: &BTreeSet<Address>,
    ) -> io::Result<usize> {
        if !self.cold_eviction_enabled
            || self.engine.has_open_stage()
            || self.engine.has_open_group()
        {
            return Ok(0);
        }
        let Some(store) = self.disk_state.as_ref().cloned() else {
            return Ok(0);
        };
        let current_len = self.engine.state().accounts.len();
        if current_len <= max_hot_accounts {
            return Ok(0);
        }
        // `CR-17`: Ensure contract secondary protection index is populated if any contract table
        // has live objects so active handle owners, open book-order makers, and accounts with
        // active contract references are ALWAYS excluded from cold eviction.
        {
            let st = self.engine.state();
            let has_contract_refs = !st.handles.is_empty()
                || !st.book_orders.is_empty()
                || !st.offline_allowances.is_empty()
                || !st.htlcs.is_empty()
                || !st.pay_channels.is_empty()
                || !st.recurring_mandates.is_empty()
                || !st.cancellable_sends.is_empty()
                || !st.held_payments.is_empty()
                || !st.drops.is_empty()
                || !st.group_pledges.is_empty()
                || !st.milestone_pledges.is_empty()
                || !st.asset_balances.is_empty()
                || !st.amm_lp_shares.is_empty()
                || !st.script_vaults.is_empty()
                || !st.deeds.is_empty()
                || !st.swap_offers.is_empty()
                || !st.extensions.is_empty()
                || !st.tokens.is_empty()
                || !st.state_bond_lock_owners.is_empty()
                || !st.agent_quota_policies.is_empty();
            if has_contract_refs && st.account_protection_refcount.is_empty() {
                self.engine.state_mut().rebuild_contract_secondary_indices();
            }
        }
        let oracle_reporters: BTreeSet<Address> = self
            .engine
            .state()
            .price_feeds
            .values()
            .flat_map(|reps| reps.keys().copied())
            .collect();
        let target_evict = current_len.saturating_sub(max_hot_accounts);
        let state = self.engine.state();
        let mut candidates: Vec<(u64, u64, Address)> = state
            .accounts
            .iter()
            .filter(|(addr, _)| {
                !pinned.contains(*addr)
                    && !state.is_account_protected_fast(addr)
                    && !oracle_reporters.contains(*addr)
            })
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

    /// Deterministically promotes a cold-evicted account from [`DiskStateStore`] back into hot
    /// `LedgerState::accounts` RAM if it is not already hot (`C-C01`), preserving
    /// `accounts_total_bits`, `dormancy_index`, and `state_merkle_root()` bit-for-bit.
    ///
    /// Fast `O(1)` no-op returning `Ok(false)` when no cold accounts have been evicted or when
    /// `address` is already resident in hot RAM.
    pub fn promote_cold_account_if_needed(&mut self, address: &Address) -> io::Result<bool> {
        if !self.has_cold_evicted_accounts || self.engine.state().accounts.contains_key(address) {
            return Ok(false);
        }
        let Some(stored) = self.load_account_cold_or_hot(address)? else {
            return Ok(false);
        };
        self.engine.state_mut().accounts.insert(*address, stored);
        Ok(true)
    }

    /// Promotes a cold-evicted account from [`DiskStateStore`] back into hot `LedgerState::accounts`
    /// RAM so subsequent mutations see it with zero change to `accounts_total_bits` or
    /// `state_merkle_root()`. Returns `Ok(true)` if promoted from disk, `Ok(false)` if already hot
    /// or nonexistent.
    pub fn promote_cold_account(&mut self, address: &Address) -> io::Result<bool> {
        self.promote_cold_account_if_needed(address)
    }

    /// Convenience batch variant of [`Self::promote_cold_account_if_needed`], returning the count
    /// of addresses promoted from disk (`C-C01`).
    pub fn promote_cold_accounts_if_needed(&mut self, addresses: &[Address]) -> io::Result<usize> {
        if !self.has_cold_evicted_accounts || addresses.is_empty() {
            return Ok(0);
        }
        let mut promoted = 0usize;
        for addr in addresses {
            if self.promote_cold_account_if_needed(addr)? {
                promoted += 1;
            }
        }
        Ok(promoted)
    }

    /// Convenience batch variant of [`Self::promote_cold_account`], returning the count of
    /// addresses promoted from disk.
    pub fn promote_cold_accounts(&mut self, addresses: &[Address]) -> io::Result<usize> {
        self.promote_cold_accounts_if_needed(addresses)
    }

    /// Promotes any cold-evicted accounts referenced by `records` into hot RAM before validation
    /// or WAL application (`C-C01`), preventing balance wipes, `UnknownAccount` refusals, and
    /// duplicate `state_tree` leaves.
    pub fn promote_cold_accounts_for_records(
        &mut self,
        records: &[WalRecord],
    ) -> io::Result<usize> {
        if !self.has_cold_evicted_accounts || records.is_empty() {
            return Ok(0);
        }
        let mut touched: Vec<Address> = Vec::new();
        for rec in records {
            collect_record_account_addresses(rec, &mut touched);
        }
        self.promote_cold_accounts_if_needed(&touched)
    }

    /// Promotes `address` from [`DiskStateStore`] if currently cold and returns a shared reference
    /// to its hot [`StoredAccount`] (`C-C01`).
    pub fn get_account_or_promote(
        &mut self,
        address: &Address,
    ) -> io::Result<Option<&StoredAccount>> {
        let _ = self.promote_cold_account_if_needed(address)?;
        Ok(self.engine.state().accounts.get(address))
    }

    /// Promotes cold-evicted accounts currently eligible in `LedgerState::dormancy_index` so a
    /// proportional cold-archival sweep sees the exact same dormant candidate set as a full-RAM
    /// node (`C-C01`, `RB1-CRIT-04`), iterating past protected/excluded accounts so protected cold
    /// accounts never starve archivable cold accounts.
    #[allow(clippy::too_many_arguments)]
    pub fn promote_cold_accounts_for_dormancy_sweep(
        &mut self,
        epoch: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        dust_threshold_bits: u128,
        dust_archival_epochs: u64,
        max_select: usize,
    ) -> io::Result<usize> {
        self.promote_cold_accounts_for_dormancy_sweep_excluding(
            epoch,
            dormancy_epochs,
            empty_account_epochs,
            dust_threshold_bits,
            dust_archival_epochs,
            max_select,
            &BTreeSet::new(),
        )
    }

    /// Like [`Self::promote_cold_accounts_for_dormancy_sweep`], also honoring the consensus
    /// `excluded` set and continuing past protected or not-yet-inactive cold accounts until all
    /// `max_select` earliest archivable accounts (hot or cold) are resident in hot RAM
    /// (`RB1-CRIT-04`).
    #[allow(clippy::too_many_arguments)]
    pub fn promote_cold_accounts_for_dormancy_sweep_excluding(
        &mut self,
        epoch: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        dust_threshold_bits: u128,
        dust_archival_epochs: u64,
        max_select: usize,
        excluded: &BTreeSet<Address>,
    ) -> io::Result<usize> {
        if !self.has_cold_evicted_accounts || max_select == 0 {
            return Ok(0);
        }
        let effective_dust_epochs = if dust_threshold_bits > 0 && dust_archival_epochs > 0 {
            if dormancy_epochs > 0 {
                dust_archival_epochs.min(dormancy_epochs)
            } else {
                dust_archival_epochs
            }
        } else {
            0
        };
        let funded_ready = dormancy_epochs > 0 && epoch >= dormancy_epochs;
        let dust_ready = effective_dust_epochs > 0 && epoch >= effective_dust_epochs;
        let empty_ready = empty_account_epochs > 0 && epoch >= empty_account_epochs;
        if !funded_ready && !dust_ready && !empty_ready {
            return Ok(0);
        }
        let dust_cutoff = dust_ready.then(|| epoch - effective_dust_epochs);
        let funded_cutoff = funded_ready.then(|| epoch - dormancy_epochs);
        let max_opt = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        };
        let cutoffs: [(u8, Option<u64>); 3] = [
            (
                0,
                if empty_account_epochs > 0 {
                    empty_ready.then(|| epoch - empty_account_epochs)
                } else {
                    funded_cutoff
                },
            ),
            (
                1,
                if effective_dust_epochs > 0 {
                    max_opt(dust_cutoff, funded_cutoff)
                } else {
                    funded_cutoff
                },
            ),
            (
                2,
                if dust_threshold_bits > xcr_state::archival::DUST_ACCOUNT_THRESHOLD_BITS {
                    max_opt(dust_cutoff, funded_cutoff)
                } else {
                    funded_cutoff
                },
            ),
        ];

        let min_addr = Address::from_bytes([0x00; 32]);
        let max_addr = Address::from_bytes([0xFF; 32]);
        let chunk_limit = max_select.max(16);
        let mut total_promoted = 0usize;

        for (tier, cutoff_opt) in cutoffs {
            let Some(cutoff) = cutoff_opt else {
                continue;
            };
            let upper = (tier, cutoff, max_addr);
            let mut lower = std::ops::Bound::Included((tier, 0u64, min_addr));
            loop {
                let mut scanned = 0usize;
                let mut chunk_end_key: Option<(u8, u64, Address)> = None;
                let mut to_promote: Vec<Address> = Vec::new();
                {
                    let state = self.engine.state();
                    for &entry in state
                        .dormancy_index
                        .range((lower, std::ops::Bound::Included(upper)))
                    {
                        scanned += 1;
                        chunk_end_key = Some(entry);
                        let addr = entry.2;
                        if !excluded.contains(&addr)
                            && !state.accounts.contains_key(&addr)
                            && !state.vaults.contains_key(&addr)
                            && !state.legacy_states.contains_key(&addr)
                            && !state.estate_escrows.contains_key(&addr)
                        {
                            to_promote.push(addr);
                        }
                        if scanned >= chunk_limit {
                            break;
                        }
                    }
                }
                let Some(end_key) = chunk_end_key else {
                    break;
                };
                if !to_promote.is_empty() {
                    total_promoted = total_promoted
                        .saturating_add(self.promote_cold_accounts_if_needed(&to_promote)?);
                }
                // Stop early ONLY once `select_dormant_archivable_bucketed` has filled `max_select`
                // victims whose last selected victim lies at or before `end_key`, guaranteeing
                // every earlier cold candidate in `dormancy_index` has already been promoted and
                // evaluated identically to a full-RAM node.
                let victims = self.engine.state().select_dormant_archivable_bucketed(
                    epoch,
                    dormancy_epochs,
                    empty_account_epochs,
                    dust_threshold_bits,
                    dust_archival_epochs,
                    max_select,
                    excluded,
                );
                if victims.len() >= max_select
                    && let Some(last_victim) = victims.last()
                {
                    let state = self.engine.state();
                    let last_in_scanned_prefix =
                        state.accounts.get(last_victim).is_some_and(|sp| {
                            let ep = sp.state.last_touched_epoch.0;
                            (0u8..=2u8).any(|t| {
                                let k = (t, ep, *last_victim);
                                k <= end_key && state.dormancy_index.contains(&k)
                            })
                        });
                    if last_in_scanned_prefix {
                        return Ok(total_promoted);
                    }
                }
                if scanned < chunk_limit {
                    break;
                }
                lower = std::ops::Bound::Excluded(end_key);
            }
        }
        Ok(total_promoted)
    }

    /// Durably writes delete tombstones into the attached [`DiskStateStore`] for every archived
    /// account address present on disk (`C-C01`), guaranteeing that neither LSM compaction nor
    /// WAL checkpoint compaction / snapshot streaming can ever resurrect an archived account.
    pub fn tombstone_cold_accounts(&self, addresses: &[Address]) -> io::Result<usize> {
        let Some(store) = self.disk_state.as_ref() else {
            return Ok(0);
        };
        if addresses.is_empty() {
            return Ok(0);
        }
        let mut unique: BTreeSet<Address> = BTreeSet::new();
        let mut ops: Vec<BatchOp> = Vec::new();
        let mut ops_bytes = 0usize;
        let mut deleted = 0usize;
        for &addr in addresses {
            if !unique.insert(addr) {
                continue;
            }
            let key = cold_account_key(&addr);
            if store.try_get(&key)?.is_some() {
                ops_bytes = ops_bytes.saturating_add(key.len());
                ops.push(BatchOp::Delete(key.to_vec()));
                deleted = deleted.saturating_add(1);
                if ops_bytes >= COLD_SPILL_BATCH_TARGET_BYTES {
                    let batch = std::mem::take(&mut ops);
                    store.try_put_batch(&batch)?;
                    ops_bytes = 0;
                }
            }
        }
        if !ops.is_empty() {
            store.try_put_batch(&ops)?;
        }
        Ok(deleted)
    }

    fn collect_archived_if_disk_attached(&self, records: &[WalRecord]) -> Vec<Address> {
        if self.disk_state.is_none() {
            return Vec::new();
        }
        let mut archived = Vec::new();
        for rec in records {
            collect_archived_account_addresses(rec, &mut archived);
        }
        archived
    }

    fn record_committed_or_pending_cold_tombstones(
        &mut self,
        archived: Vec<Address>,
    ) -> io::Result<()> {
        // Only tombstone addresses that were actually evicted from hot `accounts` (if a record
        // such as `ArchiveRootOnly` with a mismatched root failed closed as a no-op, never delete
        // a still-live account from `DiskStateStore`).
        let archived: Vec<Address> = archived
            .into_iter()
            .filter(|addr| !self.engine.state().accounts.contains_key(addr))
            .collect();
        if archived.is_empty() {
            return Ok(());
        }
        if self.engine.has_open_stage() {
            self.pending_staged_cold_tombstones.extend(archived);
            Ok(())
        } else if self.engine.has_open_group() {
            self.pending_group_cold_tombstones.extend(archived);
            Ok(())
        } else {
            let _ = self.tombstone_cold_accounts(&archived)?;
            Ok(())
        }
    }

    fn flush_or_promote_staged_cold_tombstones(&mut self) -> io::Result<()> {
        if self.pending_staged_cold_tombstones.is_empty() {
            return Ok(());
        }
        let staged = std::mem::take(&mut self.pending_staged_cold_tombstones);
        if self.engine.has_open_group() {
            self.pending_group_cold_tombstones.extend(staged);
            Ok(())
        } else {
            let _ = self.tombstone_cold_accounts(&staged)?;
            Ok(())
        }
    }

    /// Flushes any deferred cold-store archival tombstones whose initial post-sink write failed
    /// inside a generic-error `with_engine_and_sink` closure (`RB2-E1`), failing closed on error
    /// before WAL checkpoint compaction runs.
    pub(crate) fn flush_pending_retry_cold_tombstones(&mut self) -> io::Result<()> {
        if self.pending_retry_cold_tombstones.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending_retry_cold_tombstones);
        let evicted: Vec<Address> = pending
            .into_iter()
            .filter(|addr| !self.engine.state().accounts.contains_key(addr))
            .collect();
        if evicted.is_empty() {
            return Ok(());
        }
        if let Err(err) = self.tombstone_cold_accounts(&evicted) {
            self.pending_retry_cold_tombstones.extend(evicted);
            return Err(err);
        }
        Ok(())
    }

    /// Streams every live `(Address, &StoredAccount)` in strictly ascending canonical `Address`
    /// order, merging hot RAM accounts with any cold-evicted accounts stored in [`DiskStateStore`]
    /// using `O(1)` extra RAM (`C-C01`).
    ///
    /// Hot RAM accounts always supersede any stale copy in `DiskStateStore`, and archived accounts
    /// tombstoned via [`Self::tombstone_cold_accounts`] are never emitted. Snapshot commitment
    /// digesters (`digest_seal_snapshot_for_width`) and disk snapshot streamers
    /// (`stream_seal_snapshot_to_disk`) MUST iterate accounts through this exact merged stream so
    /// cold-evicted nodes produce bit-identical commitments and snapshot pages to full-RAM nodes.
    pub fn for_each_account_hot_and_cold<F>(&self, mut visitor: F) -> io::Result<u64>
    where
        F: FnMut(Address, &StoredAccount) -> io::Result<()>,
    {
        let accounts = &self.engine.state().accounts;
        let mut count = 0u64;
        if self.has_cold_evicted_accounts
            && let Some(store) = self.disk_state.as_ref()
        {
            let mut hot_iter = accounts.iter().peekable();
            store.for_each_range(
                Some(COLD_ACCOUNT_PREFIX),
                Some(COLD_ACCOUNT_END),
                |_k, val| {
                    let (cold_addr, cold_stored) = decode_cold_account(val)?;
                    while let Some(&(&hot_addr, hot_stored)) = hot_iter.peek() {
                        if hot_addr < cold_addr {
                            visitor(hot_addr, hot_stored)?;
                            count = count.saturating_add(1);
                            hot_iter.next();
                        } else {
                            break;
                        }
                    }
                    if hot_iter
                        .peek()
                        .is_some_and(|&(&hot_addr, _)| hot_addr == cold_addr)
                    {
                        if let Some((&hot_addr, hot_stored)) = hot_iter.next() {
                            visitor(hot_addr, hot_stored)?;
                            count = count.saturating_add(1);
                        }
                    } else {
                        visitor(cold_addr, &cold_stored)?;
                        count = count.saturating_add(1);
                    }
                    Ok(true)
                },
            )?;
            for (&hot_addr, hot_stored) in hot_iter {
                visitor(hot_addr, hot_stored)?;
                count = count.saturating_add(1);
            }
        } else {
            for (&addr, stored) in accounts {
                visitor(addr, stored)?;
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    /// Returns the exact count of all live accounts across hot RAM and cold [`DiskStateStore`]
    /// (`C-C01`).
    pub fn total_account_count_hot_and_cold(&self) -> io::Result<u64> {
        if !self.has_cold_evicted_accounts {
            return Ok(self.engine.state().accounts.len() as u64);
        }
        self.for_each_account_hot_and_cold(|_, _| Ok(()))
    }

    /// Computes the genuine 384-bit (`SHAKE256-384`) Merkle state commitment over all live state
    /// INCLUDING any cold-evicted accounts stored in [`DiskStateStore`] (`C-C01`), matching a
    /// full-RAM node's `LedgerState::state_commitment_true_384()` bit-for-bit.
    /// Builds the native 384-bit [`xcr_state::RadixMerkleSet384`] spanning BOTH hot RAM and cold
    /// `DiskStateStore` accounts (`C-C01`).
    fn build_state_tree_384_hot_and_cold(&self) -> io::Result<xcr_state::RadixMerkleSet384> {
        let state = self.engine.state();
        let mut tree_384 = state.try_build_state_tree_384().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("state_tree_384 build failed: {e:?}"),
            )
        })?;
        if self.has_cold_evicted_accounts
            && let Some(store) = self.disk_state.as_ref()
        {
            store.for_each_range(
                Some(COLD_ACCOUNT_PREFIX),
                Some(COLD_ACCOUNT_END),
                |_k, val| {
                    let (addr, stored) = decode_cold_account(val)?;
                    if !state.accounts.contains_key(&addr) {
                        tree_384
                            .try_insert(xcr_state::state_leaves::account_leaf_hash_384(
                                &addr,
                                &stored.public_key,
                                &stored.state,
                            ))
                            .map_err(|e| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("state_tree_384 insert failed: {e:?}"),
                                )
                            })?;
                    }
                    Ok(true)
                },
            )?;
        }
        Ok(tree_384)
    }

    pub fn state_commitment_true_384_hot_and_cold(&self) -> io::Result<[u8; 48]> {
        let tree_384 = self.build_state_tree_384_hot_and_cold()?;
        Ok(self
            .engine
            .state()
            .compute_true_wide_state_commitment_384(&tree_384))
    }

    /// Computes a [`StateCommitment`] at `width` spanning BOTH hot RAM and cold `DiskStateStore`
    /// accounts, matching a full-RAM node bit-for-bit across 256/384/512-bit widths (`C-C01`).
    pub fn state_commitment(&self, width: DigestWidth) -> StateCommitment {
        let state = self.engine.state();
        match width {
            DigestWidth::Bits256 => StateCommitment::V1_256(self.state_merkle_root()),
            DigestWidth::Bits384 => StateCommitment::V2_384(
                self.state_commitment_true_384_hot_and_cold()
                    .unwrap_or_else(|_| state.state_commitment_true_384()),
            ),
            DigestWidth::Bits512 => StateCommitment::V3_512(
                self.build_state_tree_384_hot_and_cold()
                    .map(|tree| state.compute_true_wide_state_commitment_512_from_tree(&tree))
                    .unwrap_or_else(|_| state.compute_true_wide_state_commitment_512()),
            ),
        }
    }

    /// Computes a deterministic [`StateCommitment`] over every live account (hot RAM merged with
    /// cold [`DiskStateStore`] in canonical ascending `Address` order) at `width`, matching a
    /// full-RAM node bit-for-bit (`C-C01`).
    pub fn digest_accounts_for_width(&self, width: DigestWidth) -> io::Result<StateCommitment> {
        const DOMAIN: &[u8] = b"XCR.WAL.ACCOUNTS_STREAM.V1";
        let mut enc = Vec::with_capacity(256);
        match width {
            DigestWidth::Bits256 => {
                let mut h = xcr_crypto::Sha256::new();
                h.update(DOMAIN);
                self.for_each_account_hot_and_cold(|addr, stored| {
                    enc.clear();
                    let rec = WalRecord::UpsertAccount {
                        address: addr,
                        public_key: stored.public_key,
                        state: stored.state.clone(),
                    };
                    let tag = rec.encode_payload_into(&mut enc);
                    h.update(&[tag]);
                    h.update(&(enc.len() as u64).to_le_bytes());
                    h.update(&enc);
                    Ok(())
                })?;
                Ok(StateCommitment::V1_256(xcr_primitives::Hash32::from_bytes(
                    h.finalize(),
                )))
            }
            DigestWidth::Bits384 => {
                let mut h = xcr_crypto::Sha3_384::new();
                h.update(DOMAIN);
                self.for_each_account_hot_and_cold(|addr, stored| {
                    enc.clear();
                    let rec = WalRecord::UpsertAccount {
                        address: addr,
                        public_key: stored.public_key,
                        state: stored.state.clone(),
                    };
                    let tag = rec.encode_payload_into(&mut enc);
                    h.update(&[tag]);
                    h.update(&(enc.len() as u64).to_le_bytes());
                    h.update(&enc);
                    Ok(())
                })?;
                Ok(StateCommitment::V2_384(h.finalize()))
            }
            DigestWidth::Bits512 => {
                let mut h = xcr_crypto::Sha3_512::new();
                h.update(DOMAIN);
                self.for_each_account_hot_and_cold(|addr, stored| {
                    enc.clear();
                    let rec = WalRecord::UpsertAccount {
                        address: addr,
                        public_key: stored.public_key,
                        state: stored.state.clone(),
                    };
                    let tag = rec.encode_payload_into(&mut enc);
                    h.update(&[tag]);
                    h.update(&(enc.len() as u64).to_le_bytes());
                    h.update(&enc);
                    Ok(())
                })?;
                Ok(StateCommitment::V3_512(h.finalize()))
            }
        }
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

    /// Persists any newly committed shielded-pool note commitments (`[pool_merkle_indexed_total ..
    /// pq_pool_total_notes]`) into `<wal_path>.pool_notes.e<era>` (`CR-16`).
    pub fn sync_pool_note_commitments(&mut self) -> io::Result<()> {
        if !self.pool_merkle_enabled || self.engine.has_open_stage() || self.engine.has_open_group()
        {
            return Ok(());
        }
        let total = self.engine.state().pq_pool_total_notes;
        if total <= self.pool_merkle_indexed_total {
            return Ok(());
        }
        let _guard = self
            .pool_merkle_lock
            .lock()
            .map_err(|_| io::Error::other("pool Merkle index lock poisoned"))?;
        persist_pool_notes_from_state(
            &self.wal_path,
            self.engine.state(),
            self.pool_merkle_indexed_total,
        )?;
        self.pool_merkle_indexed_total = total;
        Ok(())
    }

    fn persist_captured_pool_notes(&mut self, notes: &[(u32, u64, [u8; 32])]) -> io::Result<()> {
        if !self.pool_merkle_enabled || notes.is_empty() {
            return Ok(());
        }
        let _guard = self
            .pool_merkle_lock
            .lock()
            .map_err(|_| io::Error::other("pool Merkle index lock poisoned"))?;
        let mut idx = 0usize;
        while idx < notes.len() {
            let (era, start_local, _) = notes[idx];
            let mut run = Vec::new();
            let mut expected_local = start_local;
            while idx < notes.len() && notes[idx].0 == era && notes[idx].1 == expected_local {
                run.push(notes[idx].2);
                expected_local = expected_local.saturating_add(1);
                idx += 1;
            }
            pool_merkle_index::append_note_commitments(&self.wal_path, era, start_local, &run)?;
        }
        self.pool_merkle_indexed_total = self
            .pool_merkle_indexed_total
            .max(self.engine.state().pq_pool_total_notes);
        Ok(())
    }

    fn record_committed_or_pending_pool_notes(
        &mut self,
        captured: Vec<(u32, u64, [u8; 32])>,
    ) -> io::Result<()> {
        if captured.is_empty() {
            return Ok(());
        }
        if self.engine.has_open_stage() {
            self.pending_staged_pool_notes.extend(captured);
            Ok(())
        } else if self.engine.has_open_group() {
            self.pending_group_pool_notes.extend(captured);
            Ok(())
        } else {
            self.persist_captured_pool_notes(&captured)?;
            self.sync_pool_note_commitments()
        }
    }

    fn flush_or_promote_staged_pool_notes(&mut self) -> io::Result<()> {
        let staged = std::mem::take(&mut self.pending_staged_pool_notes);
        if self.engine.has_open_group() {
            self.pending_group_pool_notes.extend(staged);
            Ok(())
        } else {
            if !staged.is_empty() {
                self.persist_captured_pool_notes(&staged)?;
            }
            self.sync_pool_note_commitments()
        }
    }

    /// Incrementally updates the persistent 32-level MMR index `<wal_path>.pool_mmr.e<era>` up to
    /// `era_note_count` in amortized `O(1)` (`<= 32` hashes worst-case) per new note (`CR-16`).
    ///
    /// Refuses writing uncommitted staged or grouped notes to disk while a WAL stage or group is
    /// open (`RB2-H1`).
    pub fn sync_pool_merkle_mmr<M>(
        &self,
        era: u32,
        era_note_count: u64,
        merge_pair: M,
    ) -> io::Result<u64>
    where
        M: FnMut(&[u8; 32], &[u8; 32]) -> io::Result<[u8; 32]>,
    {
        if self.engine.has_open_stage() || self.engine.has_open_group() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to update pool Merkle MMR while a WAL stage or group is open",
            ));
        }
        if !self.pool_merkle_enabled || era_note_count == 0 {
            return Ok(0);
        }
        let _guard = self
            .pool_merkle_lock
            .lock()
            .map_err(|_| io::Error::other("pool Merkle index lock poisoned"))?;
        let era_base = u64::from(era) << POOL_MERKLE_DEPTH;
        pool_merkle_index::sync_era_mmr(
            &self.wal_path,
            era,
            era_note_count,
            |local_pos| self.load_pq_pool_note_cm_cold_or_hot(era_base + local_pos),
            merge_pair,
        )
    }

    /// Resets `<wal_path>.pool_mmr.e<era>` to an empty valid header (`0` nodes) so the next
    /// witness query or MMR sync auto-rebuilds it cleanly from `<wal_path>.pool_notes.e<era>`
    /// (`RB2-H1`). Refuses to mutate disk while a WAL stage or group is open.
    pub fn reset_pool_merkle_mmr_for_era(&self, era: u32) -> io::Result<()> {
        if self.engine.has_open_stage() || self.engine.has_open_group() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to reset pool Merkle MMR while a WAL stage or group is open",
            ));
        }
        if !self.pool_merkle_enabled {
            return Ok(());
        }
        let _guard = self
            .pool_merkle_lock
            .lock()
            .map_err(|_| io::Error::other("pool Merkle index lock poisoned"))?;
        pool_merkle_index::reset_era_mmr(&self.wal_path, era)
    }

    /// Computes verified 32-level Merkle witnesses for `local_positions` in `era` at tree size
    /// `era_note_count` using strictly `O(32)` disk lookups and `O(1)` RAM (`CR-16`), supporting
    /// ANY `era_note_count <= 2^32` (well past `MAX_HOT_POOL_NOTE_CIPHERTEXTS = 4,096`).
    ///
    /// Refuses writing uncommitted staged or grouped notes to `.pool_notes`/`.pool_mmr` while a
    /// WAL stage or group is open (`RB2-H1`).
    pub fn build_pq_pool_merkle_witnesses<M>(
        &self,
        era: u32,
        era_note_count: u64,
        local_positions: &[u64],
        empty_roots: &[[u8; 32]; POOL_MERKLE_DEPTH + 1],
        merge_pair: M,
    ) -> io::Result<Option<([u8; 32], Vec<EraPoolWitness>)>>
    where
        M: FnMut(&[u8; 32], &[u8; 32]) -> io::Result<[u8; 32]>,
    {
        if self.engine.has_open_stage() || self.engine.has_open_group() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to update pool Merkle witness index while a WAL stage or group is open",
            ));
        }
        if !self.pool_merkle_enabled || era_note_count == 0 {
            return Ok(None);
        }
        let _guard = self
            .pool_merkle_lock
            .lock()
            .map_err(|_| io::Error::other("pool Merkle index lock poisoned"))?;
        // Flush any newly committed hot-window notes in RAM (only when no stage or group is open).
        if self.engine.state().pq_pool_total_notes > self.pool_merkle_indexed_total {
            persist_pool_notes_from_state(
                &self.wal_path,
                self.engine.state(),
                self.pool_merkle_indexed_total,
            )?;
        }
        let era_base = u64::from(era) << POOL_MERKLE_DEPTH;
        pool_merkle_index::build_era_merkle_witnesses(
            &self.wal_path,
            era,
            era_note_count,
            local_positions,
            empty_roots,
            |local_pos| self.load_pq_pool_note_cm_cold_or_hot(era_base + local_pos),
            merge_pair,
        )
    }

    fn load_pq_pool_note_cm_cold_or_hot(&self, global_index: u64) -> io::Result<Option<[u8; 32]>> {
        let Some(raw) = self.load_pq_pool_note_cold_or_hot(global_index)? else {
            return Ok(None);
        };
        let Some(cm) = raw.get(..32) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt shielded-pool note shorter than 32-byte commitment",
            ));
        };
        let mut out = [0u8; 32];
        out.copy_from_slice(cm);
        Ok(Some(out))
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

fn unlink_pending_durably(pending: &Path, wal_path: &Path) -> io::Result<()> {
    match fs::remove_file(pending) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    xcr_durable_fs::sync_parent_dir(wal_path)
}

/// Finishes a group commit a crash interrupted (`13 H-04`).
///
/// V2 `.pending` files (`XCRPND02`) authenticate `(len_before, pre_tail, group_len, group)` with
/// SHA-256 and anchor against the pre-group WAL tail ending at `len_before`, so power loss that
/// leaves zero-filled or torn trailing blocks inside `[len_before .. len_before + group.len()]`
/// still completes the full atomic group instead of silently discarding `.pending` and leaving
/// half a seal group committed. Legacy V1 `.pending` files (`len_before[8] || group`) remain
/// backwards-supported.
fn recover_pending_group(wal_path: &Path, file: &mut File) -> io::Result<()> {
    let pending = group_pending_path(wal_path);
    let mut pending_file = match xcr_durable_fs::open_regular_nofollow(&pending) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut raw = Vec::new();
    pending_file.read_to_end(&mut raw)?;
    drop(pending_file);
    let wal_len = file.metadata()?.len();

    if raw.starts_with(&WAL_PENDING_V2_MAGIC) {
        let Ok(pending_v2) = decode_pending_wal_group_v2(&raw) else {
            let _ = unlink_pending_durably(&pending, wal_path);
            return Ok(());
        };
        let len_before = pending_v2.len_before;
        let pre_tail_len = usize::from(pending_v2.pre_tail_len);
        let group = pending_v2.group;
        let end = len_before.saturating_add(group.len() as u64);
        if wal_len < len_before || wal_len > end {
            let _ = unlink_pending_durably(&pending, wal_path);
            return Ok(());
        }
        let mut actual_tail = [0u8; WAL_FRAME_CHECKSUM_LEN];
        file.seek(SeekFrom::Start(len_before - pre_tail_len as u64))?;
        file.read_exact(&mut actual_tail[..pre_tail_len])?;
        if actual_tail[..pre_tail_len] != pending_v2.pre_tail[..pre_tail_len] {
            let _ = unlink_pending_durably(&pending, wal_path);
            return Ok(());
        }
        let already_complete = if wal_len == end {
            let mut got = vec![0u8; group.len()];
            file.seek(SeekFrom::Start(len_before))?;
            file.read_exact(&mut got)?;
            got == group
        } else {
            false
        };
        if !already_complete {
            file.set_len(len_before)?;
            file.seek(SeekFrom::Start(len_before))?;
            file.write_all(group)?;
            file.sync_data()?;
        }
        unlink_pending_durably(&pending, wal_path)?;
        return Ok(());
    }

    // Legacy V1 `.pending` format (`len_before[8] || group`).
    let Some(len_bytes) = raw.get(..8).and_then(|s| s.try_into().ok()) else {
        let _ = unlink_pending_durably(&pending, wal_path);
        return Ok(());
    };
    let len_before = u64::from_le_bytes(len_bytes);
    let group = &raw[8..];
    if group.is_empty()
        || len_before < WAL_MAGIC.len() as u64
        || !pending_group_matches_v1(file, wal_len, len_before, group)?
    {
        let _ = unlink_pending_durably(&pending, wal_path);
        return Ok(());
    }
    let end = len_before.saturating_add(group.len() as u64);
    let already_complete = if wal_len == end {
        let mut got = vec![0u8; group.len()];
        file.seek(SeekFrom::Start(len_before))?;
        file.read_exact(&mut got)?;
        got == group
    } else {
        false
    };
    if !already_complete {
        file.set_len(len_before)?;
        file.seek(SeekFrom::Start(len_before))?;
        file.write_all(group)?;
        file.sync_data()?;
    }
    unlink_pending_durably(&pending, wal_path)?;
    Ok(())
}

/// `true` when the bytes in `[len_before .. wal_len]` match a V1 pending group: either an exact
/// prefix of `group`, or a valid prefix followed by zero-filled blocks from power loss (`13 H-04`).
fn pending_group_matches_v1(
    file: &mut File,
    wal_len: u64,
    len_before: u64,
    group: &[u8],
) -> io::Result<bool> {
    let end = len_before.saturating_add(group.len() as u64);
    if wal_len < len_before || wal_len > end {
        return Ok(false);
    }
    let have = (wal_len - len_before) as usize;
    if have == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::Start(len_before))?;
    let mut got = vec![0u8; have];
    file.read_exact(&mut got)?;
    if got == group[..have] {
        return Ok(true);
    }
    let first_diff = got
        .iter()
        .zip(group[..have].iter())
        .position(|(a, b)| a != b)
        .unwrap_or(have);
    Ok(got[first_diff..].iter().all(|&b| b == 0))
}
