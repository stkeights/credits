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

//! Crash-safe, symlink-refusing storage and monotonic cursor indexing for stealth announcements
//! (`stealth_outputs_v2.bin`).
//!
//! - Validates every announcement through [`xcr_crypto::is_valid_stealth_announcement`]
//!   (Boundary Audit P2.1).
//! - Refuses symbolic links / reparse points at both `data_dir` and `stealth_outputs_v2.bin`,
//!   creates new files exclusively via [`xcr_secrets::create_new_owner_only_file`], syncs parent
//!   directories via [`xcr_durable_fs::sync_parent_dir`], and propagates every I/O error instead
//!   of swallowing failures (WAL Audit H-7).
//! - Supports single-flush batch writes for estate payouts (WAL Audit H-1) and `O(page)` cursor
//!   pagination (`StealthAnnouncementLog` + [`stealth_outputs_since`]) without the legacy
//!   `32,768`-output truncation cliff for `GetStealthOutputsSince` (`tag 246` / `tag 149`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use xcr_crypto::custody_codecs::{
    STEALTH_OUTPUT_V2_RECORD_BYTES, decode_stealth_output_v2_record,
    encode_stealth_output_v2_record_into,
};
pub use xcr_crypto::is_valid_stealth_announcement;
use xcr_primitives::Address;
pub use xcr_wire_protocol::rpc::{
    MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, clamp_stealth_outputs_since_max_items,
};

/// A stealth output announcement: `(ephemeral_pub, view_tag, kem_ciphertext)`.
pub type StealthAnnouncement = ([u8; 32], u8, Vec<u8>);

/// On-disk announcement record (`1,153` bytes, delegated to `xcr-crypto`):
/// `one_time_address (32) || ephemeral_pub (32) || view_tag (1) || ML-KEM-768 ciphertext (1,088)`.
pub const STEALTH_RECORD_BYTES: usize = STEALTH_OUTPUT_V2_RECORD_BYTES;

/// Hybrid stealth announcements. Earlier builds wrote a shorter record to a different file.
pub const STEALTH_OUTPUTS_FILE: &str = "stealth_outputs_v2.bin";

/// Number of fixed-size stealth records buffered per streaming disk read in
/// [`stealth_outputs_since_bounded`].
const DISK_SCAN_BATCH_RECORDS: usize = 64;

/// Maximum raw records scanned from disk during a single [`stealth_outputs_since`] RPC call
/// (`13 H-08` / `NODE-H2`: bounds per-request disk I/O to `<= ~4.5 MiB` even when a client supplies
/// a rare or absent `view_tag_filter`, returning `has_more = true` with a monotonically advancing
/// `next_seq` cursor instead of performing an unbounded full-file linear scan).
pub const MAX_STEALTH_SCAN_RECORDS_PER_QUERY: usize = 4_096;

/// A stealth announcement stamped with its append-only monotonic sequence number `seq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedStealthAnnouncement {
    pub seq: u64,
    pub one_time_address: Address,
    pub ephemeral_pub: [u8; 32],
    pub view_tag: u8,
    pub kem_ciphertext: Vec<u8>,
}

/// Paginated slice returned by [`StealthAnnouncementLog::query_since`] and
/// [`stealth_outputs_since`] to back `NodeRpcRequest::GetStealthOutputsSince` (`tag 246`) ->
/// `NodeRpcResponse::StealthOutputsSince` (`tag 149`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutputsPage {
    pub items: Vec<IndexedStealthAnnouncement>,
    pub next_seq: u64,
    pub total_seq: u64,
    pub has_more: bool,
}

/// Append-only in-memory sequence log + 256-bucket `view_tag` secondary index for stealth
/// announcements, free of any `32,768`-output truncation cap.
#[derive(Clone, Debug)]
pub struct StealthAnnouncementLog {
    entries: Vec<IndexedStealthAnnouncement>,
    by_view_tag: Box<[Vec<u64>; 256]>,
    /// Total fixed-size on-disk records already ingested by [`Self::open_from_dir`] /
    /// [`Self::sync_from_dir`], allowing `O(delta)` incremental tail synchronization.
    disk_records_scanned: u64,
}

impl Default for StealthAnnouncementLog {
    fn default() -> Self {
        Self::new()
    }
}

impl StealthAnnouncementLog {
    /// Creates an empty sequence log.
    pub fn new() -> Self {
        let by_view_tag: Vec<Vec<u64>> = (0..256).map(|_| Vec::new()).collect();
        let by_view_tag: Box<[Vec<u64>; 256]> = by_view_tag
            .into_boxed_slice()
            .try_into()
            .expect("256 view_tag buckets");
        Self {
            entries: Vec::new(),
            by_view_tag,
            disk_records_scanned: 0,
        }
    }

    /// Loads every valid announcement from `<data_dir>/stealth_outputs_v2.bin` in chronological
    /// append order with no `32,768`-entry cap, refusing symlinks.
    pub fn open_from_dir(data_dir: &Path) -> io::Result<Self> {
        let mut log = Self::new();
        let _ = log.sync_from_dir(data_dir)?;
        Ok(log)
    }

    /// Incrementally synchronizes any newly appended records from
    /// `<data_dir>/stealth_outputs_v2.bin` into this in-memory 256-bucket index (`13 H-08`),
    /// returning the number of newly indexed valid announcements.
    ///
    /// If the backing file was rewritten shorter than `disk_records_scanned`, rebuilds cleanly from
    /// offset `0`.
    pub fn sync_from_dir(&mut self, data_dir: &Path) -> io::Result<usize> {
        let Some(mut file) = open_stealth_outputs_for_read(data_dir)? else {
            return Ok(0);
        };
        let raw_len = file.metadata()?.len();
        let rec_len = STEALTH_RECORD_BYTES as u64;
        let clean_records = raw_len / rec_len;
        if clean_records < self.disk_records_scanned {
            *self = Self::new();
        }
        if clean_records == self.disk_records_scanned {
            return Ok(0);
        }
        let start_seq = self.disk_records_scanned;
        let start_offset = start_seq.checked_mul(rec_len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "stealth log disk cursor overflow",
            )
        })?;
        file.seek(SeekFrom::Start(start_offset))?;

        let mut buf = vec![0u8; DISK_SCAN_BATCH_RECORDS * STEALTH_RECORD_BYTES];
        let mut seq = start_seq;
        let mut added = 0usize;
        while seq < clean_records {
            let want_recs = ((clean_records - seq) as usize).min(DISK_SCAN_BATCH_RECORDS);
            let want_bytes = want_recs * STEALTH_RECORD_BYTES;
            file.read_exact(&mut buf[..want_bytes])?;
            for rec in buf[..want_bytes].as_chunks::<STEALTH_RECORD_BYTES>().0 {
                if let Some((addr, eph, vt, ct)) = decode_stealth_record(rec) {
                    self.push_with_seq(seq, addr, eph, vt, ct);
                    added += 1;
                }
                seq += 1;
            }
        }
        self.disk_records_scanned = clean_records;
        Ok(added)
    }

    /// Appends one validated announcement and returns its monotonic `seq`, or `None` if invalid.
    pub fn push(
        &mut self,
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        kem_ciphertext: Vec<u8>,
    ) -> Option<u64> {
        if !is_valid_stealth_announcement(&ephemeral_pub, &kem_ciphertext) {
            return None;
        }
        let seq = self.total_seq();
        self.push_with_seq(
            seq,
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        );
        Some(seq)
    }

    fn push_with_seq(
        &mut self,
        seq: u64,
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        kem_ciphertext: Vec<u8>,
    ) {
        self.by_view_tag[usize::from(view_tag)].push(seq);
        self.entries.push(IndexedStealthAnnouncement {
            seq,
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        });
    }

    /// Total number of announcements indexed (next monotonic sequence number to be assigned).
    #[inline]
    pub fn total_seq(&self) -> u64 {
        self.entries
            .last()
            .map_or(0, |last| last.seq.saturating_add(1))
            .max(self.disk_records_scanned)
    }

    /// Number of valid announcements stored in this log.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when no announcements have been recorded.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the announcement with sequence number `seq`, if present.
    pub fn get(&self, seq: u64) -> Option<&IndexedStealthAnnouncement> {
        let idx = self.entries.binary_search_by_key(&seq, |e| e.seq).ok()?;
        self.entries.get(idx)
    }

    /// Serves a chronological page starting at `from_seq`, optionally filtered by `view_tag_filter`,
    /// bounded by [`clamp_stealth_outputs_since_max_items`] (`<= 256`), including only outputs for
    /// which `is_live(&one_time_address)` is true.
    ///
    /// Complexity: `O(log N + page)` when filtered by `view_tag_filter` (via the 256-bucket
    /// secondary index) and `O(log N + page)` unfiltered.
    pub fn query_since(
        &self,
        from_seq: u64,
        view_tag_filter: Option<u8>,
        max_items: u16,
        mut is_live: impl FnMut(&Address) -> bool,
    ) -> StealthOutputsPage {
        let total_seq = self.total_seq();
        let limit = clamp_stealth_outputs_since_max_items(max_items);
        if from_seq >= total_seq {
            return StealthOutputsPage {
                items: Vec::new(),
                next_seq: total_seq,
                total_seq,
                has_more: false,
            };
        }

        let mut items = Vec::with_capacity(limit);
        let mut next_seq = from_seq;
        let mut has_more = false;

        match view_tag_filter {
            Some(vt) => {
                let bucket = &self.by_view_tag[usize::from(vt)];
                let start = bucket.partition_point(|&s| s < from_seq);
                for &seq in &bucket[start..] {
                    let Some(entry) = self.get(seq) else {
                        continue;
                    };
                    if !is_live(&entry.one_time_address) {
                        continue;
                    }
                    if items.len() < limit {
                        next_seq = entry.seq.saturating_add(1);
                        items.push(entry.clone());
                    } else {
                        has_more = true;
                        break;
                    }
                }
            }
            None => {
                let start = self.entries.partition_point(|e| e.seq < from_seq);
                for entry in &self.entries[start..] {
                    if !is_live(&entry.one_time_address) {
                        continue;
                    }
                    if items.len() < limit {
                        next_seq = entry.seq.saturating_add(1);
                        items.push(entry.clone());
                    } else {
                        has_more = true;
                        break;
                    }
                }
            }
        }

        if !has_more {
            next_seq = total_seq;
        }
        StealthOutputsPage {
            items,
            next_seq,
            total_seq,
            has_more,
        }
    }
}

#[cfg(windows)]
const WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

fn apply_nofollow(opts: &mut OpenOptions) {
    // Delegate exclusively to canonical `xcr_secrets::owner_only::unix_o_nofollow()` (`C-26a`):
    // avoids divergent Linux ARM/ARM64 (`O_DIRECT` = 0x10000 vs `O_NOFOLLOW` = 0x8000) and
    // PowerPC (`__O_SYNC` = 0x100000 vs `O_NOFOLLOW` = 0x8000) bugs.
    #[cfg(unix)]
    if let Some(nofollow) = xcr_secrets::owner_only::unix_o_nofollow() {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nofollow);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

fn ensure_safe_dir(data_dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(data_dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to follow symlink data_dir {}", data_dir.display()),
        )),
        Ok(meta) if meta.file_type().is_dir() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("data_dir {} is not a directory", data_dir.display()),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            xcr_secrets::create_owner_only_dir(data_dir)
        }
        Err(e) => Err(e),
    }
}

fn ensure_regular_or_missing(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to follow symlink at {}", path.display()),
        )),
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file at {}", path.display()),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn open_stealth_outputs_for_append(data_dir: &Path) -> io::Result<(File, bool)> {
    ensure_safe_dir(data_dir)?;
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    if !ensure_regular_or_missing(&path)? {
        match xcr_secrets::create_new_owner_only_file(&path) {
            Ok(file) => return Ok((file, true)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                // Lost a race to another opener; re-verify non-symlink below.
                ensure_regular_or_missing(&path)?;
            }
            Err(e) => return Err(e),
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).append(true);
    apply_nofollow(&mut opts);
    let file = opts.open(&path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok((file, false))
}

fn open_stealth_outputs_for_read(data_dir: &Path) -> io::Result<Option<File>> {
    match fs::symlink_metadata(data_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to follow symlink data_dir {}", data_dir.display()),
            ));
        }
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("data_dir {} is not a directory", data_dir.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    if !ensure_regular_or_missing(&path)? {
        return Ok(None);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_nofollow(&mut opts);
    let file = opts.open(&path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(Some(file))
}

fn encode_stealth_record_into(
    one_time_address: &Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    if !encode_stealth_output_v2_record_into(
        one_time_address,
        ephemeral_pub,
        view_tag,
        kem_ciphertext,
        out,
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid stealth announcement (non-canonical/low-order X25519 key or bad ML-KEM-768 ciphertext length)",
        ));
    }
    Ok(())
}

fn decode_stealth_record(rec: &[u8]) -> Option<(Address, [u8; 32], u8, Vec<u8>)> {
    decode_stealth_output_v2_record(rec)
}

fn write_batch_internal(
    data_dir: &Path,
    entries: &[(Address, StealthAnnouncement)],
    sync_now: bool,
) -> io::Result<Option<u64>> {
    if entries.is_empty() {
        return Ok(None);
    }
    let mut buf = Vec::with_capacity(entries.len().saturating_mul(STEALTH_RECORD_BYTES));
    for (addr, (eph, vt, ct)) in entries {
        encode_stealth_record_into(addr, eph, *vt, ct, &mut buf)?;
    }

    let (mut file, created) = open_stealth_outputs_for_append(data_dir)?;
    let raw_len = file.metadata()?.len();
    let rec_len = STEALTH_RECORD_BYTES as u64;
    let clean_len = (raw_len / rec_len) * rec_len;
    if clean_len < raw_len {
        file.set_len(clean_len)?;
        file.seek(SeekFrom::End(0))?;
    }
    let first_seq = clean_len / rec_len;
    let write_res = file
        .write_all(&buf)
        .and_then(|()| if sync_now { file.sync_data() } else { Ok(()) });
    if let Err(e) = write_res {
        // Roll back unsynced / partial records on either `write_all` or `sync_data` failure
        // (`13 L-01`) so failed batches never leak uncommitted announcements on disk.
        let _ = file.set_len(clean_len);
        return Err(e);
    }
    if created {
        xcr_durable_fs::sync_parent_dir(&data_dir.join(STEALTH_OUTPUTS_FILE))?;
    }
    Ok(Some(first_seq))
}

/// Appends one validated announcement to `<data_dir>/stealth_outputs_v2.bin` without a synchronous
/// `fdatasync`, returning its 0-based monotonic sequence index `seq` so the node event loop can
/// coalesce disk flushes via [`sync_stealth_announcements_file`]. Refuses symlinks and propagates
/// every I/O error.
pub fn append_stealth_announcement_nosync(
    data_dir: &Path,
    one_time_address: &Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
) -> io::Result<u64> {
    let entry = [(
        *one_time_address,
        (*ephemeral_pub, view_tag, kem_ciphertext.to_vec()),
    )];
    write_batch_internal(data_dir, &entry, false)?
        .ok_or_else(|| io::Error::other("empty stealth announcement batch"))
}

/// Appends a batch of validated announcements to `<data_dir>/stealth_outputs_v2.bin` in a single
/// contiguous write without syncing yet, returning the first assigned monotonic `seq`.
pub fn append_stealth_announcements_batch_nosync(
    data_dir: &Path,
    entries: &[(Address, StealthAnnouncement)],
) -> io::Result<Option<u64>> {
    write_batch_internal(data_dir, entries, false)
}

/// Appends a batch of validated announcements to `<data_dir>/stealth_outputs_v2.bin` in one
/// contiguous write + one `sync_data()` (`fsync`) instead of per-heir `fsync` (WAL Audit H-1).
pub fn append_stealth_announcements_batch(
    data_dir: &Path,
    entries: &[(Address, StealthAnnouncement)],
) -> io::Result<Option<u64>> {
    write_batch_internal(data_dir, entries, true)
}

/// Flushes pending OS page-cache writes on `<data_dir>/stealth_outputs_v2.bin` to stable storage.
/// Refuses symlinks and propagates I/O errors.
pub fn sync_stealth_announcements_file(data_dir: &Path) -> io::Result<()> {
    ensure_safe_dir(data_dir)?;
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    if !ensure_regular_or_missing(&path)? {
        return Ok(());
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    apply_nofollow(&mut opts);
    let file = opts.open(&path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    file.sync_data()
}

/// Appends one validated announcement to `<data_dir>/stealth_outputs_v2.bin` and syncs it,
/// returning its monotonic `seq`. Refuses symlinks and propagates I/O errors.
pub fn append_stealth_announcement(
    data_dir: &Path,
    one_time_address: &Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
) -> io::Result<u64> {
    let entry = [(
        *one_time_address,
        (*ephemeral_pub, view_tag, kem_ciphertext.to_vec()),
    )];
    write_batch_internal(data_dir, &entry, true)?
        .ok_or_else(|| io::Error::other("empty stealth announcement batch"))
}

/// Crash-safely rewrites `<data_dir>/stealth_outputs_v2.bin` via
/// [`xcr_durable_fs::replace_file_durably`] (exclusive random temp file + `fsync` + atomic rename
/// + parent dir `fsync`).
pub fn rewrite_stealth_announcements_durably(
    data_dir: &Path,
    entries: &[(Address, StealthAnnouncement)],
) -> io::Result<()> {
    ensure_safe_dir(data_dir)?;
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    ensure_regular_or_missing(&path)?;
    let mut buf = Vec::with_capacity(entries.len().saturating_mul(STEALTH_RECORD_BYTES));
    for (addr, (eph, vt, ct)) in entries {
        encode_stealth_record_into(addr, eph, *vt, ct, &mut buf)?;
    }
    xcr_durable_fs::replace_file_durably(&path, &buf)
}

/// Serves a chronological page from a pre-indexed [`StealthAnnouncementLog`] in `O(log N + page)`
/// via the 256-bucket `view_tag` secondary index (`13 H-08`).
pub fn stealth_outputs_since_indexed(
    log: &StealthAnnouncementLog,
    from_seq: u64,
    view_tag_filter: Option<u8>,
    max_items: u16,
    is_live: impl FnMut(&Address) -> bool,
) -> StealthOutputsPage {
    log.query_since(from_seq, view_tag_filter, max_items, is_live)
}

/// Streams a chronological page directly from `<data_dir>/stealth_outputs_v2.bin` starting at
/// `from_seq` (`O(page)` seek via `from_seq * STEALTH_RECORD_BYTES`, with zero `32,768`-output
/// truncation cap and a hard per-call scan budget of [`MAX_STEALTH_SCAN_RECORDS_PER_QUERY`]
/// records to prevent unbounded full-file linear scan DoS, `13 H-08`).
///
/// Serves `NodeRpcRequest::GetStealthOutputsSince` (`tag 246`) ->
/// `NodeRpcResponse::StealthOutputsSince` (`tag 149`).
pub fn stealth_outputs_since(
    data_dir: &Path,
    from_seq: u64,
    view_tag_filter: Option<u8>,
    max_items: u16,
    is_live: impl FnMut(&Address) -> bool,
) -> io::Result<StealthOutputsPage> {
    stealth_outputs_since_bounded(
        data_dir,
        from_seq,
        view_tag_filter,
        max_items,
        MAX_STEALTH_SCAN_RECORDS_PER_QUERY,
        is_live,
    )
}

/// Like [`stealth_outputs_since`], enforcing an explicit `max_scan_records` per-call disk scan
/// budget (`13 H-08`). If the scan budget is exhausted before `total_seq`, returns `has_more = true`
/// with `next_seq` advanced past every already-inspected record so callers make strict monotonic
/// progress without skipping any live matching output.
pub fn stealth_outputs_since_bounded(
    data_dir: &Path,
    from_seq: u64,
    view_tag_filter: Option<u8>,
    max_items: u16,
    max_scan_records: usize,
    mut is_live: impl FnMut(&Address) -> bool,
) -> io::Result<StealthOutputsPage> {
    let Some(mut file) = open_stealth_outputs_for_read(data_dir)? else {
        return Ok(StealthOutputsPage {
            items: Vec::new(),
            next_seq: 0,
            total_seq: 0,
            has_more: false,
        });
    };
    let rec_len = STEALTH_RECORD_BYTES as u64;
    let total_seq = file.metadata()?.len() / rec_len;
    let limit = clamp_stealth_outputs_since_max_items(max_items);
    if from_seq >= total_seq {
        return Ok(StealthOutputsPage {
            items: Vec::new(),
            next_seq: total_seq,
            total_seq,
            has_more: false,
        });
    }

    let start_offset = from_seq.checked_mul(rec_len).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "stealth sequence cursor overflow",
        )
    })?;
    file.seek(SeekFrom::Start(start_offset))?;

    let scan_budget = max_scan_records.max(1);
    let mut items = Vec::with_capacity(limit);
    let mut next_seq = from_seq;
    let mut has_more = false;
    let mut buf = vec![0u8; DISK_SCAN_BATCH_RECORDS * STEALTH_RECORD_BYTES];
    let mut seq = from_seq;
    let mut scanned = 0usize;

    'scan: while seq < total_seq {
        let budget_left = scan_budget.saturating_sub(scanned);
        if budget_left == 0 {
            has_more = true;
            next_seq = seq;
            break 'scan;
        }
        let want_recs = ((total_seq - seq) as usize)
            .min(DISK_SCAN_BATCH_RECORDS)
            .min(budget_left);
        let want_bytes = want_recs * STEALTH_RECORD_BYTES;
        file.read_exact(&mut buf[..want_bytes])?;
        for rec in buf[..want_bytes].as_chunks::<STEALTH_RECORD_BYTES>().0 {
            let cur_seq = seq;
            seq += 1;
            scanned += 1;
            if let Some(vt) = view_tag_filter
                && rec[64] != vt
            {
                continue;
            }
            let Some((addr, eph, vt, ct)) = decode_stealth_record(rec) else {
                continue;
            };
            if !is_live(&addr) {
                continue;
            }
            if items.len() < limit {
                next_seq = cur_seq.saturating_add(1);
                items.push(IndexedStealthAnnouncement {
                    seq: cur_seq,
                    one_time_address: addr,
                    ephemeral_pub: eph,
                    view_tag: vt,
                    kem_ciphertext: ct,
                });
            } else {
                has_more = true;
                break 'scan;
            }
        }
    }

    if !has_more {
        next_seq = total_seq;
    }
    Ok(StealthOutputsPage {
        items,
        next_seq,
        total_seq,
        has_more,
    })
}
