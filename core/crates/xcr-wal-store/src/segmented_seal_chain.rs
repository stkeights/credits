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

//! Append-only, segmented, indexed seal-chain & handover log ([`SegmentedSealChainLog`],
//! `[S2-EXIST-5]`) with bounded LRU caching and verified Suite-`0x04` recursive light-client
//! checkpoint anchor compaction.
//!
//! Eliminates all four Year-1,000 failure modes of monolithic `seal_chain.bin`:
//! 1. **Zero 2× RAM duplication**: each epoch link/handover is stored once on disk and indexed by
//!    a 24-byte `SealChainIndexEntry` (~8.7 MB RAM for 1,000 years of daily handovers vs 38.4 GB).
//! 2. **Zero daily full-file rewrites**: appends write one checksummed record to the active
//!    segment file (`seg-NNNNNN.bin`) and one 32-byte index entry to `seal_chain.idx` (`O(1)`).
//! 3. **Zero 19.2 GB per-packet clone DoS**: [`SegmentedSealChainLog::read_range_page`] serves
//!    exact requested epoch slices directly from segment offsets up to `max_bytes` (e.g., 48 KiB).
//! 4. **Sub-1 MB Year-1,000 sync**: [`SegmentedSealChainLog::store_recursive_checkpoint_anchor`]
//!    and [`SegmentedSealChainLog::compact_behind_recursive_anchor`] persist verified Suite-`0x04`
//!    recursive checkpoints (`VerifiedEpochCheckpoint` / `RecursiveLightClientCheckpoint`) and
//!    retire historical handover segments behind them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use xcr_durable_fs::{
    is_symlink_or_reparse, open_or_create_rw_nofollow, open_regular_nofollow, open_rw_nofollow,
    read_regular_nofollow, replace_file_durably, sync_parent_dir,
};
use xcr_state::disk_formats::{
    DiskFormatError, SEAL_INDEX_ENTRY_BYTES, SEAL_INDEX_OP_REMOVE, SEAL_INDEX_OP_TRUNCATE_FROM,
    SEAL_INDEX_OP_UPSERT, SEAL_SEGMENT_RECORD_CHECKSUM_BYTES, SEAL_SEGMENT_RECORD_HEADER_BYTES,
    SEAL_SEGMENT_RECORD_MAGIC, decode_recursive_anchors as decode_recursive_anchors_proto,
    decode_seal_index_entry, decode_seal_segment_record_frame,
    encode_recursive_anchors as encode_recursive_anchors_proto, encode_seal_index_entry,
    encode_seal_segment_record_frame,
};

pub use xcr_state::disk_formats::{
    MAX_RECURSIVE_ANCHOR_BYTES, MAX_SEAL_CHAIN_SEGMENT_RECORD_BYTES as MAX_SEAL_CHAIN_RECORD_BYTES,
    RECURSIVE_ANCHORS_FILE_NAME, RECURSIVE_ANCHORS_MAGIC, RecursiveCheckpointAnchorRecord,
    SEAL_INDEX_FILE_NAME, SEAL_INDEX_MAGIC, SealChainIndexEntry, SealChainRecordKind,
};

/// Default maximum size of one segment file (`64 MiB`).
pub const DEFAULT_SEAL_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
/// Default number of recent records cached in RAM (`256` entries ≈ ~13 MB worst-case).
pub const DEFAULT_SEAL_LRU_ENTRIES: usize = 256;
/// Hard retention cap on persisted Suite-`0x04` recursive checkpoint anchors in `XCRRCA01`,
/// preventing unbounded disk growth and OOM on load (`RB3-CRIT-04`).
pub const MAX_RECURSIVE_ANCHORS: usize = 64;
/// Hard byte cap on `XCRRCA01` on disk before decoding (`MAX_RECURSIVE_ANCHORS` entries plus
/// envelope framing overhead).
const MAX_RECURSIVE_ANCHORS_FILE_BYTES: u64 =
    (MAX_RECURSIVE_ANCHORS as u64) * (MAX_RECURSIVE_ANCHOR_BYTES as u64 + 256) + 1024;
/// Maximum trailing zero-filled tail scanned in `seal_chain.idx` (`4 MiB`, `DA-C1-3`) so
/// pre-allocated OS zero blocks at EOF truncate cleanly without unbounded disk scans.
const MAX_INDEX_ZERO_TAIL_SCAN_BYTES: u64 = 4 * 1024 * 1024;

/// Streams `[from_offset..file_len)` in `64 KiB` chunks and returns `Ok(true)` iff every
/// remaining byte is `0` and the tail is within [`MAX_INDEX_ZERO_TAIL_SCAN_BYTES`].
fn remaining_bytes_are_all_zero(
    file: &mut File,
    from_offset: u64,
    file_len: u64,
) -> io::Result<bool> {
    let mut remaining = file_len.saturating_sub(from_offset);
    if remaining == 0 {
        return Ok(true);
    }
    if remaining > MAX_INDEX_ZERO_TAIL_SCAN_BYTES {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(from_offset))?;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        file.read_exact(&mut buf[..want])?;
        if buf[..want].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        remaining -= want as u64;
    }
    Ok(true)
}

#[inline]
fn disk_format_err(err: DiskFormatError) -> io::Error {
    match err {
        DiskFormatError::InvalidInput(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
        DiskFormatError::InvalidData(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
    }
}

/// Configuration for [`SegmentedSealChainLog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentedSealChainConfig {
    /// Target maximum byte size per segment file (`seg-NNNNNN.bin`) before rotating.
    pub max_segment_bytes: u64,
    /// Maximum number of decoded records kept hot in the in-memory LRU cache.
    pub max_cached_entries: usize,
    /// Whether every append calls `sync_data()` immediately (`true` by default for consensus safety).
    pub sync_on_write: bool,
}

impl Default for SegmentedSealChainConfig {
    fn default() -> Self {
        Self {
            max_segment_bytes: DEFAULT_SEAL_SEGMENT_BYTES,
            max_cached_entries: DEFAULT_SEAL_LRU_ENTRIES,
            sync_on_write: true,
        }
    }
}

/// One decoded record retrieved from [`SegmentedSealChainLog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealChainRecord {
    pub epoch: u64,
    pub kind: SealChainRecordKind,
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// Bounded paginated range response returned by [`SegmentedSealChainLog::read_range_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealChainRangePage {
    pub items: Vec<SealChainRecord>,
    pub next_epoch: Option<u64>,
    pub has_more: bool,
    pub total_entries: u64,
}

/// Operational statistics for [`SegmentedSealChainLog`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SegmentedSealChainStats {
    pub live_entries: usize,
    pub active_segment_id: u32,
    pub segment_count: usize,
    pub total_segment_bytes: u64,
    pub cached_entries: usize,
    pub recursive_anchor_count: usize,
}

/// Append-only, segmented, offset-indexed seal-chain store with bounded LRU caching and
/// Suite-`0x04` recursive checkpoint compaction.
pub struct SegmentedSealChainLog {
    dir: PathBuf,
    config: SegmentedSealChainConfig,
    index: BTreeMap<u64, SealChainIndexEntry>,
    index_file: File,
    active_segment_id: u32,
    active_segment_file: File,
    active_segment_bytes: u64,
    cache: VecDeque<(u64, SealChainRecord)>,
    recursive_anchors: Vec<RecursiveCheckpointAnchorRecord>,
}

fn segment_path(dir: &Path, seg_id: u32) -> PathBuf {
    dir.join(format!("seg-{seg_id:06}.bin"))
}

fn index_path(dir: &Path) -> PathBuf {
    dir.join(SEAL_INDEX_FILE_NAME)
}

fn anchors_path(dir: &Path) -> PathBuf {
    dir.join(RECURSIVE_ANCHORS_FILE_NAME)
}

fn read_verified_record_at(
    dir: &Path,
    expected_epoch: u64,
    entry: SealChainIndexEntry,
) -> io::Result<SealChainRecord> {
    if entry.payload_len as usize > MAX_SEAL_CHAIN_RECORD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "indexed seal record length exceeds bound",
        ));
    }
    let frame_len = SEAL_SEGMENT_RECORD_HEADER_BYTES
        + entry.payload_len as usize
        + SEAL_SEGMENT_RECORD_CHECKSUM_BYTES;
    let mut f = open_regular_nofollow(&segment_path(dir, entry.segment_id))?;
    f.seek(SeekFrom::Start(entry.offset))?;
    let mut frame = vec![0u8; frame_len];
    f.read_exact(&mut frame)?;

    let decoded = decode_seal_segment_record_frame(&frame).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{err} at seg {} offset {}", entry.segment_id, entry.offset),
        )
    })?;
    if decoded.epoch != expected_epoch
        || decoded.kind != entry.kind
        || decoded.payload.len() != entry.payload_len as usize
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "seal chain index does not match segment frame header",
        ));
    }
    Ok(SealChainRecord {
        epoch: decoded.epoch,
        kind: decoded.kind,
        flags: decoded.flags,
        payload: decoded.payload.to_vec(),
    })
}

fn parse_segment_filename(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("seg-")?.strip_suffix(".bin")?;
    rest.parse::<u32>().ok()
}

/// Validates every `XSCL` frame in one segment file (`seg-NNNNNN.bin`), failing closed on any
/// bad magic, bad CRC, or mid-file/finalized-segment truncation. Only an incomplete trailing
/// torn tail at EOF of the active segment strictly past `required_end` may be truncated cleanly.
fn validate_segment_file(
    seg_path: &Path,
    seg_id: u32,
    is_active: bool,
    required_end: u64,
    sync_on_write: bool,
) -> io::Result<u64> {
    let mut file = if is_active {
        open_rw_nofollow(seg_path)?
    } else {
        open_regular_nofollow(seg_path)?
    };
    let seg_len = file.metadata()?.len();
    if seg_len < required_end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "seal chain segment seg-{seg_id:06}.bin truncated ({seg_len} < indexed end {required_end})"
            ),
        ));
    }
    let min_frame = (SEAL_SEGMENT_RECORD_HEADER_BYTES + SEAL_SEGMENT_RECORD_CHECKSUM_BYTES) as u64;
    let mut off = 0u64;
    let mut hdr = [0u8; SEAL_SEGMENT_RECORD_HEADER_BYTES];
    let mut frame_buf = Vec::with_capacity(512);
    let mut truncate_to: Option<u64> = None;

    while off < seg_len {
        let remaining = seg_len - off;
        if remaining < SEAL_SEGMENT_RECORD_HEADER_BYTES as u64 {
            if is_active && off >= required_end {
                truncate_to = Some(off);
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "truncated XSCL header at seg-{seg_id:06}.bin offset {off} (len {seg_len})"
                ),
            ));
        }
        file.seek(SeekFrom::Start(off))?;
        file.read_exact(&mut hdr)?;

        let magic_ok = hdr[0..4] == SEAL_SEGMENT_RECORD_MAGIC;
        let kind_ok = SealChainRecordKind::from_u8(hdr[12]).is_some();
        let payload_len = u32::from_le_bytes([hdr[14], hdr[15], hdr[16], hdr[17]]) as usize;
        let len_ok = payload_len <= MAX_SEAL_CHAIN_RECORD_BYTES;
        if !magic_ok || !kind_ok || !len_ok {
            // `DA-C1-3`: Every byte at `off >= required_end` in the active segment is strictly
            // unindexed / uncommitted (no entry in `seal_chain.idx` references `>= required_end`).
            // Truncate ANY torn uncommitted `XSCL` header (partial magic, torn kind, torn length,
            // or zero-filled page) cleanly while keeping finalized segments and indexed offsets
            // strictly fail-closed.
            if is_active && off >= required_end {
                truncate_to = Some(off);
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "corrupt XSCL frame header at seg-{seg_id:06}.bin offset {off}; refusing to truncate"
                ),
            ));
        }

        let Some(frame_len_u64) = min_frame.checked_add(payload_len as u64) else {
            if is_active && off >= required_end {
                truncate_to = Some(off);
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("XSCL frame length overflow at seg-{seg_id:06}.bin offset {off}"),
            ));
        };
        let Some(frame_end) = off.checked_add(frame_len_u64) else {
            if is_active && off >= required_end {
                truncate_to = Some(off);
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("XSCL frame offset overflow at seg-{seg_id:06}.bin offset {off}"),
            ));
        };
        if frame_end > seg_len {
            if is_active && off >= required_end {
                truncate_to = Some(off);
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "truncated XSCL frame body at seg-{seg_id:06}.bin offset {off} (expected end {frame_end}, len {seg_len})"
                ),
            ));
        }

        let frame_len = frame_len_u64 as usize;
        frame_buf.clear();
        frame_buf.extend_from_slice(&hdr);
        frame_buf.resize(frame_len, 0);
        file.read_exact(&mut frame_buf[SEAL_SEGMENT_RECORD_HEADER_BYTES..])?;

        if let Err(err) = decode_seal_segment_record_frame(&frame_buf) {
            // `HI-18` + `DA-C1-3`: On multi-sector NVMe power loss, later sectors (including
            // trailing checksum bytes or pre-allocated zero pages) can reach media out of order.
            // Truncate any checksum-failing unindexed frame strictly past `required_end` in the
            // active segment (`is_active && off >= required_end`), while keeping all indexed
            // records and finalized segments strictly fail-closed.
            if is_active && off >= required_end {
                truncate_to = Some(off);
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "corrupt XSCL frame at seg-{seg_id:06}.bin offset {off}: {err}; refusing to truncate"
                ),
            ));
        }
        off = frame_end;
    }

    if let Some(clean_len) = truncate_to {
        file.set_len(clean_len)?;
        if sync_on_write {
            file.sync_data()?;
        }
        Ok(clean_len)
    } else {
        Ok(seg_len)
    }
}

impl SegmentedSealChainLog {
    /// Opens or creates a segmented seal-chain log in `dir`, replaying `seal_chain.idx` and
    /// verifying segment frames.
    ///
    /// Only incomplete trailing torn writes at EOF of `seal_chain.idx` or unindexed trailing
    /// torn bytes at EOF of the active segment are truncated cleanly; ANY corruption, bad magic,
    /// or bad checksum in the middle of `seal_chain.idx`, in an indexed record, or anywhere in an
    /// earlier finalized segment fails closed with [`io::ErrorKind::InvalidData`] without
    /// truncating valid chain history.
    pub fn open(dir: impl AsRef<Path>, config: SegmentedSealChainConfig) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        if matches!(is_symlink_or_reparse(&dir), Ok(true)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to open SegmentedSealChainLog through symbolic link or reparse point",
            ));
        }
        fs::create_dir_all(&dir)?;

        let idx_path = index_path(&dir);
        let idx_existed = match is_symlink_or_reparse(&idx_path) {
            Ok(true) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to open seal_chain.idx through symbolic link or reparse point",
                ));
            }
            Ok(false) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let mut index_file = open_or_create_rw_nofollow(&idx_path)?;

        let mut index: BTreeMap<u64, SealChainIndexEntry> = BTreeMap::new();
        let mut max_seg_id: u32 = 0;

        let idx_len = index_file.metadata()?.len();
        if idx_len == 0 {
            index_file.write_all(&SEAL_INDEX_MAGIC)?;
            if config.sync_on_write {
                index_file.sync_data()?;
            }
            if !idx_existed {
                sync_parent_dir(&idx_path)?;
            }
        } else {
            if idx_len < SEAL_INDEX_MAGIC.len() as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "seal_chain.idx shorter than magic header",
                ));
            }
            let mut magic = [0u8; 8];
            index_file.seek(SeekFrom::Start(0))?;
            index_file.read_exact(&mut magic)?;
            if magic != SEAL_INDEX_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid seal_chain.idx header magic",
                ));
            }
            let mut clean_len = SEAL_INDEX_MAGIC.len() as u64;
            let mut raw_entry = [0u8; SEAL_INDEX_ENTRY_BYTES];
            let mut truncate_zero_tail = false;
            while clean_len + SEAL_INDEX_ENTRY_BYTES as u64 <= idx_len {
                index_file.read_exact(&mut raw_entry)?;
                let entry_end = clean_len + SEAL_INDEX_ENTRY_BYTES as u64;
                match decode_seal_index_entry(&raw_entry) {
                    Some((op, epoch, entry)) => match op {
                        SEAL_INDEX_OP_UPSERT => {
                            max_seg_id = max_seg_id.max(entry.segment_id);
                            index.insert(epoch, entry);
                            clean_len = entry_end;
                        }
                        SEAL_INDEX_OP_REMOVE => {
                            index.remove(&epoch);
                            clean_len = entry_end;
                        }
                        SEAL_INDEX_OP_TRUNCATE_FROM => {
                            index.retain(|&ep, _| ep < epoch);
                            clean_len = entry_end;
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "unknown seal_chain.idx op {op} at byte offset {clean_len}"
                                ),
                            ));
                        }
                    },
                    None => {
                        // `HI-18` + `DA-C1-3`: Recover cleanly from:
                        // 1. A single checksum-failing torn trailing entry strictly at EOF
                        //    (`entry_end == idx_len`), OR
                        // 2. A multi-entry zero-filled EOF tail (or single torn entry immediately
                        //    preceding all-zero pre-allocated pages up to EOF, verified byte-for-
                        //    byte via streaming `remaining_bytes_are_all_zero`).
                        // Any mid-file corruption (where non-zero bytes follow `entry_end`) MUST
                        // fail closed rather than silently truncating valid chain history.
                        if entry_end == idx_len
                            || remaining_bytes_are_all_zero(&mut index_file, entry_end, idx_len)?
                        {
                            truncate_zero_tail = true;
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "corrupt seal_chain.idx entry at byte offset {clean_len} (file len {idx_len}); refusing to truncate chain history"
                            ),
                        ));
                    }
                }
            }
            let tail_rem = idx_len.saturating_sub(clean_len);
            if tail_rem > 0 && (truncate_zero_tail || tail_rem < SEAL_INDEX_ENTRY_BYTES as u64) {
                index_file.set_len(clean_len)?;
                if config.sync_on_write {
                    index_file.sync_data()?;
                }
            }
            index_file.seek(SeekFrom::End(0))?;
        }

        // Detect all segment IDs present on disk and compute required indexed extents per segment.
        let mut disk_segments: BTreeSet<u32> = BTreeSet::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                if let Ok(name) = ent.file_name().into_string()
                    && let Some(sid) = parse_segment_filename(&name)
                {
                    max_seg_id = max_seg_id.max(sid);
                    disk_segments.insert(sid);
                }
            }
        }
        let mut required_end_by_seg: BTreeMap<u32, u64> = BTreeMap::new();
        let frame_overhead =
            (SEAL_SEGMENT_RECORD_HEADER_BYTES + SEAL_SEGMENT_RECORD_CHECKSUM_BYTES) as u64;
        for (&epoch, &entry) in &index {
            if !disk_segments.contains(&entry.segment_id) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "seal_chain.idx references missing segment seg-{:06}.bin for epoch {epoch}",
                        entry.segment_id
                    ),
                ));
            }
            let Some(end) = entry
                .offset
                .checked_add(frame_overhead)
                .and_then(|v| v.checked_add(u64::from(entry.payload_len)))
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("seal_chain.idx offset overflow for epoch {epoch}"),
                ));
            };
            let slot = required_end_by_seg.entry(entry.segment_id).or_insert(0);
            *slot = (*slot).max(end);
        }

        // Validate every finalized segment strictly and allow torn-tail truncation ONLY at the
        // unindexed EOF of the active segment.
        for &sid in &disk_segments {
            let sp = segment_path(&dir, sid);
            let is_active = sid == max_seg_id;
            let req_end = required_end_by_seg.get(&sid).copied().unwrap_or(0);
            let _ = validate_segment_file(&sp, sid, is_active, req_end, config.sync_on_write)?;
        }

        let active_seg_path = segment_path(&dir, max_seg_id);
        let seg_existed = match is_symlink_or_reparse(&active_seg_path) {
            Ok(true) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to open active seal chain segment through symbolic link or reparse point",
                ));
            }
            Ok(false) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let mut active_segment_file = open_or_create_rw_nofollow(&active_seg_path)?;
        let active_segment_bytes = active_segment_file.metadata()?.len();
        active_segment_file.seek(SeekFrom::End(0))?;
        if !seg_existed {
            sync_parent_dir(&active_seg_path)?;
        }

        let anchors_file = anchors_path(&dir);
        let recursive_anchors =
            match read_regular_nofollow(&anchors_file, MAX_RECURSIVE_ANCHORS_FILE_BYTES) {
                Ok(bytes) => {
                    let mut decoded =
                        decode_recursive_anchors_proto(&bytes).map_err(disk_format_err)?;
                    if decoded.len() > MAX_RECURSIVE_ANCHORS {
                        decoded.sort_by_key(|a| (a.to_epoch, a.from_epoch));
                        let excess = decoded.len() - MAX_RECURSIVE_ANCHORS;
                        decoded.drain(..excess);
                    }
                    decoded
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(e),
            };

        Ok(Self {
            dir,
            config,
            index,
            index_file,
            active_segment_id: max_seg_id,
            active_segment_file,
            active_segment_bytes,
            cache: VecDeque::with_capacity(config.max_cached_entries),
            recursive_anchors,
        })
    }

    fn rotate_segment_if_needed(&mut self, incoming_bytes: u64) -> io::Result<()> {
        if self.active_segment_bytes == 0
            || self.active_segment_bytes.saturating_add(incoming_bytes)
                <= self.config.max_segment_bytes
        {
            return Ok(());
        }
        let next_id = self
            .active_segment_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("seal chain segment ID overflow"))?;
        let next_path = segment_path(&self.dir, next_id);
        let next_file = open_or_create_rw_nofollow(&next_path)?;
        if self.config.sync_on_write {
            next_file.sync_data()?;
        }
        sync_parent_dir(&next_path)?;
        self.active_segment_id = next_id;
        self.active_segment_file = next_file;
        self.active_segment_bytes = 0;
        Ok(())
    }

    fn cache_put(&mut self, rec: SealChainRecord) {
        if self.config.max_cached_entries == 0 {
            return;
        }
        if let Some(pos) = self.cache.iter().position(|(ep, _)| *ep == rec.epoch) {
            self.cache.remove(pos);
        }
        while self.cache.len() >= self.config.max_cached_entries {
            self.cache.pop_front();
        }
        self.cache.push_back((rec.epoch, rec));
    }

    fn cache_get(&mut self, epoch: u64) -> Option<SealChainRecord> {
        let pos = self.cache.iter().position(|(ep, _)| *ep == epoch)?;
        let item = self.cache.remove(pos)?;
        let rec = item.1.clone();
        self.cache.push_back(item);
        Some(rec)
    }

    /// Appends (or upgrades, e.g., `CertifiedLink` -> `HandoverLink`) the record for `epoch` in
    /// `O(1)` time with zero full-file rewrites (`[S2-EXIST-5]`).
    pub fn append_record(
        &mut self,
        epoch: u64,
        kind: SealChainRecordKind,
        flags: u8,
        payload: &[u8],
    ) -> io::Result<()> {
        let frame = encode_seal_segment_record_frame(epoch, kind, flags, payload)
            .map_err(disk_format_err)?;
        self.rotate_segment_if_needed(frame.len() as u64)?;

        let offset = self.active_segment_bytes;
        let seg_id = self.active_segment_id;
        let payload_len = payload.len() as u32;

        // 1. Write & sync segment record BEFORE updating index so index never points to unwritten bytes.
        let write_seg = self.active_segment_file.write_all(&frame).and_then(|()| {
            if self.config.sync_on_write {
                self.active_segment_file.sync_data()
            } else {
                Ok(())
            }
        });
        if let Err(e) = write_seg {
            let _ = self.active_segment_file.set_len(offset);
            let _ = self.active_segment_file.seek(SeekFrom::Start(offset));
            return Err(e);
        }
        self.active_segment_bytes = self.active_segment_bytes.saturating_add(frame.len() as u64);

        // 2. Append fixed 32-byte index entry & sync.
        let idx_entry = encode_seal_index_entry(
            SEAL_INDEX_OP_UPSERT,
            epoch,
            kind as u8,
            flags,
            seg_id,
            offset,
            payload_len,
        );
        let idx_len_before = self.index_file.metadata()?.len();
        let write_idx = self.index_file.write_all(&idx_entry).and_then(|()| {
            if self.config.sync_on_write {
                self.index_file.sync_data()
            } else {
                Ok(())
            }
        });
        if let Err(e) = write_idx {
            let _ = self.index_file.set_len(idx_len_before);
            let _ = self.index_file.seek(SeekFrom::End(0));
            return Err(e);
        }

        self.index.insert(
            epoch,
            SealChainIndexEntry {
                kind,
                flags,
                segment_id: seg_id,
                offset,
                payload_len,
            },
        );
        self.cache_put(SealChainRecord {
            epoch,
            kind,
            flags,
            payload: payload.to_vec(),
        });
        Ok(())
    }

    /// Reads the verified record for `epoch` in `O(1)` (LRU hit or single indexed disk seek).
    pub fn get_record(&mut self, epoch: u64) -> io::Result<Option<SealChainRecord>> {
        let Some(&entry) = self.index.get(&epoch) else {
            return Ok(None);
        };
        if let Some(hit) = self.cache_get(epoch) {
            return Ok(Some(hit));
        }
        let rec = read_verified_record_at(&self.dir, epoch, entry)?;
        self.cache_put(rec.clone());
        Ok(Some(rec))
    }

    /// Serves a bounded slice of records in `[start_epoch, end_epoch_inclusive]` up to `max_bytes`
    /// and `max_items` directly from disk via offset index (`O(page)` RAM, **ZERO** full-chain
    /// cloning per sync packet `[S2-EXIST-5]`).
    pub fn read_range_page(
        &mut self,
        start_epoch: u64,
        end_epoch_inclusive: u64,
        max_bytes: usize,
        max_items: usize,
    ) -> io::Result<SealChainRangePage> {
        let total_entries = self.index.len() as u64;
        if start_epoch > end_epoch_inclusive || max_items == 0 {
            return Ok(SealChainRangePage {
                items: Vec::new(),
                next_epoch: None,
                has_more: false,
                total_entries,
            });
        }

        let candidates: Vec<(u64, SealChainIndexEntry)> = self
            .index
            .range(start_epoch..=end_epoch_inclusive)
            .map(|(&ep, &ent)| (ep, ent))
            .collect();

        let mut items = Vec::new();
        let mut used_bytes = 0usize;
        let mut next_epoch = None;
        let mut has_more = false;

        for (ep, ent) in candidates {
            let entry_bytes = ent.payload_len as usize;
            if items.len() >= max_items
                || (!items.is_empty() && used_bytes.saturating_add(entry_bytes) > max_bytes)
            {
                next_epoch = Some(ep);
                has_more = true;
                break;
            }
            let rec = match self.cache_get(ep) {
                Some(hit) => hit,
                None => {
                    let loaded = read_verified_record_at(&self.dir, ep, ent)?;
                    self.cache_put(loaded.clone());
                    loaded
                }
            };
            used_bytes = used_bytes.saturating_add(rec.payload.len());
            items.push(rec);
        }

        Ok(SealChainRangePage {
            items,
            next_epoch,
            has_more,
            total_entries,
        })
    }

    /// Drops interior epochs strictly in `(from_epoch_exclusive, to_epoch_exclusive)` from the
    /// index without rewriting historical handover segments, deleting any fully unreferenced
    /// older segment files on disk.
    pub fn prune_interior_range(
        &mut self,
        from_epoch_exclusive: u64,
        to_epoch_exclusive: u64,
    ) -> io::Result<usize> {
        if from_epoch_exclusive.saturating_add(1) >= to_epoch_exclusive {
            return Ok(0);
        }
        let victims: Vec<u64> = self
            .index
            .range((from_epoch_exclusive + 1)..to_epoch_exclusive)
            .map(|(&ep, _)| ep)
            .collect();
        if victims.is_empty() {
            return Ok(0);
        }
        let mut batch = Vec::with_capacity(victims.len() * SEAL_INDEX_ENTRY_BYTES);
        for &ep in &victims {
            batch.extend_from_slice(&encode_seal_index_entry(
                SEAL_INDEX_OP_REMOVE,
                ep,
                0,
                0,
                0,
                0,
                0,
            ));
        }
        self.index_file.write_all(&batch)?;
        if self.config.sync_on_write {
            self.index_file.sync_data()?;
        }
        for &ep in &victims {
            self.index.remove(&ep);
        }
        self.cache.retain(|(ep, _)| self.index.contains_key(ep));
        self.gc_unreferenced_segments();
        Ok(victims.len())
    }

    /// Crash-recovery helper (`[CRIT-3]`): drops every entry with `epoch >= active_epoch` so an
    /// uncommitted tail seal left behind by a crash before `ledger.commit_group()` is cleanly
    /// removed on restart.
    pub fn truncate_from_epoch(&mut self, active_epoch: u64) -> io::Result<usize> {
        let count = self.index.range(active_epoch..).count();
        if count == 0 {
            return Ok(0);
        }
        let entry =
            encode_seal_index_entry(SEAL_INDEX_OP_TRUNCATE_FROM, active_epoch, 0, 0, 0, 0, 0);
        self.index_file.write_all(&entry)?;
        if self.config.sync_on_write {
            self.index_file.sync_data()?;
        }
        self.index.retain(|&ep, _| ep < active_epoch);
        self.cache.retain(|(ep, _)| *ep < active_epoch);
        self.gc_unreferenced_segments();
        Ok(count)
    }

    /// Atomically adopts a strictly-ascending range of verified seal-chain records starting at
    /// `first_adopted = records[0].epoch`.
    ///
    /// Preserves all prior trusted epochs `< first_adopted` untouched while truncating ALL
    /// existing entries `>= first_adopted` (NOT `last_adopted`), ensuring sparse handover or
    /// fork-convergence adoptions cleanly remove stale divergent interior epochs without losing
    /// prior anchored history.
    pub fn adopt(&mut self, records: &[SealChainRecord]) -> io::Result<usize> {
        if records.is_empty() {
            return Ok(0);
        }
        let mut prev_epoch: Option<u64> = None;
        for rec in records {
            if rec.payload.len() > MAX_SEAL_CHAIN_RECORD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "adopted seal chain record exceeds maximum byte bound",
                ));
            }
            if let Some(prev) = prev_epoch
                && rec.epoch <= prev
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "adopted seal chain records must have strictly ascending epochs",
                ));
            }
            prev_epoch = Some(rec.epoch);
        }

        let first_adopted = records[0].epoch;
        let _ = self.truncate_from_epoch(first_adopted)?;
        for rec in records {
            self.append_record(rec.epoch, rec.kind, rec.flags, &rec.payload)?;
        }
        Ok(records.len())
    }

    /// Durably stores a verified Suite-`0x04` recursive light-client checkpoint anchor
    /// (`VerifiedEpochCheckpoint` / `RecursiveLightClientCheckpoint`, `[S2-EXIST-5]`).
    pub fn store_recursive_checkpoint_anchor(
        &mut self,
        anchor: RecursiveCheckpointAnchorRecord,
    ) -> io::Result<()> {
        if anchor.checkpoint_bytes.is_empty()
            || anchor.checkpoint_bytes.len() > MAX_RECURSIVE_ANCHOR_BYTES
            || anchor.to_epoch < anchor.from_epoch
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid recursive checkpoint anchor bounds",
            ));
        }
        let mut next = self.recursive_anchors.clone();
        if let Some(existing) = next
            .iter_mut()
            .find(|a| a.from_epoch == anchor.from_epoch && a.to_epoch == anchor.to_epoch)
        {
            *existing = anchor;
        } else {
            next.push(anchor);
            next.sort_by_key(|a| (a.to_epoch, a.from_epoch));
        }
        // Evict oldest/superseded anchors beyond `MAX_RECURSIVE_ANCHORS` BEFORE persisting
        // `XCRRCA01` so disk usage stays strictly bounded (`RB3-CRIT-04`).
        if next.len() > MAX_RECURSIVE_ANCHORS {
            let excess = next.len() - MAX_RECURSIVE_ANCHORS;
            next.drain(..excess);
        }
        let encoded = encode_recursive_anchors_proto(&next).map_err(disk_format_err)?;
        replace_file_durably(&anchors_path(&self.dir), &encoded)?;
        self.recursive_anchors = next;
        Ok(())
    }

    /// Returns the highest-epoch verified Suite-`0x04` recursive checkpoint anchor stored.
    #[inline]
    pub fn latest_recursive_checkpoint_anchor(&self) -> Option<&RecursiveCheckpointAnchorRecord> {
        self.recursive_anchors.last()
    }

    /// Resolves the best verified recursive checkpoint anchor covering `from_epoch` through
    /// `to_epoch` (or the latest anchor when `to_epoch` is `None`), directly backing
    /// `NodeRpcRequest::GetRecursiveCheckpoint` (`tag 253`).
    pub fn find_recursive_checkpoint_anchor(
        &self,
        from_epoch: u64,
        to_epoch: Option<u64>,
    ) -> Option<&RecursiveCheckpointAnchorRecord> {
        self.recursive_anchors.iter().rev().find(|a| {
            a.from_epoch <= from_epoch
                && match to_epoch {
                    Some(target) => a.to_epoch <= target && a.to_epoch >= from_epoch,
                    None => a.to_epoch >= from_epoch,
                }
        })
    }

    /// Compacts all historical seal/handover entries strictly behind a verified Suite-`0x04`
    /// recursive checkpoint anchor at `anchor_to_epoch` (optionally retaining Epoch `0`),
    /// rewriting `seal_chain.idx` compactly and deleting obsolete segment files so Year-1,000
    /// storage and sync stay `< 1 MB` (`[S2-EXIST-5]`).
    pub fn compact_behind_recursive_anchor(
        &mut self,
        anchor_to_epoch: u64,
        keep_genesis: bool,
    ) -> io::Result<u64> {
        let has_anchor = self
            .recursive_anchors
            .iter()
            .any(|a| a.to_epoch >= anchor_to_epoch);
        if !has_anchor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot compact behind epoch without a stored recursive checkpoint anchor",
            ));
        }

        let before = self.index.len();
        let mut next_index = self.index.clone();
        next_index.retain(|&ep, _| (keep_genesis && ep == 0) || ep >= anchor_to_epoch);
        let removed = before.saturating_sub(next_index.len()) as u64;

        // Compact `seal_chain.idx` atomically so old REMOVE/UPSERT history does not accumulate.
        let mut raw_idx =
            Vec::with_capacity(SEAL_INDEX_MAGIC.len() + next_index.len() * SEAL_INDEX_ENTRY_BYTES);
        raw_idx.extend_from_slice(&SEAL_INDEX_MAGIC);
        for (&ep, &ent) in &next_index {
            raw_idx.extend_from_slice(&encode_seal_index_entry(
                SEAL_INDEX_OP_UPSERT,
                ep,
                ent.kind as u8,
                ent.flags,
                ent.segment_id,
                ent.offset,
                ent.payload_len,
            ));
        }

        // Replace `seal_chain.idx` safely on Windows by temporarily closing our handle.
        let idx_path = index_path(&self.dir);
        let dummy = open_regular_nofollow(&segment_path(&self.dir, self.active_segment_id))?;
        let old_handle = std::mem::replace(&mut self.index_file, dummy);
        drop(old_handle);
        let replace_res = replace_file_durably(&idx_path, &raw_idx);
        let mut reopened = open_rw_nofollow(&idx_path)?;
        reopened.seek(SeekFrom::End(0))?;
        self.index_file = reopened;
        replace_res?;

        self.index = next_index;
        self.cache.retain(|(ep, _)| self.index.contains_key(ep));
        self.gc_unreferenced_segments();
        Ok(removed)
    }

    fn gc_unreferenced_segments(&self) {
        let mut live_segs: BTreeSet<u32> = self.index.values().map(|e| e.segment_id).collect();
        live_segs.insert(self.active_segment_id);
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return;
        };
        for ent in rd.flatten() {
            if let Ok(name) = ent.file_name().into_string()
                && let Some(sid) = parse_segment_filename(&name)
                && !live_segs.contains(&sid)
            {
                let _ = fs::remove_file(ent.path());
            }
        }
    }

    #[inline]
    pub fn contains_epoch(&self, epoch: u64) -> bool {
        self.index.contains_key(&epoch)
    }

    #[inline]
    pub fn kind_of(&self, epoch: u64) -> Option<SealChainRecordKind> {
        self.index.get(&epoch).map(|e| e.kind)
    }

    #[inline]
    pub fn last_epoch(&self) -> Option<u64> {
        self.index.last_key_value().map(|(&ep, _)| ep)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Returns all currently retained epoch numbers in ascending order.
    pub fn retained_epochs(&self) -> Vec<u64> {
        self.index.keys().copied().collect()
    }

    /// Returns point-in-time storage and cache metrics.
    pub fn stats(&self) -> SegmentedSealChainStats {
        let mut seg_count = 0usize;
        let mut total_seg_bytes = 0u64;
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for ent in rd.flatten() {
                if let Ok(name) = ent.file_name().into_string()
                    && parse_segment_filename(&name).is_some()
                {
                    seg_count += 1;
                    total_seg_bytes =
                        total_seg_bytes.saturating_add(ent.metadata().map_or(0, |m| m.len()));
                }
            }
        }
        SegmentedSealChainStats {
            live_entries: self.index.len(),
            active_segment_id: self.active_segment_id,
            segment_count: seg_count,
            total_segment_bytes: total_seg_bytes,
            cached_entries: self.cache.len(),
            recursive_anchor_count: self.recursive_anchors.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xcr_primitives::Hash32;

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "xcr_segmented_seal_chain_{tag}_{}_{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn o1_append_range_reads_bounded_lru_and_recursive_anchor_compaction() {
        let dir = TempDir::new("anchor_compact");
        let cfg = SegmentedSealChainConfig {
            max_segment_bytes: 16 * 1024,
            max_cached_entries: 16,
            sync_on_write: false,
        };
        let mut log = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();

        // Append Genesis + 200 simulated daily handovers spanning multiple segment files.
        log.append_record(0, SealChainRecordKind::GenesisLink, 0, &vec![0xAA; 1024])
            .unwrap();
        for day in 1..=200u64 {
            let epoch = day * 1_440;
            let mut payload = vec![(day % 251) as u8; 1024];
            payload[..8].copy_from_slice(&epoch.to_le_bytes());
            log.append_record(epoch, SealChainRecordKind::HandoverLink, 0, &payload)
                .unwrap();
        }

        let stats_before = log.stats();
        assert_eq!(stats_before.live_entries, 201);
        assert!(
            stats_before.segment_count > 5,
            "expected multiple segment files: {stats_before:?}"
        );
        assert!(
            stats_before.cached_entries <= cfg.max_cached_entries,
            "LRU cache must stay strictly bounded"
        );

        // Serve a 4 KiB sync page from the middle without cloning the full chain.
        let page = log
            .read_range_page(50 * 1_440, 200 * 1_440, 4 * 1024, 16)
            .unwrap();
        assert_eq!(page.items.len(), 4);
        assert_eq!(page.items[0].epoch, 50 * 1_440);
        assert_eq!(page.items[3].epoch, 53 * 1_440);
        assert!(page.has_more);
        assert_eq!(page.next_epoch, Some(54 * 1_440));

        // Store a verified Suite-0x04 recursive checkpoint anchor bridging 0 -> day 180 and compact!
        let anchor = RecursiveCheckpointAnchorRecord {
            proof_suite_id: 0x04,
            from_epoch: 0,
            to_epoch: 180 * 1_440,
            state_root: Hash32::from_bytes([0x55; 32]),
            committee_root: Hash32::from_bytes([0x77; 32]),
            checkpoint_bytes: vec![0x42; 12_000],
        };
        log.store_recursive_checkpoint_anchor(anchor.clone())
            .unwrap();
        assert_eq!(
            log.find_recursive_checkpoint_anchor(0, Some(180 * 1_440)),
            Some(&anchor)
        );

        let compacted = log
            .compact_behind_recursive_anchor(180 * 1_440, true)
            .unwrap();
        assert_eq!(compacted, 179);
        let stats_after = log.stats();
        assert_eq!(stats_after.live_entries, 22); // epoch 0 + days 180..=200
        assert!(
            stats_after.total_segment_bytes < stats_before.total_segment_bytes / 2,
            "obsolete segments must be reclaimed on disk"
        );
        assert!(log.contains_epoch(0));
        assert!(!log.contains_epoch(100 * 1_440));
        assert!(log.contains_epoch(180 * 1_440));

        // Reopen from disk and verify anchor + tail + truncation crash-recovery (`[CRIT-3]`).
        drop(log);
        let mut reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
        assert_eq!(reopened.latest_recursive_checkpoint_anchor(), Some(&anchor));
        assert_eq!(reopened.len(), 22);
        let rec180 = reopened.get_record(180 * 1_440).unwrap().unwrap();
        assert_eq!(&rec180.payload[..8], &(180 * 1_440u64).to_le_bytes());

        let dropped = reopened.truncate_from_epoch(195 * 1_440).unwrap();
        assert_eq!(dropped, 6);
        assert_eq!(reopened.last_epoch(), Some(194 * 1_440));
    }

    #[test]
    fn mid_file_corruption_in_index_or_finalized_segment_fails_closed_while_torn_tail_truncates() {
        let dir = TempDir::new("mid_file_corrupt");
        let cfg = SegmentedSealChainConfig {
            max_segment_bytes: 2 * 1024,
            max_cached_entries: 16,
            sync_on_write: false,
        };
        {
            let mut log = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            for ep in 0..12u64 {
                let mut payload = vec![(ep as u8).wrapping_add(1); 512];
                payload[..8].copy_from_slice(&ep.to_le_bytes());
                log.append_record(ep, SealChainRecordKind::CertifiedLink, 0, &payload)
                    .unwrap();
            }
            assert!(
                log.stats().segment_count >= 2,
                "expected at least 2 segments to test finalized vs active segment corruption"
            );
        }

        // 1. Mid-file 1-bit flip in `seal_chain.idx` (entry #2 of 12) MUST fail closed and NEVER
        //    silently truncate entries 2..11!
        let idx_file = index_path(&dir.0);
        let idx_clean = fs::read(&idx_file).unwrap();
        let mut idx_bad_mid = idx_clean.clone();
        idx_bad_mid[SEAL_INDEX_MAGIC.len() + 2 * SEAL_INDEX_ENTRY_BYTES + 4] ^= 0x01;
        fs::write(&idx_file, &idx_bad_mid).unwrap();
        let err = SegmentedSealChainLog::open(&dir.0, cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // File must be left untouched (not silently truncated!).
        assert_eq!(fs::read(&idx_file).unwrap().len(), idx_bad_mid.len());

        // 2. Incomplete trailing torn tail (< 32 bytes) in `seal_chain.idx` truncates cleanly!
        let mut idx_torn = idx_clean.clone();
        idx_torn.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
        fs::write(&idx_file, &idx_torn).unwrap();
        {
            let reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            assert_eq!(reopened.len(), 12);
        }
        assert_eq!(fs::read(&idx_file).unwrap().len(), idx_clean.len());

        // 3. Mid-file corruption inside an earlier finalized segment (`seg-000000.bin`) MUST fail closed!
        let seg0 = segment_path(&dir.0, 0);
        let seg0_clean = fs::read(&seg0).unwrap();
        let mut seg0_bad = seg0_clean.clone();
        seg0_bad[30] ^= 0x80; // flip payload byte -> bad SHA3-256 CRC
        fs::write(&seg0, &seg0_bad).unwrap();
        let err_seg0 = SegmentedSealChainLog::open(&dir.0, cfg).err().unwrap();
        assert_eq!(err_seg0.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&seg0).unwrap().len(), seg0_bad.len());
        fs::write(&seg0, &seg0_clean).unwrap();

        // 4. Bad magic inside an earlier finalized segment MUST fail closed!
        let mut seg0_bad_magic = seg0_clean.clone();
        seg0_bad_magic[0] ^= 0xFF;
        fs::write(&seg0, &seg0_bad_magic).unwrap();
        let err_magic = SegmentedSealChainLog::open(&dir.0, cfg).err().unwrap();
        assert_eq!(err_magic.kind(), io::ErrorKind::InvalidData);
        fs::write(&seg0, &seg0_clean).unwrap();

        // 5. Unindexed incomplete torn tail at EOF of the ACTIVE segment truncates cleanly,
        //    preserving all 12 committed entries!
        let active_id = SegmentedSealChainLog::open(&dir.0, cfg)
            .unwrap()
            .stats()
            .active_segment_id;
        let active_seg = segment_path(&dir.0, active_id);
        let active_clean = fs::read(&active_seg).unwrap();
        let mut active_torn = active_clean.clone();
        active_torn.extend_from_slice(b"XSCL\x99\x00\x00"); // 7-byte torn tail past indexed end
        fs::write(&active_seg, &active_torn).unwrap();
        {
            let mut reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            assert_eq!(reopened.len(), 12);
            assert!(reopened.get_record(11).unwrap().is_some());
        }
        assert_eq!(fs::read(&active_seg).unwrap().len(), active_clean.len());

        // 6. Corruption inside an indexed record in the active segment MUST fail closed!
        let mut active_bad = active_clean.clone();
        active_bad[20] ^= 0x40;
        fs::write(&active_seg, &active_bad).unwrap();
        let err_active = SegmentedSealChainLog::open(&dir.0, cfg).err().unwrap();
        assert_eq!(err_active.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&active_seg).unwrap().len(), active_bad.len());
    }

    #[test]
    fn adopt_anchors_at_first_adopted_preserving_prefix_and_clearing_divergent_interiors() {
        let dir = TempDir::new("adopt_anchor");
        let cfg = SegmentedSealChainConfig {
            max_segment_bytes: 8 * 1024,
            max_cached_entries: 16,
            sync_on_write: false,
        };
        let mut log = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();

        // Seed local chain with epochs 0..=10 (provisional fork diverging at epoch 4).
        for ep in 0..=10u64 {
            log.append_record(
                ep,
                if ep == 0 {
                    SealChainRecordKind::GenesisLink
                } else {
                    SealChainRecordKind::CertifiedLink
                },
                0,
                format!("local-{ep}").as_bytes(),
            )
            .unwrap();
        }

        // Adopt a sparse handover slice `[4 (canonical), 8 (handover)]`:
        // - MUST anchor at `first_adopted = 4` (NOT `last_adopted = 8`!).
        // - Prior trusted prefix `[0, 1, 2, 3]` MUST remain intact.
        // - Divergent interior epochs `[5, 6, 7]` and tail `[9, 10]` MUST be removed!
        let adopted_count = log
            .adopt(&[
                SealChainRecord {
                    epoch: 4,
                    kind: SealChainRecordKind::CertifiedLink,
                    flags: 1,
                    payload: b"canon-4".to_vec(),
                },
                SealChainRecord {
                    epoch: 8,
                    kind: SealChainRecordKind::HandoverLink,
                    flags: 2,
                    payload: b"canon-8-handover".to_vec(),
                },
            ])
            .unwrap();
        assert_eq!(adopted_count, 2);
        assert_eq!(log.retained_epochs(), vec![0, 1, 2, 3, 4, 8]);
        assert_eq!(log.get_record(3).unwrap().unwrap().payload, b"local-3");
        assert_eq!(log.get_record(4).unwrap().unwrap().payload, b"canon-4");
        assert_eq!(log.get_record(5).unwrap(), None);
        assert_eq!(log.get_record(7).unwrap(), None);
        assert_eq!(
            log.get_record(8).unwrap().unwrap().payload,
            b"canon-8-handover"
        );
        assert_eq!(log.get_record(9).unwrap(), None);

        // Unsorted adoption must fail closed without touching existing state!
        assert!(
            log.adopt(&[
                SealChainRecord {
                    epoch: 6,
                    kind: SealChainRecordKind::CertifiedLink,
                    flags: 0,
                    payload: b"x".to_vec(),
                },
                SealChainRecord {
                    epoch: 5,
                    kind: SealChainRecordKind::CertifiedLink,
                    flags: 0,
                    payload: b"y".to_vec(),
                },
            ])
            .is_err()
        );
        assert_eq!(log.retained_epochs(), vec![0, 1, 2, 3, 4, 8]);

        // Reopen from disk and verify exact persistence!
        drop(log);
        let mut reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
        assert_eq!(reopened.retained_epochs(), vec![0, 1, 2, 3, 4, 8]);
        assert_eq!(reopened.get_record(4).unwrap().unwrap().payload, b"canon-4");
        assert_eq!(
            reopened.get_record(8).unwrap().unwrap().payload,
            b"canon-8-handover"
        );

        // Full rival-genesis replacement starting at epoch 0 cleanly replaces entire chain.
        reopened
            .adopt(&[
                SealChainRecord {
                    epoch: 0,
                    kind: SealChainRecordKind::GenesisLink,
                    flags: 0,
                    payload: b"rival-genesis".to_vec(),
                },
                SealChainRecord {
                    epoch: 1,
                    kind: SealChainRecordKind::CertifiedLink,
                    flags: 0,
                    payload: b"rival-1".to_vec(),
                },
            ])
            .unwrap();
        assert_eq!(reopened.retained_epochs(), vec![0, 1]);
        assert_eq!(
            reopened.get_record(0).unwrap().unwrap().payload,
            b"rival-genesis"
        );
    }

    #[test]
    fn recursive_checkpoint_anchors_cap_at_max_and_evict_oldest_across_reopen() {
        let dir = TempDir::new("recursive_anchors_cap");
        let cfg = SegmentedSealChainConfig {
            max_segment_bytes: 8 * 1024,
            max_cached_entries: 16,
            sync_on_write: false,
        };
        let mut log = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
        let total_inserted = (MAX_RECURSIVE_ANCHORS + 16) as u64;
        for i in 0..total_inserted {
            let anchor = RecursiveCheckpointAnchorRecord {
                proof_suite_id: 0x04,
                from_epoch: i,
                to_epoch: i + 1,
                state_root: Hash32::from_bytes([(i as u8).wrapping_add(1); 32]),
                committee_root: Hash32::from_bytes([(i as u8).wrapping_add(2); 32]),
                checkpoint_bytes: vec![0x5a; 128],
            };
            log.store_recursive_checkpoint_anchor(anchor).unwrap();
            assert!(
                log.stats().recursive_anchor_count <= MAX_RECURSIVE_ANCHORS,
                "anchor count {} exceeded MAX_RECURSIVE_ANCHORS ({MAX_RECURSIVE_ANCHORS})",
                log.stats().recursive_anchor_count
            );
        }
        assert_eq!(log.stats().recursive_anchor_count, MAX_RECURSIVE_ANCHORS);
        // Oldest 16 anchors (to_epoch 1..=16) must be evicted; newest 64 remain.
        assert!(log.find_recursive_checkpoint_anchor(0, Some(1)).is_none());
        assert!(log.find_recursive_checkpoint_anchor(15, Some(16)).is_none());
        assert!(log.find_recursive_checkpoint_anchor(16, Some(17)).is_some());
        assert_eq!(
            log.latest_recursive_checkpoint_anchor()
                .expect("latest anchor")
                .to_epoch,
            total_inserted
        );
        drop(log);

        let reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
        assert_eq!(
            reopened.stats().recursive_anchor_count,
            MAX_RECURSIVE_ANCHORS
        );
        assert!(
            reopened
                .find_recursive_checkpoint_anchor(0, Some(1))
                .is_none()
        );
        assert!(
            reopened
                .find_recursive_checkpoint_anchor(16, Some(17))
                .is_some()
        );
        assert_eq!(
            reopened
                .latest_recursive_checkpoint_anchor()
                .expect("reopened latest anchor")
                .to_epoch,
            total_inserted
        );
    }

    /// Regression (`HI-18`): multi-sector out-of-order NVMe power cuts can land non-zero trailing
    /// checksum bytes at EOF while earlier payload sectors remain torn. Both active segment files
    /// (`off >= required_end && frame_end == seg_len`) and `seal_chain.idx` (`entry_end == idx_len`)
    /// MUST recover by truncating ONLY that single torn trailing frame/entry while keeping all
    /// mid-file and indexed corruption strictly fail-closed.
    #[test]
    fn hi18_out_of_order_nvme_torn_tail_with_nonzero_checksum_recovers_in_segment_and_index() {
        let dir = TempDir::new("hi18_nvme_torn_tail");
        let cfg = SegmentedSealChainConfig {
            max_segment_bytes: 64 * 1024,
            max_cached_entries: 16,
            sync_on_write: false,
        };
        let active_id;
        {
            let mut log = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            for ep in 0..5u64 {
                log.append_record(
                    ep,
                    SealChainRecordKind::CertifiedLink,
                    0,
                    format!("epoch-payload-{ep}").as_bytes(),
                )
                .unwrap();
            }
            active_id = log.stats().active_segment_id;
        }

        // 1. Out-of-order torn frame at EOF of the active segment (past `required_end`) with
        //    NON-ZERO checksum bytes and corrupted payload bytes -> MUST recover cleanly!
        let active_seg = segment_path(&dir.0, active_id);
        let clean_seg = fs::read(&active_seg).unwrap();
        let mut torn_frame = encode_seal_segment_record_frame(
            99,
            SealChainRecordKind::CertifiedLink,
            0,
            b"unindexed-torn-payload-bytes",
        )
        .unwrap();
        // Flip payload bytes while leaving the trailing 4-byte checksum strictly non-zero!
        torn_frame[SEAL_SEGMENT_RECORD_HEADER_BYTES] ^= 0xFF;
        torn_frame[SEAL_SEGMENT_RECORD_HEADER_BYTES + 1] ^= 0x55;
        let tail_start = torn_frame.len() - SEAL_SEGMENT_RECORD_CHECKSUM_BYTES;
        if torn_frame[tail_start..].iter().all(|&b| b == 0) {
            torn_frame[tail_start] = 0xA5;
        }
        let mut seg_with_torn = clean_seg.clone();
        seg_with_torn.extend_from_slice(&torn_frame);
        fs::write(&active_seg, &seg_with_torn).unwrap();
        {
            let mut reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            assert_eq!(reopened.len(), 5);
            assert_eq!(
                reopened.get_record(4).unwrap().unwrap().payload,
                b"epoch-payload-4"
            );
        }
        assert_eq!(fs::read(&active_seg).unwrap().len(), clean_seg.len());

        // 2. Out-of-order torn trailing entry at EOF of `seal_chain.idx` (`entry_end == idx_len`)
        //    with NON-ZERO 4-byte checksum bytes -> MUST recover by truncating only that entry!
        let idx_file = index_path(&dir.0);
        let clean_idx = fs::read(&idx_file).unwrap();
        let mut torn_idx_entry = encode_seal_index_entry(
            SEAL_INDEX_OP_UPSERT,
            5,
            SealChainRecordKind::CertifiedLink as u8,
            0,
            active_id,
            clean_seg.len() as u64,
            12,
        );
        // Flip an early byte so checksum fails while keeping the trailing 4 checksum bytes non-zero.
        torn_idx_entry[4] ^= 0x3C;
        if torn_idx_entry[28..32] == [0u8; 4] {
            torn_idx_entry[28] = 0x7E;
        }
        let mut idx_with_torn = clean_idx.clone();
        idx_with_torn.extend_from_slice(&torn_idx_entry);
        fs::write(&idx_file, &idx_with_torn).unwrap();
        {
            let mut reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            assert_eq!(reopened.len(), 5);
            assert_eq!(
                reopened.get_record(4).unwrap().unwrap().payload,
                b"epoch-payload-4"
            );
        }
        assert_eq!(fs::read(&idx_file).unwrap().len(), clean_idx.len());

        // 3. Mid-file corruption in `seal_chain.idx` (`entry_end < idx_len`) MUST STILL fail closed!
        let mut idx_mid_corrupt = clean_idx.clone();
        idx_mid_corrupt[SEAL_INDEX_MAGIC.len() + SEAL_INDEX_ENTRY_BYTES + 2] ^= 0xFF;
        fs::write(&idx_file, &idx_mid_corrupt).unwrap();
        let err = SegmentedSealChainLog::open(&dir.0, cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&idx_file).unwrap().len(), idx_mid_corrupt.len());
    }

    /// Regression (`DA-C1-3`): active-segment torn uncommitted `XSCL` headers (bad magic, invalid
    /// kind, oversized length) and multi-entry zero-filled `seal_chain.idx` tails truncate cleanly
    /// at EOF, while finalized-segment corruption and mid-file index corruption still fail closed.
    #[test]
    fn da_c1_3_recovers_torn_active_xscl_header_and_multi_entry_zero_index_tail() {
        let dir = TempDir::new("da_c1_3_torn_hdr_zero_idx");
        let cfg = SegmentedSealChainConfig {
            max_segment_bytes: 64 * 1024,
            max_cached_entries: 16,
            sync_on_write: false,
        };
        let active_id;
        {
            let mut log = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            for ep in 0..6u64 {
                log.append_record(
                    ep,
                    SealChainRecordKind::CertifiedLink,
                    0,
                    format!("sealed-epoch-{ep}").as_bytes(),
                )
                .unwrap();
            }
            active_id = log.stats().active_segment_id;
        }

        let active_seg = segment_path(&dir.0, active_id);
        let clean_seg = fs::read(&active_seg).unwrap();
        let idx_file = index_path(&dir.0);
        let clean_idx = fs::read(&idx_file).unwrap();

        // 1. Torn uncommitted `XSCL` header (bad magic, >= 18 bytes) past `required_end` in active segment.
        let mut seg_bad_magic = clean_seg.clone();
        seg_bad_magic.extend_from_slice(
            b"XS\x00\x00\xDE\xAD\xBE\xEF\x01\x02\x03\x04\xFF\x00\xFF\xFF\xFF\xFF\xAA\xBB",
        );
        fs::write(&active_seg, &seg_bad_magic).unwrap();
        {
            let mut reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            assert_eq!(reopened.len(), 6);
            assert_eq!(
                reopened.get_record(5).unwrap().unwrap().payload,
                b"sealed-epoch-5"
            );
        }
        assert_eq!(fs::read(&active_seg).unwrap(), clean_seg);

        // 2. Torn uncommitted `XSCL` header with valid magic but invalid kind / oversized payload_len.
        let mut seg_bad_kind = clean_seg.clone();
        let mut torn_hdr = [0u8; SEAL_SEGMENT_RECORD_HEADER_BYTES];
        torn_hdr[0..4].copy_from_slice(&SEAL_SEGMENT_RECORD_MAGIC);
        torn_hdr[12] = 0xFE; // invalid kind
        torn_hdr[14..18].copy_from_slice(&u32::MAX.to_le_bytes()); // oversized length
        seg_bad_kind.extend_from_slice(&torn_hdr);
        seg_bad_kind.extend_from_slice(&[0u8; 64]);
        fs::write(&active_seg, &seg_bad_kind).unwrap();
        {
            let reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            assert_eq!(reopened.len(), 6);
        }
        assert_eq!(fs::read(&active_seg).unwrap(), clean_seg);

        // 3. Multi-entry zero-filled EOF tail (`[0u8; 4096]` = 128 x 32 B entries) in `seal_chain.idx`.
        let mut idx_zero_page = clean_idx.clone();
        idx_zero_page.extend_from_slice(&[0u8; 4096]);
        fs::write(&idx_file, &idx_zero_page).unwrap();
        {
            let mut reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            assert_eq!(reopened.len(), 6);
            assert_eq!(
                reopened.get_record(5).unwrap().unwrap().payload,
                b"sealed-epoch-5"
            );
        }
        assert_eq!(fs::read(&idx_file).unwrap(), clean_idx);

        // 4. Single torn partial entry inside a pre-allocated zero page (`16 torn B + 4080 zero B`) at EOF.
        let mut idx_torn_plus_zeros = clean_idx.clone();
        idx_torn_plus_zeros.extend_from_slice(&[0x5A; 16]);
        idx_torn_plus_zeros.extend_from_slice(&[0u8; 4080]);
        fs::write(&idx_file, &idx_torn_plus_zeros).unwrap();
        {
            let reopened = SegmentedSealChainLog::open(&dir.0, cfg).unwrap();
            assert_eq!(reopened.len(), 6);
        }
        assert_eq!(fs::read(&idx_file).unwrap(), clean_idx);

        // 5. Mid-file zeroed entry followed by intact later entries MUST STILL fail closed!
        let mut idx_zero_mid = clean_idx.clone();
        let entry1_start = SEAL_INDEX_MAGIC.len() + SEAL_INDEX_ENTRY_BYTES;
        idx_zero_mid[entry1_start..entry1_start + SEAL_INDEX_ENTRY_BYTES].fill(0);
        fs::write(&idx_file, &idx_zero_mid).unwrap();
        let err = SegmentedSealChainLog::open(&dir.0, cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&idx_file).unwrap(), idx_zero_mid);
    }

    #[cfg(windows)]
    #[test]
    fn da_c1_5_segmented_seal_chain_refuses_windows_ntfs_junction() {
        let dir = TempDir::new("da_c1_5_seal_chain_junction");
        let real_dir = dir.0.join("real_chain");
        let junction = dir.0.join("junction_chain");
        let cfg = SegmentedSealChainConfig {
            max_segment_bytes: 64 * 1024,
            max_cached_entries: 16,
            sync_on_write: false,
        };
        {
            let mut log = SegmentedSealChainLog::open(&real_dir, cfg).unwrap();
            log.append_record(0, SealChainRecordKind::GenesisLink, 0, b"gen")
                .unwrap();
        }
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &real_dir.to_string_lossy(),
            ])
            .status()
            .expect("invoke cmd /C mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");

        let err = SegmentedSealChainLog::open(&junction, cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let _ = fs::remove_dir(&junction);
    }
}
