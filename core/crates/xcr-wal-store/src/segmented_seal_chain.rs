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
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use xcr_crypto::{Sha3_256, sha3_256};
use xcr_durable_fs::{replace_file_durably, sync_parent_dir};
use xcr_primitives::Hash32;

/// File header magic for `seal_chain.idx`.
pub const SEAL_INDEX_MAGIC: [u8; 8] = *b"XCRSCI01";
/// Per-record framing magic inside `seg-NNNNNN.bin`.
const SEAL_RECORD_MAGIC: [u8; 4] = *b"XSCL";
/// File header magic for `recursive_anchors.bin`.
pub const RECURSIVE_ANCHORS_MAGIC: [u8; 8] = *b"XCRRCA01";

/// Canonical index filename inside the segmented seal-chain directory.
pub const SEAL_INDEX_FILE_NAME: &str = "seal_chain.idx";
/// Canonical recursive checkpoint anchors filename.
pub const RECURSIVE_ANCHORS_FILE_NAME: &str = "recursive_anchors.bin";

/// Fixed byte length of one `seal_chain.idx` journal entry (`32 bytes`).
const INDEX_ENTRY_BYTES: usize = 32;
/// Fixed header bytes of one record frame inside `seg-NNNNNN.bin` (`4 + 8 + 1 + 1 + 4 = 18`).
const RECORD_HEADER_BYTES: usize = 18;
/// Trailing SHA3-256 checksum bytes per record frame (`32`).
const RECORD_CHECKSUM_BYTES: usize = 32;
/// Maximum payload size of one seal-chain record (`16 MiB`).
pub const MAX_SEAL_CHAIN_RECORD_BYTES: usize = 16 * 1024 * 1024;
/// Maximum serialized byte size of one Suite-`0x04` recursive checkpoint anchor (`2 MiB`).
pub const MAX_RECURSIVE_ANCHOR_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum size of one segment file (`64 MiB`).
pub const DEFAULT_SEAL_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
/// Default number of recent records cached in RAM (`256` entries ≈ ~13 MB worst-case).
pub const DEFAULT_SEAL_LRU_ENTRIES: usize = 256;

const INDEX_OP_UPSERT: u8 = 1;
const INDEX_OP_REMOVE: u8 = 2;
const INDEX_OP_TRUNCATE_FROM: u8 = 3;

/// Classification of a seal-chain record stored in [`SegmentedSealChainLog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SealChainRecordKind {
    GenesisLink = 1,
    CertifiedLink = 2,
    HandoverLink = 3,
    ValidatorBundles = 4,
    RecursiveCheckpointAnchor = 5,
}

impl SealChainRecordKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::GenesisLink),
            2 => Some(Self::CertifiedLink),
            3 => Some(Self::HandoverLink),
            4 => Some(Self::ValidatorBundles),
            5 => Some(Self::RecursiveCheckpointAnchor),
            _ => None,
        }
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

/// Compact 24-byte in-memory offset pointer for one live epoch entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealChainIndexEntry {
    pub kind: SealChainRecordKind,
    pub flags: u8,
    pub segment_id: u32,
    pub offset: u64,
    pub payload_len: u32,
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

/// Verified Suite-`0x04` recursive light-client checkpoint anchor (`VerifiedEpochCheckpoint` /
/// `RecursiveLightClientCheckpoint`, `[S2-EXIST-5]`, `[S5-E6]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveCheckpointAnchorRecord {
    pub proof_suite_id: u8,
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub state_root: Hash32,
    pub committee_root: Hash32,
    pub checkpoint_bytes: Vec<u8>,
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

fn index_entry_tag(body: &[u8; 28]) -> [u8; 4] {
    let h = sha3_256(body);
    [h[0], h[1], h[2], h[3]]
}

fn encode_index_entry(
    op: u8,
    epoch: u64,
    kind: u8,
    flags: u8,
    seg_id: u32,
    offset: u64,
    payload_len: u32,
) -> [u8; INDEX_ENTRY_BYTES] {
    let mut body = [0u8; 28];
    body[0..8].copy_from_slice(&epoch.to_le_bytes());
    body[8] = op;
    body[9] = kind;
    body[10] = flags;
    body[11] = 0;
    body[12..16].copy_from_slice(&seg_id.to_le_bytes());
    body[16..24].copy_from_slice(&offset.to_le_bytes());
    body[24..28].copy_from_slice(&payload_len.to_le_bytes());
    let tag = index_entry_tag(&body);
    let mut out = [0u8; INDEX_ENTRY_BYTES];
    out[..28].copy_from_slice(&body);
    out[28..32].copy_from_slice(&tag);
    out
}

fn decode_index_entry(raw: &[u8; INDEX_ENTRY_BYTES]) -> Option<(u8, u64, SealChainIndexEntry)> {
    let body: [u8; 28] = raw[..28].try_into().ok()?;
    if raw[28..32] != index_entry_tag(&body) {
        return None;
    }
    let epoch = u64::from_le_bytes(body[0..8].try_into().ok()?);
    let op = body[8];
    let kind_raw = body[9];
    let flags = body[10];
    let seg_id = u32::from_le_bytes(body[12..16].try_into().ok()?);
    let offset = u64::from_le_bytes(body[16..24].try_into().ok()?);
    let payload_len = u32::from_le_bytes(body[24..28].try_into().ok()?);
    let kind = if op == INDEX_OP_UPSERT {
        SealChainRecordKind::from_u8(kind_raw)?
    } else {
        SealChainRecordKind::CertifiedLink
    };
    Some((
        op,
        epoch,
        SealChainIndexEntry {
            kind,
            flags,
            segment_id: seg_id,
            offset,
            payload_len,
        },
    ))
}

fn encode_record_frame(
    epoch: u64,
    kind: SealChainRecordKind,
    flags: u8,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_SEAL_CHAIN_RECORD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "seal chain record exceeds maximum byte bound",
        ));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "record len > u32"))?;
    let mut out = Vec::with_capacity(RECORD_HEADER_BYTES + payload.len() + RECORD_CHECKSUM_BYTES);
    out.extend_from_slice(&SEAL_RECORD_MAGIC);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.push(kind as u8);
    out.push(flags);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(payload);
    let mut h = Sha3_256::new();
    h.update(b"XCR.SEAL_CHAIN_SEG.V1");
    h.update(&out);
    out.extend_from_slice(&h.finalize());
    Ok(out)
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
    let frame_len = RECORD_HEADER_BYTES + entry.payload_len as usize + RECORD_CHECKSUM_BYTES;
    let mut f = File::open(segment_path(dir, entry.segment_id))?;
    f.seek(SeekFrom::Start(entry.offset))?;
    let mut frame = vec![0u8; frame_len];
    f.read_exact(&mut frame)?;

    let body_len = RECORD_HEADER_BYTES + entry.payload_len as usize;
    let mut h = Sha3_256::new();
    h.update(b"XCR.SEAL_CHAIN_SEG.V1");
    h.update(&frame[..body_len]);
    if frame[body_len..] != h.finalize() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "seal chain record checksum mismatch at seg {} offset {}",
                entry.segment_id, entry.offset
            ),
        ));
    }
    if frame[0..4] != SEAL_RECORD_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid seal chain segment record magic",
        ));
    }
    let epoch = u64::from_le_bytes(frame[4..12].try_into().unwrap());
    let kind = SealChainRecordKind::from_u8(frame[12]).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "unknown seal chain record kind")
    })?;
    let flags = frame[13];
    let payload_len = u32::from_le_bytes(frame[14..18].try_into().unwrap());
    if epoch != expected_epoch || kind != entry.kind || payload_len != entry.payload_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "seal chain index does not match segment frame header",
        ));
    }
    Ok(SealChainRecord {
        epoch,
        kind,
        flags,
        payload: frame[RECORD_HEADER_BYTES..body_len].to_vec(),
    })
}

fn encode_recursive_anchors(anchors: &[RecursiveCheckpointAnchorRecord]) -> io::Result<Vec<u8>> {
    let count = u32::try_from(anchors.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "anchor count exceeds u32"))?;
    let mut buf = Vec::with_capacity(64 + anchors.len() * 128);
    buf.extend_from_slice(&RECURSIVE_ANCHORS_MAGIC);
    buf.extend_from_slice(&count.to_le_bytes());
    for a in anchors {
        if a.checkpoint_bytes.len() > MAX_RECURSIVE_ANCHOR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "recursive checkpoint anchor exceeds maximum size",
            ));
        }
        buf.push(a.proof_suite_id);
        buf.extend_from_slice(&a.from_epoch.to_le_bytes());
        buf.extend_from_slice(&a.to_epoch.to_le_bytes());
        buf.extend_from_slice(a.state_root.as_bytes());
        buf.extend_from_slice(a.committee_root.as_bytes());
        let clen = u32::try_from(a.checkpoint_bytes.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "checkpoint_bytes exceeds u32")
        })?;
        buf.extend_from_slice(&clen.to_le_bytes());
        buf.extend_from_slice(&a.checkpoint_bytes);
    }
    let checksum = sha3_256(&buf);
    buf.extend_from_slice(&checksum);
    Ok(buf)
}

fn decode_recursive_anchors(bytes: &[u8]) -> io::Result<Vec<RecursiveCheckpointAnchorRecord>> {
    if bytes.len() < 8 + 4 + 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recursive anchors file truncated",
        ));
    }
    let body_len = bytes.len() - 32;
    if bytes[body_len..] != sha3_256(&bytes[..body_len]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recursive anchors checksum mismatch",
        ));
    }
    let body = &bytes[..body_len];
    if body[0..8] != RECURSIVE_ANCHORS_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid recursive anchors magic",
        ));
    }
    let count = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let need = |pos: &mut usize, n: usize| -> io::Result<&[u8]> {
            let end = pos
                .checked_add(n)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "anchor overflow"))?;
            let s = body
                .get(*pos..end)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated anchor"))?;
            *pos = end;
            Ok(s)
        };
        let proof_suite_id = need(&mut pos, 1)?[0];
        let from_epoch = u64::from_le_bytes(need(&mut pos, 8)?.try_into().unwrap());
        let to_epoch = u64::from_le_bytes(need(&mut pos, 8)?.try_into().unwrap());
        let state_root = Hash32::from_bytes(need(&mut pos, 32)?.try_into().unwrap());
        let committee_root = Hash32::from_bytes(need(&mut pos, 32)?.try_into().unwrap());
        let clen = u32::from_le_bytes(need(&mut pos, 4)?.try_into().unwrap()) as usize;
        if clen > MAX_RECURSIVE_ANCHOR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recursive anchor checkpoint_bytes exceeds bound",
            ));
        }
        let checkpoint_bytes = need(&mut pos, clen)?.to_vec();
        out.push(RecursiveCheckpointAnchorRecord {
            proof_suite_id,
            from_epoch,
            to_epoch,
            state_root,
            committee_root,
            checkpoint_bytes,
        });
    }
    if pos != body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in recursive anchors file",
        ));
    }
    Ok(out)
}

fn parse_segment_filename(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("seg-")?.strip_suffix(".bin")?;
    rest.parse::<u32>().ok()
}

impl SegmentedSealChainLog {
    /// Opens or creates a segmented seal-chain log in `dir`, replaying `seal_chain.idx` (with
    /// automatic torn-tail truncation) and loading any persisted Suite-`0x04` recursive checkpoint
    /// anchors.
    pub fn open(dir: impl AsRef<Path>, config: SegmentedSealChainConfig) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let idx_path = index_path(&dir);
        let idx_existed = idx_path.exists();
        let mut index_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&idx_path)?;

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
            let mut raw_entry = [0u8; INDEX_ENTRY_BYTES];
            while clean_len + INDEX_ENTRY_BYTES as u64 <= idx_len {
                index_file.read_exact(&mut raw_entry)?;
                let Some((op, epoch, entry)) = decode_index_entry(&raw_entry) else {
                    break;
                };
                match op {
                    INDEX_OP_UPSERT => {
                        max_seg_id = max_seg_id.max(entry.segment_id);
                        index.insert(epoch, entry);
                    }
                    INDEX_OP_REMOVE => {
                        index.remove(&epoch);
                    }
                    INDEX_OP_TRUNCATE_FROM => {
                        index.retain(|&ep, _| ep < epoch);
                    }
                    _ => break,
                }
                clean_len += INDEX_ENTRY_BYTES as u64;
            }
            if clean_len < idx_len {
                index_file.set_len(clean_len)?;
                if config.sync_on_write {
                    index_file.sync_data()?;
                }
            }
            index_file.seek(SeekFrom::End(0))?;
        }

        // Also detect highest segment ID present on disk.
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                if let Ok(name) = ent.file_name().into_string()
                    && let Some(sid) = parse_segment_filename(&name)
                {
                    max_seg_id = max_seg_id.max(sid);
                }
            }
        }

        let active_seg_path = segment_path(&dir, max_seg_id);
        let seg_existed = active_seg_path.exists();
        let mut active_segment_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&active_seg_path)?;
        let active_segment_bytes = active_segment_file.metadata()?.len();
        active_segment_file.seek(SeekFrom::End(0))?;
        if !seg_existed {
            sync_parent_dir(&active_seg_path)?;
        }

        let anchors_file = anchors_path(&dir);
        let recursive_anchors = match fs::read(&anchors_file) {
            Ok(bytes) => decode_recursive_anchors(&bytes)?,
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
        let next_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&next_path)?;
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
        let frame = encode_record_frame(epoch, kind, flags, payload)?;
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
        let idx_entry = encode_index_entry(
            INDEX_OP_UPSERT,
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
        let mut batch = Vec::with_capacity(victims.len() * INDEX_ENTRY_BYTES);
        for &ep in &victims {
            batch.extend_from_slice(&encode_index_entry(INDEX_OP_REMOVE, ep, 0, 0, 0, 0, 0));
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
        let entry = encode_index_entry(INDEX_OP_TRUNCATE_FROM, active_epoch, 0, 0, 0, 0, 0);
        self.index_file.write_all(&entry)?;
        if self.config.sync_on_write {
            self.index_file.sync_data()?;
        }
        self.index.retain(|&ep, _| ep < active_epoch);
        self.cache.retain(|(ep, _)| *ep < active_epoch);
        self.gc_unreferenced_segments();
        Ok(count)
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
        let encoded = encode_recursive_anchors(&next)?;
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
            Vec::with_capacity(SEAL_INDEX_MAGIC.len() + next_index.len() * INDEX_ENTRY_BYTES);
        raw_idx.extend_from_slice(&SEAL_INDEX_MAGIC);
        for (&ep, &ent) in &next_index {
            raw_idx.extend_from_slice(&encode_index_entry(
                INDEX_OP_UPSERT,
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
        let dummy = OpenOptions::new()
            .read(true)
            .open(segment_path(&self.dir, self.active_segment_id))?;
        let old_handle = std::mem::replace(&mut self.index_file, dummy);
        drop(old_handle);
        let replace_res = replace_file_durably(&idx_path, &raw_idx);
        let mut reopened = OpenOptions::new().read(true).write(true).open(&idx_path)?;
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
}
