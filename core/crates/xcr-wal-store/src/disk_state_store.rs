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

//! Crash-safe, zero-dependency, pure-Rust LSM-tree persistent key-value store ([`DiskStateStore`])
//! implementing [`xcr_state::store::StateStore`].
//!
//! Frozen pure on-disk binary codecs (`XCRMNF01` manifest, `XCRKWL01` WAL batch frames, and
//! `XCRSST01` Bloom/sparse-index/SSTable framing) live in `xcr_state::disk_formats`; this module
//! provides the `std::fs` / `File` / `xcr-durable-fs` I/O engine and concurrency wrapper.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: On-disk `XCRMNF01` manifest, `XCRKWL01` WAL batch, and
//!   `XCRSST01` SSTable formats must remain backwards-readable; incompatible changes strand persisted node state.

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use xcr_crypto::Sha3_256;
use xcr_durable_fs::{open_unique_sibling_tmp, rename_durably, replace_file_durably, sync_dir};
use xcr_state::disk_formats::{
    DiskFormatError, KV_MANIFEST_FILE_NAME, KV_MAX_TAIL_SCAN_BYTES, KV_SPARSE_INDEX_STRIDE,
    KV_SST_CHECKSUM_AND_MAGIC_BYTES, KV_SST_TRAILER_BYTES, KV_WAL_FRAME_HEADER_BYTES,
    KvBloomFilter, KvEntry, KvManifest, KvSparseIndexEntry, KvSstLookup, KvSstTrailer,
    decode_kv_sst_footer, decode_kv_sst_sparse_index, decode_kv_wal_payload, encode_kv_record,
    encode_kv_wal_frame, kv_entry_mem_bytes, kv_parse_numbered_file, kv_prefix_upper_bound,
    kv_sst_block_range, kv_sst_decode_all_records, kv_sst_lookup_in_block, kv_wal_frame_checksum,
    kv_wal_has_valid_frame_in_tail,
};
use xcr_state::store::{BatchOp, StateStore};

pub use xcr_state::disk_formats::{
    KV_DEFAULT_MAX_SSTABLES as DEFAULT_MAX_SSTABLES,
    KV_DEFAULT_MEMTABLE_FLUSH_BYTES as DEFAULT_MEMTABLE_FLUSH_BYTES, KV_MANIFEST_MAGIC,
    KV_SST_MAGIC, KV_WAL_MAGIC,
};

/// Maximum encoded size of a single KV WAL batch frame or stored value (`1 MiB`, `WAL Audit C-8`).
/// Enforced fail-closed on both writes and WAL replay so no valid torn tail can exceed the
/// `KV_MAX_TAIL_SCAN_BYTES` recovery bound and oversized corruption is never silently truncated.
pub const MAX_KV_WAL_FRAME_BYTES: usize = KV_MAX_TAIL_SCAN_BYTES as usize;
/// Upper bound for reading `MANIFEST` into memory (`1 MiB`).
const MAX_MANIFEST_FILE_BYTES: u64 = 1024 * 1024;
/// Upper bound for any single metadata section (`footer`, `bloom`, `sparse_index`) of an SSTable.
const MAX_SST_META_SECTION_BYTES: u64 = 64 * 1024 * 1024;

/// Configuration for [`DiskStateStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskStateStoreConfig {
    /// Approximate memtable byte size that triggers an automatic flush to an immutable SSTable.
    pub memtable_flush_bytes: usize,
    /// Maximum number of live SSTables tolerated before an automatic full compaction runs.
    pub max_sstables: usize,
    /// When `true` (the default), every `put_batch` calls `sync_data()` on the active WAL before
    /// updating the in-memory memtable.
    pub sync_on_write: bool,
}

impl Default for DiskStateStoreConfig {
    fn default() -> Self {
        Self {
            memtable_flush_bytes: DEFAULT_MEMTABLE_FLUSH_BYTES,
            max_sstables: DEFAULT_MAX_SSTABLES,
            sync_on_write: true,
        }
    }
}

/// Point-in-time operational statistics for a [`DiskStateStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskStateStoreStats {
    pub wal_seq: u64,
    pub wal_bytes: u64,
    pub memtable_entries: usize,
    pub memtable_bytes: usize,
    pub sstable_count: usize,
    pub sstable_total_bytes: u64,
    pub total_flushes: u64,
    pub total_compactions: u64,
    pub bloom_filter_skips: u64,
}

/// Crash-safe persistent key-value store backed by a checksummed WAL, sorted SSTables with sparse
/// indexes and Bloom filters, and an atomic `MANIFEST`.
///
/// Safe for concurrent readers and writers (`Send + Sync`). Because [`StateStore::get`] and
/// [`StateStore::put_batch`] are infallible in `xcr-state`, those trait methods panic on unrecoverable
/// disk I/O errors; callers that want explicit [`io::Result`] handling should use [`Self::try_get`],
/// [`Self::try_put`], [`Self::try_delete`], and [`Self::try_put_batch`].
pub struct DiskStateStore {
    inner: RwLock<StoreInner>,
    bloom_filter_skips: AtomicU64,
}

struct StoreInner {
    dir: PathBuf,
    config: DiskStateStoreConfig,
    memtable: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    memtable_bytes: usize,
    wal_seq: u64,
    wal_file: File,
    wal_bytes: u64,
    next_sst_id: u64,
    /// Live SSTables ordered **newest-first**.
    sstables: Vec<SstTable>,
    total_flushes: u64,
    total_compactions: u64,
}

struct SstTable {
    id: u64,
    path: PathBuf,
    file: Mutex<File>,
    file_bytes: u64,
    entry_count: u64,
    index_offset: u64,
    index: Vec<KvSparseIndexEntry>,
    bloom: KvBloomFilter,
    min_key: Vec<u8>,
    max_key: Vec<u8>,
}

fn disk_format_err(e: DiskFormatError) -> io::Error {
    match e {
        DiskFormatError::InvalidInput(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
        DiskFormatError::InvalidData(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
    }
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn lock_poisoned() -> io::Error {
    io::Error::other("DiskStateStore lock poisoned")
}

fn manifest_path(dir: &Path) -> PathBuf {
    dir.join(KV_MANIFEST_FILE_NAME)
}

fn wal_path(dir: &Path, seq: u64) -> PathBuf {
    dir.join(format!("wal-{seq}.log"))
}

fn sst_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("sst-{id}.dat"))
}

fn write_manifest_atomic(manifest: &KvManifest, dir: &Path) -> io::Result<()> {
    let bytes = manifest.encode().map_err(disk_format_err)?;
    replace_file_durably(&manifest_path(dir), &bytes)
}

fn read_exact_or_eof(reader: &mut impl Read, mut dst: &mut [u8]) -> io::Result<usize> {
    let total = dst.len();
    while !dst.is_empty() {
        match reader.read(dst) {
            Ok(0) => return Ok(total - dst.len()),
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Scans `tail` (up to `KV_MAX_TAIL_SCAN_BYTES`) starting at byte 1 to detect whether a complete,
/// checksum-valid WAL frame follows a damaged frame header/length.
///
/// Fails closed with [`io::ErrorKind::InvalidData`] if `remaining > KV_MAX_TAIL_SCAN_BYTES` so
/// oversized mid-file corruption is NEVER silently truncated (`WAL Audit C-8`).
fn has_valid_frame_after(file: &mut File, start_offset: u64, file_len: u64) -> io::Result<bool> {
    let remaining = file_len.saturating_sub(start_offset);
    if remaining <= 1 {
        return Ok(false);
    }
    if remaining > KV_MAX_TAIL_SCAN_BYTES {
        return Err(invalid_data(format!(
            "corrupt WAL frame at offset {start_offset}: {remaining} trailing bytes exceed \
             {KV_MAX_TAIL_SCAN_BYTES}-byte torn-tail bound; refusing to truncate"
        )));
    }
    file.seek(SeekFrom::Start(start_offset + 1))?;
    let mut buf = vec![0u8; (remaining - 1) as usize];
    file.read_exact(&mut buf)?;
    Ok(kv_wal_has_valid_frame_in_tail(&buf))
}

fn create_fresh_wal(path: &Path) -> io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write WAL through symbolic link",
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(&KV_WAL_MAGIC)?;
    file.sync_all()?;
    Ok(file)
}

fn open_and_replay_wal(
    path: &Path,
    memtable: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    memtable_bytes: &mut usize,
) -> io::Result<(File, u64)> {
    if !path.exists() {
        let file = create_fresh_wal(path)?;
        return Ok((file, KV_WAL_MAGIC.len() as u64));
    }
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < KV_WAL_MAGIC.len() as u64 {
        return Err(invalid_data("WAL file shorter than header magic"));
    }
    let mut magic = [0u8; 8];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut magic)?;
    if magic != KV_WAL_MAGIC {
        return Err(invalid_data("invalid KV WAL header magic"));
    }

    let mut offset = KV_WAL_MAGIC.len() as u64;
    let mut truncated = false;
    while offset < file_len {
        file.seek(SeekFrom::Start(offset))?;
        let mut hdr = [0u8; KV_WAL_FRAME_HEADER_BYTES];
        let n = read_exact_or_eof(&mut file, &mut hdr)?;
        if n < KV_WAL_FRAME_HEADER_BYTES {
            truncated = true;
            break;
        }
        let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let frame_len = (KV_WAL_FRAME_HEADER_BYTES as u64).checked_add(u64::from(payload_len));
        let frame_end = frame_len.and_then(|fl| offset.checked_add(fl));
        let Some(frame_end) = frame_end.filter(|&end| end <= file_len) else {
            if has_valid_frame_after(&mut file, offset, file_len)? {
                return Err(invalid_data(format!(
                    "corrupt mid-file WAL frame length at offset {offset}"
                )));
            }
            truncated = true;
            break;
        };
        if frame_len.is_none_or(|fl| fl > KV_MAX_TAIL_SCAN_BYTES) {
            return Err(invalid_data(format!(
                "WAL frame at offset {offset} exceeds maximum frame size ({KV_MAX_TAIL_SCAN_BYTES} bytes)"
            )));
        }
        let mut payload = vec![0u8; payload_len as usize];
        file.read_exact(&mut payload)?;
        let expected = kv_wal_frame_checksum(payload_len, &payload);
        if hdr[4..KV_WAL_FRAME_HEADER_BYTES] != expected {
            if frame_end < file_len {
                return Err(invalid_data(format!(
                    "corrupt mid-file WAL frame checksum at offset {offset}"
                )));
            }
            truncated = true;
            break;
        }
        let ops = decode_kv_wal_payload(&payload).map_err(disk_format_err)?;
        for (k, v) in ops {
            apply_memtable(memtable, memtable_bytes, k, v);
        }
        offset = frame_end;
    }

    if truncated {
        file.set_len(offset)?;
        file.sync_data()?;
    }
    file.seek(SeekFrom::Start(offset))?;
    Ok((file, offset))
}

fn apply_memtable(
    memtable: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    memtable_bytes: &mut usize,
    key: Vec<u8>,
    val: Option<Vec<u8>>,
) {
    let added = kv_entry_mem_bytes(&key, &val);
    let removed = memtable
        .insert(key.clone(), val)
        .map_or(0, |old| kv_entry_mem_bytes(&key, &old));
    *memtable_bytes = memtable_bytes.saturating_sub(removed).saturating_add(added);
}

/// Streaming writer that feeds every byte of an `XCRSST01` file through `Sha3_256` while
/// buffering writes directly to disk (`WAL Audit C-8`).
struct HashingSstWriter {
    writer: BufWriter<File>,
    hasher: Sha3_256,
    bytes_written: u64,
}

impl HashingSstWriter {
    fn new(file: File) -> Self {
        Self {
            writer: BufWriter::with_capacity(64 * 1024, file),
            hasher: Sha3_256::new(),
            bytes_written: 0,
        }
    }

    fn write_hashed(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writer.write_all(bytes)?;
        self.hasher.update(bytes);
        self.bytes_written = self.bytes_written.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        let checksum = self.hasher.finalize();
        self.writer.write_all(&checksum)?;
        self.writer.write_all(&KV_SST_MAGIC)?;
        self.writer.flush()?;
        self.writer
            .into_inner()
            .map_err(|e| e.into_error())?
            .sync_all()
    }
}

/// Block-buffered streaming cursor over one `SstTable`, loading only one stride-16 sparse-index
/// block at a time instead of reading the entire SSTable into RAM (`WAL Audit C-8`).
struct SstBlockCursor<'a> {
    table: &'a SstTable,
    next_slot: usize,
    buffered: VecDeque<KvEntry>,
    block_buf: Vec<u8>,
}

impl<'a> SstBlockCursor<'a> {
    fn new(table: &'a SstTable) -> Self {
        Self {
            table,
            next_slot: 0,
            buffered: VecDeque::with_capacity(KV_SPARSE_INDEX_STRIDE),
            block_buf: Vec::new(),
        }
    }

    fn next_entry(&mut self) -> io::Result<Option<KvEntry>> {
        while self.buffered.is_empty() {
            if self.next_slot >= self.table.index.len() {
                return Ok(None);
            }
            let start = self.table.index[self.next_slot].offset;
            let end = self
                .table
                .index
                .get(self.next_slot + 1)
                .map_or(self.table.index_offset, |e| e.offset);
            self.next_slot += 1;
            let block_len = end
                .checked_sub(start)
                .ok_or_else(|| invalid_data("SSTable sparse index offsets are not monotonic"))?;
            self.block_buf.resize(block_len as usize, 0);
            {
                let mut f = self.table.file.lock().map_err(|_| lock_poisoned())?;
                f.seek(SeekFrom::Start(start))?;
                f.read_exact(&mut self.block_buf)?;
            }
            let decoded = kv_sst_decode_all_records(&self.block_buf).map_err(disk_format_err)?;
            self.buffered.extend(decoded);
        }
        Ok(self.buffered.pop_front())
    }
}

/// Min-heap item for k-way streaming SSTable compaction (smallest key first, then newest SSTable).
struct MergeHeapItem {
    key: Vec<u8>,
    val: Option<Vec<u8>>,
    sst_idx: usize,
}

impl PartialEq for MergeHeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.sst_idx == other.sst_idx
    }
}

impl Eq for MergeHeapItem {}

impl PartialOrd for MergeHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for MergeHeapItem {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.sst_idx.cmp(&self.sst_idx))
    }
}

impl SstTable {
    /// Streams sorted `(key, Option<val>)` records directly into a new immutable `XCRSST01` file
    /// without buffering the entire SSTable in RAM (`WAL Audit C-8`). Returns `Ok(None)` without
    /// creating a file when the iterator yields zero records.
    fn write_streaming<I>(
        dir: &Path,
        id: u64,
        bloom_capacity_hint: usize,
        mut next_item: I,
    ) -> io::Result<Option<PathBuf>>
    where
        I: FnMut() -> io::Result<Option<(Vec<u8>, Option<Vec<u8>>)>>,
    {
        let path = sst_path(dir, id);
        let (tmp_file, tmp_path) = open_unique_sibling_tmp(&path)?;
        let write_res: io::Result<u64> = (|| {
            let mut hw = HashingSstWriter::new(tmp_file);
            let mut index =
                Vec::with_capacity(bloom_capacity_hint.div_ceil(KV_SPARSE_INDEX_STRIDE));
            let mut bloom = KvBloomFilter::new(bloom_capacity_hint);
            let mut min_key: Option<Vec<u8>> = None;
            let mut max_key: Option<Vec<u8>> = None;
            let mut rec_buf = Vec::with_capacity(256);
            let mut actual_count = 0u64;

            while let Some((key, val)) = next_item()? {
                if (actual_count as usize).is_multiple_of(KV_SPARSE_INDEX_STRIDE) {
                    index.push(KvSparseIndexEntry {
                        key: key.clone(),
                        offset: hw.bytes_written,
                    });
                }
                if min_key.is_none() {
                    min_key = Some(key.clone());
                }
                bloom.insert(&key);
                rec_buf.clear();
                encode_kv_record(&key, val.as_deref(), &mut rec_buf).map_err(disk_format_err)?;
                hw.write_hashed(&rec_buf)?;
                max_key = Some(key);
                actual_count += 1;
            }

            if actual_count == 0 {
                drop(hw);
                return Ok(0);
            }

            let min_key = min_key.unwrap_or_default();
            let max_key = max_key.unwrap_or_default();
            let index_offset = hw.bytes_written;
            let index_count = u32::try_from(index.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SSTable sparse index count exceeds u32",
                )
            })?;
            hw.write_hashed(&index_count.to_le_bytes())?;
            for entry in &index {
                hw.write_hashed(&entry.offset.to_le_bytes())?;
                let klen = u32::try_from(entry.key.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "SSTable index key exceeds u32")
                })?;
                hw.write_hashed(&klen.to_le_bytes())?;
                hw.write_hashed(&entry.key)?;
            }

            let bloom_offset = hw.bytes_written;
            let mut bloom_bytes = Vec::new();
            bloom
                .encode_into(&mut bloom_bytes)
                .map_err(disk_format_err)?;
            hw.write_hashed(&bloom_bytes)?;

            let footer_offset = hw.bytes_written;
            let min_len = u32::try_from(min_key.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "SSTable min_key exceeds u32")
            })?;
            hw.write_hashed(&min_len.to_le_bytes())?;
            hw.write_hashed(&min_key)?;
            let max_len = u32::try_from(max_key.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "SSTable max_key exceeds u32")
            })?;
            hw.write_hashed(&max_len.to_le_bytes())?;
            hw.write_hashed(&max_key)?;

            hw.write_hashed(&index_offset.to_le_bytes())?;
            hw.write_hashed(&bloom_offset.to_le_bytes())?;
            hw.write_hashed(&footer_offset.to_le_bytes())?;
            hw.write_hashed(&actual_count.to_le_bytes())?;
            hw.finish()?;
            Ok(actual_count)
        })();

        match write_res {
            Ok(0) => {
                let _ = fs::remove_file(&tmp_path);
                Ok(None)
            }
            Ok(_) => {
                if let Err(e) = rename_durably(&tmp_path, &path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
                Ok(Some(path))
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                Err(e)
            }
        }
    }

    fn write_memtable(
        dir: &Path,
        id: u64,
        memtable: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    ) -> io::Result<PathBuf> {
        let mut iter = memtable.iter();
        let path = Self::write_streaming(dir, id, memtable.len(), || {
            Ok(iter.next().map(|(k, v)| (k.clone(), v.clone())))
        })?;
        path.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "SSTable cannot be empty"))
    }

    fn open(path: PathBuf, id: u64) -> io::Result<Self> {
        let mut file = File::open(&path)?;
        let file_bytes = file.metadata()?.len();
        if file_bytes < KV_SST_TRAILER_BYTES as u64 {
            return Err(invalid_data(format!(
                "SSTable {} is shorter than trailer",
                path.display()
            )));
        }

        let trailer_start = file_bytes - KV_SST_TRAILER_BYTES as u64;
        file.seek(SeekFrom::Start(trailer_start))?;
        let mut trailer_buf = [0u8; KV_SST_TRAILER_BYTES];
        file.read_exact(&mut trailer_buf)?;
        let trailer = KvSstTrailer::decode(&trailer_buf, file_bytes).map_err(disk_format_err)?;

        // Stream-verify the full-file SHA3-256 checksum over [0 .. file_bytes - 40).
        let hashed_len = file_bytes - KV_SST_CHECKSUM_AND_MAGIC_BYTES as u64;
        file.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha3_256::new();
        let mut remaining = hashed_len;
        let mut reader = BufReader::with_capacity(64 * 1024, &mut file);
        let mut chunk = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = (remaining as usize).min(chunk.len());
            reader.read_exact(&mut chunk[..want])?;
            hasher.update(&chunk[..want]);
            remaining -= want as u64;
        }
        drop(reader);
        let computed = hasher.finalize();
        if computed != trailer.checksum {
            return Err(invalid_data(format!(
                "SSTable {} checksum mismatch",
                path.display()
            )));
        }

        let footer_len = trailer_start - trailer.footer_offset;
        let bloom_len = trailer.footer_offset - trailer.bloom_offset;
        let index_len = trailer.bloom_offset - trailer.index_offset;
        if footer_len > MAX_SST_META_SECTION_BYTES
            || bloom_len > MAX_SST_META_SECTION_BYTES
            || index_len > MAX_SST_META_SECTION_BYTES
        {
            return Err(invalid_data(format!(
                "SSTable {} metadata section exceeds maximum bound",
                path.display()
            )));
        }

        let mut footer_buf = vec![0u8; footer_len as usize];
        file.seek(SeekFrom::Start(trailer.footer_offset))?;
        file.read_exact(&mut footer_buf)?;
        let (min_key, max_key) = decode_kv_sst_footer(&footer_buf).map_err(disk_format_err)?;

        let mut bloom_buf = vec![0u8; bloom_len as usize];
        file.seek(SeekFrom::Start(trailer.bloom_offset))?;
        file.read_exact(&mut bloom_buf)?;
        let bloom = KvBloomFilter::decode(&bloom_buf).map_err(disk_format_err)?;

        let mut index_buf = vec![0u8; index_len as usize];
        file.seek(SeekFrom::Start(trailer.index_offset))?;
        file.read_exact(&mut index_buf)?;
        let index = decode_kv_sst_sparse_index(&index_buf, trailer.index_offset)
            .map_err(disk_format_err)?;

        Ok(Self {
            id,
            path,
            file: Mutex::new(file),
            file_bytes,
            entry_count: trailer.entry_count,
            index_offset: trailer.index_offset,
            index,
            bloom,
            min_key,
            max_key,
        })
    }

    fn get(&self, key: &[u8], bloom_skips: &AtomicU64) -> io::Result<KvSstLookup> {
        if key < self.min_key.as_slice() || key > self.max_key.as_slice() {
            return Ok(KvSstLookup::NotFound);
        }
        if !self.bloom.may_contain(key) {
            bloom_skips.fetch_add(1, Ordering::Relaxed);
            return Ok(KvSstLookup::NotFound);
        }
        let (start, end) = kv_sst_block_range(&self.index, self.index_offset, key);
        let mut block = vec![0u8; (end - start) as usize];
        {
            let mut f = self.file.lock().map_err(|_| lock_poisoned())?;
            f.seek(SeekFrom::Start(start))?;
            f.read_exact(&mut block)?;
        }
        kv_sst_lookup_in_block(&block, key).map_err(disk_format_err)
    }

    fn scan_prefix_into(
        &self,
        prefix: &[u8],
        upper: Option<&[u8]>,
        out: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    ) -> io::Result<()> {
        if self.max_key.as_slice() < prefix {
            return Ok(());
        }
        if let Some(bound) = upper
            && self.min_key.as_slice() >= bound
        {
            return Ok(());
        }
        let start_slot = self
            .index
            .partition_point(|e| e.key.as_slice() <= prefix)
            .saturating_sub(1);
        for slot in start_slot..self.index.len() {
            if let Some(bound) = upper
                && self.index[slot].key.as_slice() >= bound
            {
                break;
            }
            let start = self.index[slot].offset;
            let end = self
                .index
                .get(slot + 1)
                .map_or(self.index_offset, |e| e.offset);
            let mut block = vec![0u8; (end - start) as usize];
            {
                let mut f = self.file.lock().map_err(|_| lock_poisoned())?;
                f.seek(SeekFrom::Start(start))?;
                f.read_exact(&mut block)?;
            }
            for (k, v) in kv_sst_decode_all_records(&block).map_err(disk_format_err)? {
                if k.starts_with(prefix) {
                    out.entry(k).or_insert(v);
                } else if k.as_slice() > prefix {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

fn cleanup_orphans(dir: &Path, active_wal_seq: u64, live_ssts: &[SstTable]) {
    let live_ids: BTreeSet<u64> = live_ssts.iter().map(|s| s.id).collect();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some(id) = kv_parse_numbered_file(&name, "sst-", ".dat")
            && !live_ids.contains(&id)
        {
            let _ = fs::remove_file(entry.path());
        } else if let Some(seq) = kv_parse_numbered_file(&name, "wal-", ".log")
            && seq != active_wal_seq
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

impl StoreInner {
    fn manifest(&self) -> KvManifest {
        KvManifest {
            wal_seq: self.wal_seq,
            next_sst_id: self.next_sst_id,
            sst_ids: self.sstables.iter().map(|s| s.id).collect(),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.memtable.is_empty() {
            return Ok(());
        }
        let sst_id = self.next_sst_id;
        let new_wal_seq = self
            .wal_seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("WAL sequence overflow"))?;
        let next_sst_id = sst_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("SSTable ID overflow"))?;

        let new_sst_path = SstTable::write_memtable(&self.dir, sst_id, &self.memtable)?;
        let new_sst = SstTable::open(new_sst_path, sst_id)?;

        let new_wal_path = wal_path(&self.dir, new_wal_seq);
        let new_wal_file = create_fresh_wal(&new_wal_path)?;

        let mut new_manifest = self.manifest();
        new_manifest.wal_seq = new_wal_seq;
        new_manifest.next_sst_id = next_sst_id;
        new_manifest.sst_ids.insert(0, sst_id);
        write_manifest_atomic(&new_manifest, &self.dir)?;

        let old_wal_path = wal_path(&self.dir, self.wal_seq);
        self.wal_seq = new_wal_seq;
        // Drops and closes the old WAL file handle before removal (required on Windows).
        self.wal_file = new_wal_file;
        self.wal_bytes = KV_WAL_MAGIC.len() as u64;
        self.next_sst_id = next_sst_id;
        self.sstables.insert(0, new_sst);
        self.memtable.clear();
        self.memtable_bytes = 0;
        self.total_flushes += 1;

        let _ = fs::remove_file(old_wal_path);
        Ok(())
    }

    fn compact_sstables(&mut self) -> io::Result<()> {
        if self.sstables.is_empty() {
            return Ok(());
        }
        // Streaming k-way merge across live SSTables (newest-first priority) using bounded
        // block cursors instead of loading whole SSTables into RAM (`WAL Audit C-8`).
        let new_id = self.next_sst_id;
        let next_sst_id = new_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("SSTable ID overflow"))?;
        let bloom_hint: usize = self
            .sstables
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.entry_count as usize));

        let mut cursors: Vec<SstBlockCursor<'_>> =
            self.sstables.iter().map(SstBlockCursor::new).collect();
        let mut heap: BinaryHeap<MergeHeapItem> = BinaryHeap::with_capacity(cursors.len());
        for (sst_idx, cursor) in cursors.iter_mut().enumerate() {
            if let Some((key, val)) = cursor.next_entry()? {
                heap.push(MergeHeapItem { key, val, sst_idx });
            }
        }

        let compacted_path = SstTable::write_streaming(&self.dir, new_id, bloom_hint, || {
            while let Some(winner) = heap.pop() {
                if let Some((next_k, next_v)) = cursors[winner.sst_idx].next_entry()? {
                    heap.push(MergeHeapItem {
                        key: next_k,
                        val: next_v,
                        sst_idx: winner.sst_idx,
                    });
                }
                // Discard shadowed older values/tombstones for the exact same key.
                while heap.peek().is_some_and(|top| top.key == winner.key) {
                    let dup = heap.pop().expect("peeked");
                    if let Some((next_k, next_v)) = cursors[dup.sst_idx].next_entry()? {
                        heap.push(MergeHeapItem {
                            key: next_k,
                            val: next_v,
                            sst_idx: dup.sst_idx,
                        });
                    }
                }
                if let Some(val) = winner.val {
                    return Ok(Some((winner.key, Some(val))));
                }
            }
            Ok(None)
        })?;
        drop(cursors);

        let old_paths: Vec<PathBuf> = self.sstables.iter().map(|s| s.path.clone()).collect();
        let mut new_manifest = self.manifest();

        match compacted_path {
            None => {
                new_manifest.sst_ids.clear();
                write_manifest_atomic(&new_manifest, &self.dir)?;
                // Drop old handles before deleting files.
                self.sstables.clear();
            }
            Some(new_path) => {
                let new_sst = SstTable::open(new_path, new_id)?;
                new_manifest.next_sst_id = next_sst_id;
                new_manifest.sst_ids = vec![new_id];
                write_manifest_atomic(&new_manifest, &self.dir)?;
                self.next_sst_id = next_sst_id;
                // Drop old handles before deleting files.
                self.sstables = vec![new_sst];
            }
        }

        self.total_compactions += 1;
        for path in old_paths {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }
}

impl DiskStateStore {
    /// Opens an existing [`DiskStateStore`] in `dir` or initializes a new empty store.
    ///
    /// Verifies the `MANIFEST` checksum and the full-file SHA3-256 checksum of every referenced
    /// SSTable, replays all checksum-valid frames from the active WAL into the memtable, and
    /// truncates any torn trailing WAL frame. Returns `Err` on bad `MANIFEST`/SSTable checksums or
    /// mid-file WAL corruption.
    pub fn open(dir: impl AsRef<Path>, config: DiskStateStoreConfig) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mpath = manifest_path(&dir);
        let manifest = if mpath.exists() {
            let mlen = fs::metadata(&mpath)?.len();
            if mlen > MAX_MANIFEST_FILE_BYTES {
                return Err(invalid_data("MANIFEST file exceeds maximum size"));
            }
            let raw = fs::read(&mpath)?;
            KvManifest::decode(&raw).map_err(disk_format_err)?
        } else {
            let initial = KvManifest {
                wal_seq: 1,
                next_sst_id: 1,
                sst_ids: Vec::new(),
            };
            let _wal = create_fresh_wal(&wal_path(&dir, initial.wal_seq))?;
            write_manifest_atomic(&initial, &dir)?;
            sync_dir(&dir)?;
            initial
        };

        let mut sstables = Vec::with_capacity(manifest.sst_ids.len());
        for &id in &manifest.sst_ids {
            let path = sst_path(&dir, id);
            sstables.push(SstTable::open(path, id)?);
        }

        let mut memtable = BTreeMap::new();
        let mut memtable_bytes = 0usize;
        let (wal_file, wal_bytes) = open_and_replay_wal(
            &wal_path(&dir, manifest.wal_seq),
            &mut memtable,
            &mut memtable_bytes,
        )?;

        cleanup_orphans(&dir, manifest.wal_seq, &sstables);

        Ok(Self {
            inner: RwLock::new(StoreInner {
                dir,
                config,
                memtable,
                memtable_bytes,
                wal_seq: manifest.wal_seq,
                wal_file,
                wal_bytes,
                next_sst_id: manifest.next_sst_id,
                sstables,
                total_flushes: 0,
                total_compactions: 0,
            }),
            bloom_filter_skips: AtomicU64::new(0),
        })
    }

    /// Returns the raw value stored at `key`, if present and not deleted.
    pub fn try_get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let guard = self.inner.read().map_err(|_| lock_poisoned())?;
        if let Some(entry) = guard.memtable.get(key) {
            return Ok(entry.clone());
        }
        for sst in &guard.sstables {
            match sst.get(key, &self.bloom_filter_skips)? {
                KvSstLookup::Found(val) => return Ok(val),
                KvSstLookup::NotFound => continue,
            }
        }
        Ok(None)
    }

    /// Atomically persists a single `Put(key, value)` entry.
    pub fn try_put(&self, key: Vec<u8>, value: Vec<u8>) -> io::Result<()> {
        self.try_put_batch(&[BatchOp::Put(key, value)])
    }

    /// Atomically persists a single `Delete(key)` tombstone.
    pub fn try_delete(&self, key: Vec<u8>) -> io::Result<()> {
        self.try_put_batch(&[BatchOp::Delete(key)])
    }

    /// Atomically writes every operation in `ops` as one checksummed WAL frame, syncs the WAL when
    /// configured, applies the operations to the memtable, and triggers flush/compaction if the
    /// configured thresholds are exceeded.
    pub fn try_put_batch(&self, ops: &[BatchOp]) -> io::Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        for op in ops {
            if let BatchOp::Put(k, v) = op
                && (k.len() > MAX_KV_WAL_FRAME_BYTES || v.len() > MAX_KV_WAL_FRAME_BYTES)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("KV entry exceeds maximum size ({MAX_KV_WAL_FRAME_BYTES} bytes)"),
                ));
            }
        }
        let frame = encode_kv_wal_frame(ops).map_err(disk_format_err)?;
        if frame.len() > MAX_KV_WAL_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "KV WAL batch frame ({} bytes) exceeds maximum size ({MAX_KV_WAL_FRAME_BYTES} bytes)",
                    frame.len()
                ),
            ));
        }
        let mut guard = self.inner.write().map_err(|_| lock_poisoned())?;
        let len_before = guard.wal_bytes;
        let write_res = guard.wal_file.write_all(&frame).and_then(|()| {
            if guard.config.sync_on_write {
                guard.wal_file.sync_data()
            } else {
                Ok(())
            }
        });
        if let Err(e) = write_res {
            // Roll back any partial/torn write so subsequent batches never append after garbage (`C-8`).
            let _ = guard.wal_file.set_len(len_before);
            let _ = guard.wal_file.seek(SeekFrom::Start(len_before));
            return Err(e);
        }
        guard.wal_bytes = guard.wal_bytes.saturating_add(frame.len() as u64);

        let StoreInner {
            memtable,
            memtable_bytes,
            ..
        } = &mut *guard;
        for op in ops {
            match op {
                BatchOp::Put(k, v) => {
                    apply_memtable(memtable, memtable_bytes, k.clone(), Some(v.clone()))
                }
                BatchOp::Delete(k) => apply_memtable(memtable, memtable_bytes, k.clone(), None),
            }
        }

        if guard.memtable_bytes >= guard.config.memtable_flush_bytes {
            guard.flush()?;
            if guard.sstables.len() > guard.config.max_sstables {
                guard.compact_sstables()?;
            }
        }
        Ok(())
    }

    /// Flushes the current memtable into a new immutable sorted SSTable and rotates the active WAL.
    pub fn flush(&self) -> io::Result<()> {
        let mut guard = self.inner.write().map_err(|_| lock_poisoned())?;
        guard.flush()
    }

    /// Performs a full compaction: flushes any pending memtable entries, merges all live SSTables
    /// into a single sorted SSTable (dropping overwritten keys and tombstones), atomically updates
    /// `MANIFEST`, and deletes obsolete SSTable and rotated WAL files.
    pub fn compact(&self) -> io::Result<()> {
        let mut guard = self.inner.write().map_err(|_| lock_poisoned())?;
        guard.flush()?;
        guard.compact_sstables()
    }

    /// Returns all live `(key, value)` pairs whose key begins with `prefix`, sorted lexicographically.
    pub fn scan_prefix(&self, prefix: &[u8]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let guard = self.inner.read().map_err(|_| lock_poisoned())?;
        let upper = kv_prefix_upper_bound(prefix);
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

        for (k, v) in &guard.memtable {
            if k.starts_with(prefix) {
                merged.insert(k.clone(), v.clone());
            } else if k.as_slice() > prefix {
                break;
            }
        }
        for sst in &guard.sstables {
            sst.scan_prefix_into(prefix, upper.as_deref(), &mut merged)?;
        }
        Ok(merged
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k, val)))
            .collect())
    }

    /// Returns point-in-time metrics describing the store's memtable, WAL, and SSTables.
    pub fn stats(&self) -> io::Result<DiskStateStoreStats> {
        let guard = self.inner.read().map_err(|_| lock_poisoned())?;
        Ok(DiskStateStoreStats {
            wal_seq: guard.wal_seq,
            wal_bytes: guard.wal_bytes,
            memtable_entries: guard.memtable.len(),
            memtable_bytes: guard.memtable_bytes,
            sstable_count: guard.sstables.len(),
            sstable_total_bytes: guard.sstables.iter().map(|s| s.file_bytes).sum(),
            total_flushes: guard.total_flushes,
            total_compactions: guard.total_compactions,
            bloom_filter_skips: self.bloom_filter_skips.load(Ordering::Relaxed),
        })
    }
}

impl StateStore for DiskStateStore {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.try_get(key).expect("DiskStateStore::get I/O failure")
    }

    fn put_batch(&mut self, ops: &[BatchOp]) {
        self.try_put_batch(ops)
            .expect("DiskStateStore::put_batch I/O failure");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static TEST_DIR_COUNTER: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "xcr_disk_state_store_{tag}_{}_{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn is_send_and_sync() {
        assert_send_sync::<DiskStateStore>();
    }

    #[test]
    fn put_get_delete_and_batch_atomicity() {
        let dir = TempDir::new("basic");
        let mut store = DiskStateStore::open(dir.path(), DiskStateStoreConfig::default()).unwrap();

        assert_eq!(StateStore::get(&store, b"missing"), None);
        store.try_put(b"k1".to_vec(), b"v1".to_vec()).unwrap();
        store.try_put(b"".to_vec(), b"".to_vec()).unwrap();
        assert_eq!(StateStore::get(&store, b"k1"), Some(b"v1".to_vec()));
        assert_eq!(StateStore::get(&store, b""), Some(b"".to_vec()));

        StateStore::put_batch(
            &mut store,
            &[
                BatchOp::Put(b"k2".to_vec(), b"v2".to_vec()),
                BatchOp::Put(b"k3".to_vec(), b"v3".to_vec()),
                BatchOp::Delete(b"k1".to_vec()),
                BatchOp::Put(b"k2".to_vec(), b"v2-updated".to_vec()),
            ],
        );
        assert_eq!(StateStore::get(&store, b"k1"), None);
        assert_eq!(StateStore::get(&store, b"k2"), Some(b"v2-updated".to_vec()));
        assert_eq!(StateStore::get(&store, b"k3"), Some(b"v3".to_vec()));

        store.try_delete(b"k3".to_vec()).unwrap();
        assert_eq!(StateStore::get(&store, b"k3"), None);

        // Empty batch is a no-op.
        let wal_before = store.stats().unwrap().wal_bytes;
        store.try_put_batch(&[]).unwrap();
        assert_eq!(store.stats().unwrap().wal_bytes, wal_before);
    }

    #[test]
    fn reopen_replays_wal_frames() {
        let dir = TempDir::new("wal_replay");
        {
            let store = DiskStateStore::open(dir.path(), DiskStateStoreConfig::default()).unwrap();
            store.try_put(b"alpha".to_vec(), b"1".to_vec()).unwrap();
            store.try_put(b"beta".to_vec(), b"2".to_vec()).unwrap();
            store
                .try_put_batch(&[
                    BatchOp::Put(b"alpha".to_vec(), b"10".to_vec()),
                    BatchOp::Delete(b"beta".to_vec()),
                    BatchOp::Put(b"gamma".to_vec(), b"3".to_vec()),
                ])
                .unwrap();
        }
        let reopened = DiskStateStore::open(dir.path(), DiskStateStoreConfig::default()).unwrap();
        assert_eq!(reopened.try_get(b"alpha").unwrap(), Some(b"10".to_vec()));
        assert_eq!(reopened.try_get(b"beta").unwrap(), None);
        assert_eq!(reopened.try_get(b"gamma").unwrap(), Some(b"3".to_vec()));
        assert_eq!(reopened.stats().unwrap().sstable_count, 0);
    }

    #[test]
    fn manual_and_auto_flush_with_bloom_filter_skips() {
        let dir = TempDir::new("flush_bloom");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 512,
            max_sstables: 16,
            sync_on_write: false,
        };
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();

        for i in 0..200u32 {
            let k = format!("key-{i:04}-a").into_bytes();
            let v = format!("val-{i:04}").into_bytes();
            store.try_put(k, v).unwrap();
        }
        store.flush().unwrap();

        let stats = store.stats().unwrap();
        assert!(stats.sstable_count >= 2);
        assert_eq!(stats.memtable_entries, 0);

        for i in 0..200u32 {
            let k = format!("key-{i:04}-a").into_bytes();
            let v = format!("val-{i:04}").into_bytes();
            assert_eq!(store.try_get(&k).unwrap(), Some(v));
        }

        // Keys inside [min_key, max_key] that do not exist should mostly be filtered by Bloom.
        let skips_before = store.stats().unwrap().bloom_filter_skips;
        for i in 0..100u32 {
            let missing = format!("key-{i:04}-z").into_bytes();
            assert_eq!(store.try_get(&missing).unwrap(), None);
        }
        let skips_after = store.stats().unwrap().bloom_filter_skips;
        assert!(
            skips_after > skips_before,
            "expected Bloom filter to skip negative lookups"
        );
    }

    #[test]
    fn overwrite_and_tombstone_shadowing_across_sstables_and_compaction() {
        let dir = TempDir::new("shadow_compact");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 8,
            sync_on_write: false,
        };
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();

        store.try_put(b"a".to_vec(), b"v1".to_vec()).unwrap();
        store.try_put(b"b".to_vec(), b"v1".to_vec()).unwrap();
        store.try_put(b"c".to_vec(), b"v1".to_vec()).unwrap();
        store.flush().unwrap();

        store.try_put(b"a".to_vec(), b"v2".to_vec()).unwrap();
        store.try_delete(b"b".to_vec()).unwrap();
        store.flush().unwrap();

        store.try_delete(b"c".to_vec()).unwrap();
        store.try_put(b"d".to_vec(), b"v3".to_vec()).unwrap();
        store.flush().unwrap();

        assert_eq!(store.stats().unwrap().sstable_count, 3);
        assert_eq!(store.try_get(b"a").unwrap(), Some(b"v2".to_vec()));
        assert_eq!(store.try_get(b"b").unwrap(), None);
        assert_eq!(store.try_get(b"c").unwrap(), None);
        assert_eq!(store.try_get(b"d").unwrap(), Some(b"v3".to_vec()));

        let size_before = store.stats().unwrap().sstable_total_bytes;
        store.compact().unwrap();
        let stats_after = store.stats().unwrap();
        assert_eq!(stats_after.sstable_count, 1);
        assert_eq!(stats_after.total_compactions, 1);
        assert!(stats_after.sstable_total_bytes < size_before);

        // Old SST files were removed on disk.
        let sst_files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("sst-"))
            .collect();
        assert_eq!(sst_files.len(), 1);

        // Reopen and verify values remain exact.
        drop(store);
        let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
        assert_eq!(reopened.try_get(b"a").unwrap(), Some(b"v2".to_vec()));
        assert_eq!(reopened.try_get(b"b").unwrap(), None);
        assert_eq!(reopened.try_get(b"c").unwrap(), None);
        assert_eq!(reopened.try_get(b"d").unwrap(), Some(b"v3".to_vec()));

        // Deleting all remaining keys and compacting drops all SSTables.
        reopened.try_delete(b"a".to_vec()).unwrap();
        reopened.try_delete(b"d".to_vec()).unwrap();
        reopened.compact().unwrap();
        assert_eq!(reopened.stats().unwrap().sstable_count, 0);
        assert_eq!(reopened.try_get(b"a").unwrap(), None);
    }

    #[test]
    fn auto_compaction_triggers_when_exceeding_max_sstables() {
        let dir = TempDir::new("auto_compact");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 32,
            max_sstables: 3,
            sync_on_write: false,
        };
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();
        for i in 0..10u32 {
            store
                .try_put(format!("k{i:02}").into_bytes(), vec![0xAA; 40])
                .unwrap();
        }
        let stats = store.stats().unwrap();
        assert!(stats.total_compactions >= 1);
        assert!(stats.sstable_count <= cfg.max_sstables);
        for i in 0..10u32 {
            assert_eq!(
                store.try_get(format!("k{i:02}").as_bytes()).unwrap(),
                Some(vec![0xAA; 40])
            );
        }
    }

    #[test]
    fn torn_trailing_wal_frame_is_truncated_and_mid_file_corruption_errors() {
        let dir = TempDir::new("torn_wal");
        let cfg = DiskStateStoreConfig::default();
        {
            let store = DiskStateStore::open(dir.path(), cfg).unwrap();
            store.try_put(b"good".to_vec(), b"1".to_vec()).unwrap();
            store.try_put(b"second".to_vec(), b"2".to_vec()).unwrap();
        }
        let wal = wal_path(dir.path(), 1);
        let original = fs::read(&wal).unwrap();

        // Truncate the last 5 bytes of frame 2 -> frame 1 survives, frame 2 is cleanly dropped.
        let mut torn = original.clone();
        torn.truncate(original.len() - 5);
        fs::write(&wal, &torn).unwrap();
        {
            let store = DiskStateStore::open(dir.path(), cfg).unwrap();
            assert_eq!(store.try_get(b"good").unwrap(), Some(b"1".to_vec()));
            assert_eq!(store.try_get(b"second").unwrap(), None);
            // Subsequent writes still work on the truncated WAL.
            store.try_put(b"after".to_vec(), b"3".to_vec()).unwrap();
        }
        {
            let store = DiskStateStore::open(dir.path(), cfg).unwrap();
            assert_eq!(store.try_get(b"good").unwrap(), Some(b"1".to_vec()));
            assert_eq!(store.try_get(b"after").unwrap(), Some(b"3".to_vec()));
        }

        // Flip a byte inside frame 1's payload while frame 2 is intact -> mid-file corruption Err.
        let mut corrupt = original.clone();
        let frame1_payload_byte = KV_WAL_MAGIC.len() + KV_WAL_FRAME_HEADER_BYTES + 2;
        corrupt[frame1_payload_byte] ^= 0xFF;
        fs::write(&wal, &corrupt).unwrap();
        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Corrupt frame 1's length to a huge value while frame 2 is intact -> Err.
        let mut corrupt_len = original;
        corrupt_len[KV_WAL_MAGIC.len()..KV_WAL_MAGIC.len() + 4]
            .copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        fs::write(&wal, &corrupt_len).unwrap();
        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn corrupt_manifest_and_sstable_are_rejected() {
        let dir = TempDir::new("corrupt_files");
        let cfg = DiskStateStoreConfig::default();
        {
            let store = DiskStateStore::open(dir.path(), cfg).unwrap();
            store.try_put(b"k".to_vec(), b"value-123".to_vec()).unwrap();
            store.flush().unwrap();
        }

        // Corrupt SSTable byte.
        let sst = sst_path(dir.path(), 1);
        let good_sst = fs::read(&sst).unwrap();
        let mut bad_sst = good_sst.clone();
        bad_sst[0] ^= 0x01;
        fs::write(&sst, &bad_sst).unwrap();
        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        fs::write(&sst, &good_sst).unwrap();

        // Corrupt MANIFEST byte.
        let mpath = manifest_path(dir.path());
        let mut bad_manifest = fs::read(&mpath).unwrap();
        bad_manifest[10] ^= 0x80;
        fs::write(&mpath, &bad_manifest).unwrap();
        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn scan_prefix_merges_memtable_and_sstables_in_order() {
        let dir = TempDir::new("scan_prefix");
        let cfg = DiskStateStoreConfig::default();
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();

        store.try_put(b"acc:1".to_vec(), b"old".to_vec()).unwrap();
        store.try_put(b"acc:2".to_vec(), b"two".to_vec()).unwrap();
        store.try_put(b"acc:3".to_vec(), b"gone".to_vec()).unwrap();
        store.try_put(b"tx:1".to_vec(), b"t1".to_vec()).unwrap();
        store.flush().unwrap();

        store.try_put(b"acc:1".to_vec(), b"new".to_vec()).unwrap();
        store.try_delete(b"acc:3".to_vec()).unwrap();
        store.try_put(b"acc:4".to_vec(), b"four".to_vec()).unwrap();

        let accs = store.scan_prefix(b"acc:").unwrap();
        assert_eq!(
            accs,
            vec![
                (b"acc:1".to_vec(), b"new".to_vec()),
                (b"acc:2".to_vec(), b"two".to_vec()),
                (b"acc:4".to_vec(), b"four".to_vec()),
            ]
        );
        let all = store.scan_prefix(b"").unwrap();
        assert_eq!(all.len(), 4);
    }

    #[test]
    fn fails_closed_on_oversized_values_and_oversized_corrupt_wal_tail_c8() {
        let dir = TempDir::new("c8_oversized");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 8 * 1024 * 1024,
            max_sstables: 8,
            sync_on_write: true,
        };
        {
            let store = DiskStateStore::open(dir.path(), cfg).unwrap();
            store.try_put(b"ok".to_vec(), b"value".to_vec()).unwrap();

            // Values > 1 MiB MUST fail closed (`InvalidInput`) and leave state intact.
            let huge_val = vec![0x5Au8; MAX_KV_WAL_FRAME_BYTES + 1];
            let err = store.try_put(b"huge".to_vec(), huge_val).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(store.try_get(b"huge").unwrap(), None);

            // A batch whose combined encoded frame exceeds 1 MiB also fails closed.
            let half = vec![0x33u8; (MAX_KV_WAL_FRAME_BYTES / 2) + 512];
            let err = store
                .try_put_batch(&[
                    BatchOp::Put(b"a".to_vec(), half.clone()),
                    BatchOp::Put(b"b".to_vec(), half),
                ])
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

            // Write > 1 MiB of valid sequential small batches into the WAL.
            let chunk = vec![0x77u8; 32 * 1024];
            for i in 0..40u32 {
                store
                    .try_put(format!("k{i:03}").into_bytes(), chunk.clone())
                    .unwrap();
            }
        }

        // Corrupt frame #1's length to point past EOF while > 1 MiB of valid WAL bytes follow:
        // open MUST fail closed (`InvalidData`) and MUST NOT truncate the WAL!
        let wal = wal_path(dir.path(), 1);
        let original = fs::read(&wal).unwrap();
        assert!(original.len() > MAX_KV_WAL_FRAME_BYTES);
        let mut corrupt = original.clone();
        corrupt[KV_WAL_MAGIC.len()..KV_WAL_MAGIC.len() + 4]
            .copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        fs::write(&wal, &corrupt).unwrap();

        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            fs::read(&wal).unwrap(),
            corrupt,
            "oversized corrupt WAL must never be silently truncated"
        );
    }

    #[test]
    fn streaming_kway_compaction_merges_multiple_sstables_accurately() {
        let dir = TempDir::new("c8_kway_compact");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 16,
            sync_on_write: false,
        };
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();

        // Create 4 overlapping SSTables with > 64 keys (spanning multiple stride-16 blocks).
        for round in 0..4u32 {
            for k in 0..64u32 {
                let key = format!("key-{k:03}").into_bytes();
                if round == 3 && k % 5 == 0 {
                    store.try_delete(key).unwrap();
                } else if k % (round + 1) == 0 {
                    store
                        .try_put(key, format!("round-{round}-k-{k}").into_bytes())
                        .unwrap();
                }
            }
            store.flush().unwrap();
        }
        assert_eq!(store.stats().unwrap().sstable_count, 4);

        let before = store.scan_prefix(b"").unwrap();
        store.compact().unwrap();
        assert_eq!(store.stats().unwrap().sstable_count, 1);
        assert_eq!(store.scan_prefix(b"").unwrap(), before);

        drop(store);
        let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
        assert_eq!(reopened.scan_prefix(b"").unwrap(), before);
    }
}
