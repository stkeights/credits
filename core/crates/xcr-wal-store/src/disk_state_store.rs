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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Crash-safe, zero-dependency, pure-Rust leveled LSM-tree persistent key-value store
//! ([`DiskStateStore`]) with fallible [`io::Result`] APIs (`try_get`, `try_put`, `try_delete`,
//! `try_put_batch`).
//!
//! - Backwards-reads legacy `XCRSST01` flat-indexed SSTables and legacy un-checksummed `XCRSST02`
//!   files seamlessly while writing `XCRSST02` two-level partitioned block-indexed SSTables
//!   (`8 KiB` data blocks, `16 KiB` leaf index partitions, per-partition Bloom filters,
//!   Merkle-chained per-block/per-partition/footer SHA3-256 checksums, and compact top-level index
//!   — `< 10 MiB` RAM even at 1B+ keys, `[S2-EXIST-2]`, `S3-09`).
//! - Performs bounded-memory streaming 7-level LSM compaction (`L0 -> L1 -> ... -> L6`, scaling
//!   target SSTable sizes up to `512 MiB` at deep levels) with non-overlapping sorted runs in
//!   `L1..=L6` and size-ratio triggers (`S3-09`).
//! - Uses store-wide bounded LRU caches for open SSTable file descriptors (`MAX_OPEN_SST_FILES =
//!   256`) and decoded V2 partitions (`DEFAULT_PARTITION_CACHE_BYTES = 256 MiB`) plus fast
//!   header/footer/index-checksum startup verification (with explicit
//!   [`DiskStateStore::verify_all_sst_checksums`] full-file scrubbing, `S3-09`).
//! - Exposes streaming range & Merkle-range readers ([`DiskStateStore::scan_range_stream`],
//!   [`DiskStateStore::scan_range_merkle_stream`], [`DiskStateStore::for_each_range`]) and
//!   zero-RAM-accumulation staging SST ingestion
//!   ([`DiskStateStore::write_verified_sync_chunk_to_staging_sst`],
//!   [`DiskStateStore::ingest_staging_ssts`],
//!   [`DiskStateStore::replace_all_from_staging_ssts`]).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: On-disk `XCRMNF01` manifest, `XCRKWL01` WAL batch, and
//!   `XCRSST01` / `XCRSST02` SSTable formats remain backwards-readable across node upgrades.

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use xcr_crypto::{
    DISK_STATE_RANGE_EMPTY_DOMAIN, DISK_STATE_RANGE_LEAF_DOMAIN, DISK_STATE_RANGE_NODE_DOMAIN,
    Sha3_256, domain_hash,
};
use xcr_durable_fs::{
    is_symlink_or_reparse, open_or_create_rw_nofollow, open_regular_nofollow, open_rw_nofollow,
    open_unique_sibling_tmp, read_regular_nofollow, rename_durably, replace_file_durably, sync_dir,
};
use xcr_primitives::Hash32;
use xcr_state::disk_formats::{
    DiskFormatError, KV_MANIFEST_FILE_NAME, KV_MAX_TAIL_SCAN_BYTES,
    KV_SST_CHECKSUM_AND_MAGIC_BYTES, KV_SST_TRAILER_BYTES, KV_SST_V2_TRAILER_BYTES,
    KV_WAL_FRAME_HEADER_BYTES, KvBloomFilter, KvEntry, KvManifest, KvSparseIndexEntry, KvSstLookup,
    KvSstTrailer, KvSstV2Trailer, decode_kv_sst_footer, decode_kv_sst_sparse_index,
    decode_kv_wal_payload, encode_kv_record, encode_kv_wal_frame, kv_entry_mem_bytes,
    kv_parse_numbered_file, kv_prefix_upper_bound, kv_sst_block_range, kv_sst_decode_all_records,
    kv_sst_lookup_in_block, kv_wal_frame_checksum, kv_wal_has_valid_frame_in_tail,
};
use xcr_state::store::BatchOp;

pub use xcr_state::disk_formats::{
    KV_DEFAULT_MAX_SSTABLES as DEFAULT_MAX_SSTABLES,
    KV_DEFAULT_MEMTABLE_FLUSH_BYTES as DEFAULT_MEMTABLE_FLUSH_BYTES, KV_MANIFEST_MAGIC,
    KV_SST_MAGIC, KV_SST_V2_DEFAULT_BLOCK_BYTES as SST_V2_DEFAULT_BLOCK_BYTES,
    KV_SST_V2_DEFAULT_INDEX_PARTITION_BYTES as SST_V2_DEFAULT_INDEX_PARTITION_BYTES,
    KV_SST_V2_MAGIC, KV_WAL_MAGIC,
};

/// Number of LSM levels managed by [`DiskStateStore`] (`L0`, `L1 = 64 MiB`, `L2 = 640 MiB`,
/// `L3 = 6.4 GiB`, `L4 = 64 GiB`, `L5 = 640 GiB`, `L6 = 6.4 TiB`, `S3-09`).
pub const MAX_LSM_LEVELS: usize = 7;

/// Default store-wide open SSTable file-descriptor LRU cache limit (`S3-09`), eliminating
/// `EMFILE` descriptor exhaustion past `1,024+` SSTables on multi-TB databases.
pub const MAX_OPEN_SST_FILES: usize = 256;

/// Default store-wide hard byte cap for the decoded `XCRSST02` partition LRU cache (`256 MiB`,
/// `S3-09`), bounding partition metadata memory regardless of SSTable count.
pub const DEFAULT_PARTITION_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum scaled target SSTable file size at deep LSM levels (`L5`/`L6`, `512 MiB`, `S3-09`).
pub const MAX_SCALED_SST_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum encoded size of a single KV WAL batch frame or stored value (`1 MiB`, `WAL Audit C-8`).
/// Enforced fail-closed on both writes and WAL replay so no valid torn tail can exceed the
/// `KV_MAX_TAIL_SCAN_BYTES` recovery bound and oversized corruption is never silently truncated.
pub const MAX_KV_WAL_FRAME_BYTES: usize = KV_MAX_TAIL_SCAN_BYTES as usize;

/// Upper bound for reading `MANIFEST` into memory (`4 MiB` — supports 500K+ SSTable IDs).
const MAX_MANIFEST_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Upper bound for any single legacy V1 metadata section (`64 MiB`).
const MAX_V1_META_SECTION_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound for any single legacy V1 data block (`32 MiB`, covering 16 x 1 MiB max WAL values
/// plus key/framing overhead while rejecting 512 MiB corrupt-block OOM allocations).
const MAX_V1_SSTABLE_BLOCK_BYTES: u64 = 32 * 1024 * 1024;
/// Upper bound for a single V2 top-level index or footer section (`64 MiB`, scales past 10B keys).
const MAX_V2_TOP_INDEX_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound for any single V2 leaf-index or Bloom-filter partition block (`8 MiB`).
const MAX_V2_PARTITION_SECTION_BYTES: u64 = 8 * 1024 * 1024;
/// Upper bound for any single V2 data block (`8 MiB`, matching [`MAX_V2_PARTITION_SECTION_BYTES`]
/// and comfortably exceeding 64 KiB target blocks or single 1 MiB WAL values).
const MAX_V2_DATA_BLOCK_BYTES: u64 = MAX_V2_PARTITION_SECTION_BYTES;

/// Maximum keys accumulated into one `XCRSST02` partition before flushing its Bloom & leaf index.
const SST_V2_PARTITION_MAX_KEYS: usize = 32_768;

/// V2 footer extension flag indicating per-block, per-partition, and footer/top-index checksums.
const V2_FOOTER_FLAG_BLOCK_CHECKSUMS: u32 = 1;
/// Section kind tag for `XCRSST02` data block checksums.
const V2_SEC_DATA: u8 = 1;
/// Section kind tag for `XCRSST02` partition Bloom filter checksums.
const V2_SEC_BLOOM: u8 = 2;
/// Section kind tag for `XCRSST02` partition leaf index checksums.
const V2_SEC_LEAF: u8 = 3;

/// Monotonic unique cache-key allocator so live and temporary staging SSTables never collide in
/// [`OpenFileLru`] or [`GlobalPartitionLru`].
static NEXT_SST_CACHE_KEY: AtomicU64 = AtomicU64::new(1);

/// Default L1 byte budget before leveled compaction promotes overlapping runs into L2 (`64 MiB`).
pub const DEFAULT_L1_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Default size multiplier between adjacent LSM levels (`L2 = 10 * L1`, ..., `L6 = 10^5 * L1`).
pub const DEFAULT_LEVEL_SIZE_MULTIPLIER: u64 = 10;
/// Default base target file size for split output SSTables in `L1..=L2` (`64 MiB`, scaling up to
/// `512 MiB` at `L5..=L6`).
pub const DEFAULT_MAX_SST_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Configuration for [`DiskStateStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskStateStoreConfig {
    /// Approximate memtable byte size that triggers an automatic flush to an immutable SSTable.
    pub memtable_flush_bytes: usize,
    /// Maximum number of L0 SSTables tolerated before automatic leveled compaction runs.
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

/// Tuning parameters for `XCRSST02` two-level block indexing and 7-level LSM compaction
/// (`L0 -> L1 -> ... -> L6`, `S3-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeveledCompactionConfig {
    /// Target byte size of each sorted data block (`4 KiB`..=`16 KiB` recommended; default `8 KiB`).
    pub target_data_block_bytes: usize,
    /// Target byte size of each leaf index partition (default `16 KiB`).
    pub target_index_partition_bytes: usize,
    /// Target maximum byte size of level `L1` before compacting into `L2` (default `64 MiB`).
    pub l1_max_bytes: u64,
    /// Size ratio between level `k` and level `k + 1` (default `10`).
    pub level_size_multiplier: u64,
    /// Base target file byte cap when splitting compacted `L1..=L2` output SSTables (default
    /// `64 MiB`; automatically scales `2x` at `L3`, `4x` at `L4`, and `8x` up to `512 MiB` at
    /// `L5..=L6` via [`Self::target_sst_file_bytes_for_level`]).
    pub max_sst_file_bytes: u64,
}

impl Default for LeveledCompactionConfig {
    fn default() -> Self {
        Self {
            target_data_block_bytes: SST_V2_DEFAULT_BLOCK_BYTES,
            target_index_partition_bytes: SST_V2_DEFAULT_INDEX_PARTITION_BYTES,
            l1_max_bytes: DEFAULT_L1_MAX_BYTES,
            level_size_multiplier: DEFAULT_LEVEL_SIZE_MULTIPLIER,
            max_sst_file_bytes: DEFAULT_MAX_SST_FILE_BYTES,
        }
    }
}

impl LeveledCompactionConfig {
    fn normalized(mut self) -> Self {
        self.target_data_block_bytes = self.target_data_block_bytes.clamp(1024, 64 * 1024);
        self.target_index_partition_bytes =
            self.target_index_partition_bytes.clamp(1024, 256 * 1024);
        self.l1_max_bytes = self.l1_max_bytes.max(16 * 1024);
        self.level_size_multiplier = self.level_size_multiplier.max(2);
        self.max_sst_file_bytes = self.max_sst_file_bytes.max(16 * 1024);
        self
    }

    /// Returns the total byte budget of LSM level `level` (`L1 = l1_max_bytes`,
    /// `Lk = l1_max_bytes * level_size_multiplier^(k - 1)` for `1 <= k < MAX_LSM_LEVELS`).
    pub fn level_budget_bytes(&self, level: usize) -> u64 {
        if level == 0 {
            return 0;
        }
        let mut budget = self.l1_max_bytes;
        for _ in 1..level {
            budget = budget.saturating_mul(self.level_size_multiplier);
        }
        budget
    }

    /// Returns the target split file size for compacted SSTables written at `level` (`S3-09`):
    /// `1x` (`64 MiB` default) at `L0..=L2`, `2x` (`128 MiB`) at `L3`, `4x` (`256 MiB`) at `L4`,
    /// and `8x` (`512 MiB` cap) at `L5..=L6`.
    pub fn target_sst_file_bytes_for_level(&self, level: usize) -> u64 {
        let base = self.max_sst_file_bytes;
        let cap = MAX_SCALED_SST_FILE_BYTES.max(base);
        match level {
            0..=2 => base,
            3 => base.saturating_mul(2).min(cap),
            4 => base.saturating_mul(4).min(cap),
            _ => base.saturating_mul(8).min(cap),
        }
    }
}

/// Store-wide bounded LRU cache budgets for open SSTable file descriptors and decoded `XCRSST02`
/// partition metadata (`S3-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskStateStoreCacheConfig {
    /// Maximum number of simultaneously open SSTable file handles cached across the entire store
    /// (default [`MAX_OPEN_SST_FILES`] = `256`).
    pub max_open_files: usize,
    /// Hard upper bound in bytes for decoded `XCRSST02` Bloom + leaf-index partitions cached
    /// across all SSTables in this store (default [`DEFAULT_PARTITION_CACHE_BYTES`] = `256 MiB`).
    pub partition_cache_bytes: usize,
}

impl Default for DiskStateStoreCacheConfig {
    fn default() -> Self {
        Self {
            max_open_files: MAX_OPEN_SST_FILES,
            partition_cache_bytes: DEFAULT_PARTITION_CACHE_BYTES,
        }
    }
}

impl DiskStateStoreCacheConfig {
    fn normalized(mut self) -> Self {
        self.max_open_files = self.max_open_files.max(1);
        self
    }
}

/// Point-in-time diagnostics for [`DiskStateStore`]'s bounded open-file and partition LRU caches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskStateStoreCacheStats {
    pub open_files: usize,
    pub max_open_files: usize,
    pub file_reopens: u64,
    pub file_evictions: u64,
    pub partition_cache_entries: usize,
    pub partition_cache_bytes: usize,
    pub partition_cache_cap_bytes: usize,
    pub partition_cache_hits: u64,
    pub partition_cache_misses: u64,
    pub partition_cache_evictions: u64,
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

/// Per-level SSTable occupancy snapshot for a [`DiskStateStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LevelStats {
    pub sstable_count: usize,
    pub total_bytes: u64,
    pub entry_count: u64,
}

/// Extended LSM-level and `XCRSST02` index-footprint diagnostics for [`DiskStateStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskStateStoreLevelStats {
    pub levels: [LevelStats; MAX_LSM_LEVELS],
    pub total_top_index_bytes: u64,
    pub v1_sstable_count: usize,
    pub v2_sstable_count: usize,
}

/// One paginated slice returned by [`DiskStateStore::scan_range_stream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskRangePage {
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
    /// Exclusive continuation key (lexicographically greater than the last key returned) when
    /// `has_more == true`, or `None` when the requested range is exhausted.
    pub next_start_key: Option<Vec<u8>>,
    pub has_more: bool,
}

/// One Merkle-authenticated paginated slice returned by [`DiskStateStore::scan_range_merkle_stream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskMerkleRangePage {
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
    /// Deterministic binary Merkle root committing every `(key, value)` entry in `entries`.
    pub range_merkle_root: Hash32,
    pub next_start_key: Option<Vec<u8>>,
    pub has_more: bool,
}

/// Metadata returned when a verified sync chunk is streamed directly to a staging `XCRSST02` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedSstInfo {
    pub path: PathBuf,
    pub entry_count: u64,
    pub file_bytes: u64,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub top_index_bytes: usize,
}

/// Crash-safe persistent key-value store backed by a checksummed WAL, leveled two-level
/// partitioned `XCRSST02` SSTables (backwards-reading `XCRSST01`), and an atomic `MANIFEST`.
///
/// Safe for concurrent readers and writers (`Send + Sync`). All read, write, flush, compaction,
/// and staging methods return explicit [`io::Result`] and fail closed on disk I/O or corruption
/// without panicking.
pub struct DiskStateStore {
    inner: RwLock<StoreInner>,
    open_files: Arc<Mutex<OpenFileLru>>,
    partition_cache: Arc<Mutex<GlobalPartitionLru>>,
    bloom_filter_skips: AtomicU64,
}

/// RAII guard for a temporary disk-backed staging [`DiskStateStore`] directory (such as
/// `sync_stage_sst/` during catch-up WAN state sync).
///
/// Closes the underlying [`DiskStateStore`] handles (releasing `state.lock`, WAL, and SSTable
/// file handles — required on Windows) and recursively deletes the temporary directory on drop,
/// early error return, or explicit [`Self::close_and_remove`], eliminating staging disk leaks.
pub struct TempStagingDiskStateStore {
    dir: PathBuf,
    store: Option<DiskStateStore>,
    cleanup_on_drop: bool,
}

impl TempStagingDiskStateStore {
    /// Clears any stale non-symlink staging directory at `dir` and opens a fresh temporary
    /// [`DiskStateStore`] inside it.
    pub fn open(dir: impl AsRef<Path>, config: DiskStateStoreConfig) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            if matches!(is_symlink_or_reparse(&dir), Ok(true)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to open staging DiskStateStore inside symbolic link or reparse point",
                ));
            }
            if meta.is_dir() {
                fs::remove_dir_all(&dir)?;
            } else {
                fs::remove_file(&dir)?;
            }
        }
        let store = DiskStateStore::open(&dir, config)?;
        Ok(Self {
            dir,
            store: Some(store),
            cleanup_on_drop: true,
        })
    }

    /// Returns the staging directory path on disk.
    #[inline]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns a reference to the live staging [`DiskStateStore`], or `None` only if already
    /// closed.
    #[inline]
    pub fn store(&self) -> Option<&DiskStateStore> {
        self.store.as_ref()
    }

    /// Explicitly closes all store handles and deletes the staging directory immediately.
    pub fn close_and_remove(mut self) -> io::Result<()> {
        self.cleanup_on_drop = false;
        drop(self.store.take());
        match fs::remove_dir_all(&self.dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

impl Drop for TempStagingDiskStateStore {
    fn drop(&mut self) {
        drop(self.store.take());
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

struct StoreInner {
    dir: PathBuf,
    /// Exclusive OS advisory lock (`state.lock`) held for the lifetime of the store (`13 H-02`)
    /// so concurrent processes cannot corrupt `MANIFEST`, WAL, or SSTables simultaneously.
    _dir_lock: File,
    config: DiskStateStoreConfig,
    leveled: LeveledCompactionConfig,
    open_files: Arc<Mutex<OpenFileLru>>,
    partition_cache: Arc<Mutex<GlobalPartitionLru>>,
    memtable: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    memtable_bytes: usize,
    wal_seq: u64,
    wal_file: File,
    wal_bytes: u64,
    next_sst_id: u64,
    /// Live SSTables ordered by `(level ASC, newest-first within L0, min_key ASC within L1..=L6)`.
    sstables: Vec<SstTable>,
    total_flushes: u64,
    total_compactions: u64,
}

/// Bounded store-wide LRU cache of open SSTable [`File`] handles (`S3-09`).
struct OpenFileLru {
    cap: usize,
    clock: u64,
    entries: BTreeMap<u64, (Arc<Mutex<File>>, u64)>,
    lru: BTreeSet<(u64, u64)>,
    reopens: u64,
    evictions: u64,
}

impl OpenFileLru {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            clock: 0,
            entries: BTreeMap::new(),
            lru: BTreeSet::new(),
            reopens: 0,
            evictions: 0,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn get_or_open(
        cache: &Mutex<Self>,
        cache_key: u64,
        path: &Path,
    ) -> io::Result<Arc<Mutex<File>>> {
        {
            let mut guard = cache.lock().map_err(|_| lock_poisoned())?;
            if let Some(old_ts) = guard.entries.get(&cache_key).map(|(_, ts)| *ts) {
                guard.lru.remove(&(old_ts, cache_key));
                let ts = guard.next_tick();
                guard.lru.insert((ts, cache_key));
                if let Some((file, stored_ts)) = guard.entries.get_mut(&cache_key) {
                    *stored_ts = ts;
                    return Ok(Arc::clone(file));
                }
            }
        }
        // Open outside the cache lock so slow filesystem metadata lookups never stall cache hits.
        let opened = open_regular_nofollow(path)?;
        let handle = Arc::new(Mutex::new(opened));
        let mut guard = cache.lock().map_err(|_| lock_poisoned())?;
        if let Some(old_ts) = guard.entries.get(&cache_key).map(|(_, ts)| *ts) {
            guard.lru.remove(&(old_ts, cache_key));
            let ts = guard.next_tick();
            guard.lru.insert((ts, cache_key));
            if let Some((existing, stored_ts)) = guard.entries.get_mut(&cache_key) {
                *stored_ts = ts;
                return Ok(Arc::clone(existing));
            }
        }
        while guard.entries.len() >= guard.cap {
            let Some((evict_ts, evict_key)) = guard.lru.pop_first() else {
                break;
            };
            let _ = evict_ts;
            if guard.entries.remove(&evict_key).is_some() {
                guard.evictions = guard.evictions.saturating_add(1);
            }
        }
        let ts = guard.next_tick();
        guard.entries.insert(cache_key, (Arc::clone(&handle), ts));
        guard.lru.insert((ts, cache_key));
        guard.reopens = guard.reopens.saturating_add(1);
        Ok(handle)
    }

    fn evict(&mut self, cache_key: u64) {
        if let Some((_, ts)) = self.entries.remove(&cache_key) {
            self.lru.remove(&(ts, cache_key));
        }
    }
}

/// Bounded store-wide byte-budgeted LRU cache of decoded `XCRSST02` partitions (`S3-09`).
struct GlobalPartitionLru {
    cap_bytes: usize,
    current_bytes: usize,
    clock: u64,
    entries: BTreeMap<(u64, usize), (Arc<CachedV2Partition>, u64)>,
    lru: BTreeSet<(u64, u64, usize)>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl GlobalPartitionLru {
    fn new(cap_bytes: usize) -> Self {
        Self {
            cap_bytes,
            current_bytes: 0,
            clock: 0,
            entries: BTreeMap::new(),
            lru: BTreeSet::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn get(&mut self, key: (u64, usize)) -> Option<Arc<CachedV2Partition>> {
        if let Some(old_ts) = self.entries.get(&key).map(|(_, ts)| *ts) {
            self.lru.remove(&(old_ts, key.0, key.1));
            let ts = self.next_tick();
            self.lru.insert((ts, key.0, key.1));
            if let Some((part, stored_ts)) = self.entries.get_mut(&key) {
                *stored_ts = ts;
                self.hits = self.hits.saturating_add(1);
                return Some(Arc::clone(part));
            }
        }
        self.misses = self.misses.saturating_add(1);
        None
    }

    fn insert(&mut self, key: (u64, usize), part: Arc<CachedV2Partition>) {
        if part.approx_bytes > self.cap_bytes {
            return;
        }
        if let Some((old_part, old_ts)) = self.entries.remove(&key) {
            self.lru.remove(&(old_ts, key.0, key.1));
            self.current_bytes = self.current_bytes.saturating_sub(old_part.approx_bytes);
        }
        while self.current_bytes.saturating_add(part.approx_bytes) > self.cap_bytes {
            let Some((_, tbl_key, part_idx)) = self.lru.pop_first() else {
                break;
            };
            if let Some((evicted, _)) = self.entries.remove(&(tbl_key, part_idx)) {
                self.current_bytes = self.current_bytes.saturating_sub(evicted.approx_bytes);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        let ts = self.next_tick();
        self.current_bytes = self.current_bytes.saturating_add(part.approx_bytes);
        self.entries.insert(key, (part, ts));
        self.lru.insert((ts, key.0, key.1));
    }

    fn evict_table(&mut self, cache_key: u64) {
        let keys: Vec<(u64, usize)> = self
            .entries
            .range((cache_key, 0)..=(cache_key, usize::MAX))
            .map(|(&k, _)| k)
            .collect();
        for key in keys {
            if let Some((part, ts)) = self.entries.remove(&key) {
                self.lru.remove(&(ts, key.0, key.1));
                self.current_bytes = self.current_bytes.saturating_sub(part.approx_bytes);
            }
        }
    }
}

fn evict_table_caches(
    open_files: &Mutex<OpenFileLru>,
    partition_cache: &Mutex<GlobalPartitionLru>,
    cache_keys: &[u64],
) {
    if cache_keys.is_empty() {
        return;
    }
    if let Ok(mut files) = open_files.lock() {
        for &k in cache_keys {
            files.evict(k);
        }
    }
    if let Ok(mut parts) = partition_cache.lock() {
        for &k in cache_keys {
            parts.evict_table(k);
        }
    }
}

#[derive(Clone, Debug)]
struct SstV2BlockHandle {
    first_key: Vec<u8>,
    offset: u64,
    len: u32,
    checksum: [u8; 8],
}

#[derive(Clone, Debug)]
struct SstV2TopIndexEntry {
    first_key: Vec<u8>,
    last_key: Vec<u8>,
    leaf_index_offset: u64,
    leaf_index_len: u32,
    leaf_checksum: [u8; 8],
    bloom_offset: u64,
    bloom_len: u32,
    bloom_checksum: [u8; 8],
}

struct CachedV2Partition {
    bloom: KvBloomFilter,
    blocks: Vec<SstV2BlockHandle>,
    approx_bytes: usize,
}

impl CachedV2Partition {
    fn new(bloom: KvBloomFilter, blocks: Vec<SstV2BlockHandle>) -> Self {
        let blocks_bytes = blocks.iter().fold(0usize, |acc, b| {
            acc.saturating_add(
                std::mem::size_of::<SstV2BlockHandle>().saturating_add(b.first_key.len()),
            )
        });
        let approx_bytes = std::mem::size_of::<Self>()
            .saturating_add(bloom.bits.len())
            .saturating_add(blocks_bytes)
            .saturating_add(64);
        Self {
            bloom,
            blocks,
            approx_bytes,
        }
    }
}

struct SstV1Meta {
    index_offset: u64,
    index: Vec<KvSparseIndexEntry>,
    bloom: KvBloomFilter,
}

struct SstV2Meta {
    top_index: Vec<SstV2TopIndexEntry>,
    top_index_bytes: u64,
    #[allow(dead_code)]
    block_count: u64,
    #[allow(dead_code)]
    target_block_bytes: u32,
    has_block_checksums: bool,
}

enum SstFormatMeta {
    V1(SstV1Meta),
    V2(SstV2Meta),
}

struct SstTable {
    id: u64,
    cache_key: u64,
    level: u8,
    path: PathBuf,
    file_bytes: u64,
    entry_count: u64,
    min_key: Vec<u8>,
    max_key: Vec<u8>,
    full_checksum: [u8; 32],
    meta: SstFormatMeta,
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

/// Returns the exclusive advisory lock file path (`<dir>/state.lock`) for a [`DiskStateStore`].
pub fn state_lock_path(dir: &Path) -> PathBuf {
    dir.join("state.lock")
}

fn acquire_state_lock(dir: &Path) -> io::Result<File> {
    let lock_path = state_lock_path(dir);
    crate::ledger::open_and_lock_exclusively(&lock_path)
}

fn manifest_matches_on_disk(dir: &Path, expected: &KvManifest) -> bool {
    let path = manifest_path(dir);
    let Ok(raw) = read_regular_nofollow(&path, MAX_MANIFEST_FILE_BYTES) else {
        return false;
    };
    let Ok(decoded) = KvManifest::decode(&raw) else {
        return false;
    };
    decoded.wal_seq == expected.wal_seq
        && decoded.next_sst_id == expected.next_sst_id
        && decoded.sst_ids == expected.sst_ids
}

fn wal_path(dir: &Path, seq: u64) -> PathBuf {
    dir.join(format!("wal-{seq}.log"))
}

fn sst_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("sst-{id}.dat"))
}

fn staging_sst_path(dir: &Path, staging_id: u64) -> PathBuf {
    dir.join(format!("staging-sst-{staging_id}.dat"))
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

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> io::Result<u32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| invalid_data("u32 offset overflow"))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| invalid_data("truncated u32 in SSTable metadata"))?;
    *pos = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], pos: &mut usize) -> io::Result<u64> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| invalid_data("u64 offset overflow"))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| invalid_data("truncated u64 in SSTable metadata"))?;
    *pos = end;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_len_prefixed_bytes(bytes: &[u8], pos: &mut usize) -> io::Result<Vec<u8>> {
    let len = read_u32_le(bytes, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| invalid_data("byte slice length overflow"))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| invalid_data("truncated byte slice in SSTable metadata"))?;
    *pos = end;
    Ok(slice.to_vec())
}

/// Computes the deterministic binary Merkle root over a sorted `(key, value)` range page.
pub fn compute_kv_range_merkle_root(entries: &[(Vec<u8>, Vec<u8>)]) -> Hash32 {
    if entries.is_empty() {
        return domain_hash(DISK_STATE_RANGE_EMPTY_DOMAIN, &[]);
    }
    let mut level: Vec<Hash32> = entries
        .iter()
        .map(|(k, v)| {
            let klen = (k.len() as u64).to_le_bytes();
            let vlen = (v.len() as u64).to_le_bytes();
            domain_hash(
                DISK_STATE_RANGE_LEAF_DOMAIN,
                &[&klen, k.as_slice(), &vlen, v.as_slice()],
            )
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                left
            };
            next.push(domain_hash(
                DISK_STATE_RANGE_NODE_DOMAIN,
                &[left.as_bytes(), right.as_bytes()],
            ));
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Scans `tail` (up to `KV_MAX_TAIL_SCAN_BYTES`) starting at byte 1 to detect whether a complete,
/// checksum-valid WAL frame follows a damaged frame header/length.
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
    let mut file = open_or_create_rw_nofollow(path)?;
    // `LO-06`: Truncate ONLY AFTER verifying the open handle is a regular non-symlink file.
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&KV_WAL_MAGIC)?;
    file.sync_all()?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sync_dir(parent)?;
    }
    Ok(file)
}

fn open_and_replay_wal(
    path: &Path,
    memtable: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    memtable_bytes: &mut usize,
) -> io::Result<(File, u64)> {
    match is_symlink_or_reparse(path) {
        Ok(true) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to open WAL through symbolic link or reparse point",
            ));
        }
        Ok(false) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let file = create_fresh_wal(path)?;
            return Ok((file, KV_WAL_MAGIC.len() as u64));
        }
        Err(e) => return Err(e),
    }
    let mut file = open_rw_nofollow(path)?;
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
            // `DA-C1-2`: Before failing closed on a bad checksum when `frame_end < file_len`
            // (for example, a pre-allocated `[0u8; 4096]` zero page or a torn EOF frame > 36 B
            // where `payload_len` decoded smaller than the remaining bytes), verify whether any
            // valid checksummed WAL frame follows `offset`. If none follows within the bounded
            // torn-tail scan window, truncate the uncommitted EOF tail cleanly; if a valid frame
            // DOES follow (mid-log corruption) or the tail exceeds `KV_MAX_TAIL_SCAN_BYTES`,
            // fail closed.
            if frame_end < file_len && has_valid_frame_after(&mut file, offset, file_len)? {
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

/// Streaming writer that feeds every byte of an SSTable file through `Sha3_256` while buffering
/// writes directly to disk (`O(64 KiB)` RAM).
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

    #[cfg(test)]
    fn finish_with_magic(mut self, magic: &[u8; 8]) -> io::Result<u64> {
        let checksum = self.hasher.finalize();
        self.writer.write_all(&checksum)?;
        self.writer.write_all(magic)?;
        let total = self.bytes_written.saturating_add(40);
        self.writer.flush()?;
        self.writer
            .into_inner()
            .map_err(|e| e.into_error())?
            .sync_all()?;
        Ok(total)
    }
}

/// Computes an 8-byte SHA3-256 section checksum binding `(kind, offset, len, data)` for
/// `XCRSST02` data blocks, partition Bloom filters, and partition leaf indices (`S3-09`).
#[inline]
fn v2_section_checksum(kind: u8, offset: u64, data: &[u8]) -> [u8; 8] {
    let mut h = Sha3_256::new();
    h.update(b"XCR.SST2.BLK");
    h.update(&[kind]);
    h.update(&offset.to_le_bytes());
    h.update(&(data.len() as u64).to_le_bytes());
    h.update(data);
    let digest = h.finalize();
    [
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]
}

/// Computes the 32-byte SHA3-256 metadata checksum authenticating the `XCRSST02` top-level index,
/// footer prefix + flags, and 40-byte trailer header on fast startup `open()` (`S3-09`).
#[inline]
fn compute_v2_meta_checksum(
    top_index_bytes: &[u8],
    footer_prefix_with_flags: &[u8],
    trailer_prefix_40: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"XCR.SST2.META");
    h.update(&(top_index_bytes.len() as u64).to_le_bytes());
    h.update(top_index_bytes);
    h.update(&(footer_prefix_with_flags.len() as u64).to_le_bytes());
    h.update(footer_prefix_with_flags);
    h.update(trailer_prefix_40);
    h.finalize()
}

fn read_checksum8(bytes: &[u8], pos: &mut usize) -> io::Result<[u8; 8]> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| invalid_data("checksum offset overflow"))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| invalid_data("truncated 8-byte checksum in SSTable metadata"))?;
    *pos = end;
    Ok([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ])
}

fn encode_v2_leaf_index(
    blocks: &[SstV2BlockHandle],
    with_checksums: bool,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let count = u32::try_from(blocks.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "leaf index block count > u32"))?;
    out.extend_from_slice(&count.to_le_bytes());
    for blk in blocks {
        out.extend_from_slice(&blk.offset.to_le_bytes());
        out.extend_from_slice(&blk.len.to_le_bytes());
        if with_checksums {
            out.extend_from_slice(&blk.checksum);
        }
        let klen = u32::try_from(blk.first_key.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "index key length > u32"))?;
        out.extend_from_slice(&klen.to_le_bytes());
        out.extend_from_slice(&blk.first_key);
    }
    Ok(())
}

fn decode_v2_leaf_index(
    bytes: &[u8],
    file_bytes: u64,
    with_checksums: bool,
) -> io::Result<Vec<SstV2BlockHandle>> {
    let mut pos = 0usize;
    let count = read_u32_le(bytes, &mut pos)? as usize;
    if count == 0 {
        return Err(invalid_data("SSTable V2 leaf index is empty"));
    }
    let mut out = Vec::with_capacity(count.min(4096));
    let mut prev_end = 0u64;
    for _ in 0..count {
        let offset = read_u64_le(bytes, &mut pos)?;
        let len = read_u32_le(bytes, &mut pos)?;
        let checksum = if with_checksums {
            read_checksum8(bytes, &mut pos)?
        } else {
            [0u8; 8]
        };
        let first_key = read_len_prefixed_bytes(bytes, &mut pos)?;
        let end = offset
            .checked_add(u64::from(len))
            .ok_or_else(|| invalid_data("SSTable V2 block range overflow"))?;
        if len == 0
            || u64::from(len) > MAX_V2_DATA_BLOCK_BYTES
            || offset < prev_end
            || end > file_bytes
        {
            return Err(invalid_data("SSTable V2 leaf index block range is invalid"));
        }
        prev_end = end;
        out.push(SstV2BlockHandle {
            first_key,
            offset,
            len,
            checksum,
        });
    }
    if pos != bytes.len() {
        return Err(invalid_data("trailing bytes in SSTable V2 leaf index"));
    }
    Ok(out)
}

fn decode_v2_top_index(
    bytes: &[u8],
    top_index_offset: u64,
    expected_partitions: u64,
    with_checksums: bool,
) -> io::Result<Vec<SstV2TopIndexEntry>> {
    let mut pos = 0usize;
    let count = read_u64_le(bytes, &mut pos)?;
    if count != expected_partitions {
        return Err(invalid_data(
            "SSTable V2 top-level partition count mismatch",
        ));
    }
    let count_usize = usize::try_from(count)
        .map_err(|_| invalid_data("SSTable V2 partition count overflows usize"))?;
    let mut out = Vec::with_capacity(count_usize.min(4096));
    for _ in 0..count_usize {
        let leaf_index_offset = read_u64_le(bytes, &mut pos)?;
        let leaf_index_len = read_u32_le(bytes, &mut pos)?;
        let leaf_checksum = if with_checksums {
            read_checksum8(bytes, &mut pos)?
        } else {
            [0u8; 8]
        };
        let bloom_offset = read_u64_le(bytes, &mut pos)?;
        let bloom_len = read_u32_le(bytes, &mut pos)?;
        let bloom_checksum = if with_checksums {
            read_checksum8(bytes, &mut pos)?
        } else {
            [0u8; 8]
        };
        let first_key = read_len_prefixed_bytes(bytes, &mut pos)?;
        let last_key = read_len_prefixed_bytes(bytes, &mut pos)?;
        if u64::from(leaf_index_len) > MAX_V2_PARTITION_SECTION_BYTES
            || u64::from(bloom_len) > MAX_V2_PARTITION_SECTION_BYTES
        {
            return Err(invalid_data(
                "SSTable V2 partition metadata section exceeds bound",
            ));
        }
        let leaf_end = leaf_index_offset
            .checked_add(u64::from(leaf_index_len))
            .ok_or_else(|| invalid_data("leaf index offset overflow"))?;
        let bloom_end = bloom_offset
            .checked_add(u64::from(bloom_len))
            .ok_or_else(|| invalid_data("bloom offset overflow"))?;
        if leaf_end > top_index_offset || bloom_end > top_index_offset || first_key > last_key {
            return Err(invalid_data(
                "SSTable V2 top-level index entry out of range",
            ));
        }
        out.push(SstV2TopIndexEntry {
            first_key,
            last_key,
            leaf_index_offset,
            leaf_index_len,
            leaf_checksum,
            bloom_offset,
            bloom_len,
            bloom_checksum,
        });
    }
    if pos != bytes.len() {
        return Err(invalid_data("trailing bytes in SSTable V2 top-level index"));
    }
    Ok(out)
}

struct DecodedV2Footer {
    min_key: Vec<u8>,
    max_key: Vec<u8>,
    level: u8,
    target_block_bytes: u32,
    has_block_checksums: bool,
    meta_checksum: Option<[u8; 32]>,
}

fn decode_v2_footer(bytes: &[u8]) -> io::Result<DecodedV2Footer> {
    let mut pos = 0usize;
    let min_key = read_len_prefixed_bytes(bytes, &mut pos)?;
    let max_key = read_len_prefixed_bytes(bytes, &mut pos)?;
    let level = *bytes
        .get(pos)
        .ok_or_else(|| invalid_data("truncated level byte in SSTable V2 footer"))?;
    pos += 1;
    let target_block_bytes = read_u32_le(bytes, &mut pos)?;
    if min_key > max_key || usize::from(level) >= MAX_LSM_LEVELS {
        return Err(invalid_data("invalid SSTable V2 footer"));
    }
    let remaining = bytes.len().saturating_sub(pos);
    let (has_block_checksums, meta_checksum) = if remaining == 0 {
        (false, None)
    } else if remaining == 36 {
        let flags = read_u32_le(bytes, &mut pos)?;
        if flags != V2_FOOTER_FLAG_BLOCK_CHECKSUMS {
            return Err(invalid_data("unsupported SSTable V2 footer flags"));
        }
        let mut meta = [0u8; 32];
        meta.copy_from_slice(&bytes[pos..pos + 32]);
        (true, Some(meta))
    } else {
        return Err(invalid_data("invalid SSTable V2 footer length"));
    };
    Ok(DecodedV2Footer {
        min_key,
        max_key,
        level,
        target_block_bytes,
        has_block_checksums,
        meta_checksum,
    })
}

/// Block-buffered streaming cursor over one `SstTable` (both legacy `XCRSST01` and partitioned
/// `XCRSST02`), loading only a single data block (~8 KiB) at a time through the store-wide
/// bounded open-file and partition LRU caches (`S3-09`).
struct SstBlockCursor<'a> {
    table: &'a SstTable,
    open_files: &'a Mutex<OpenFileLru>,
    partition_cache: &'a Mutex<GlobalPartitionLru>,
    state: CursorState,
    buffered: VecDeque<KvEntry>,
    block_buf: Vec<u8>,
}

enum CursorState {
    V1 {
        next_slot: usize,
    },
    V2 {
        next_partition: usize,
        cur_partition: Option<Arc<CachedV2Partition>>,
        next_block: usize,
    },
}

impl<'a> SstBlockCursor<'a> {
    fn new(
        table: &'a SstTable,
        open_files: &'a Mutex<OpenFileLru>,
        partition_cache: &'a Mutex<GlobalPartitionLru>,
    ) -> Self {
        let state = match &table.meta {
            SstFormatMeta::V1(_) => CursorState::V1 { next_slot: 0 },
            SstFormatMeta::V2(_) => CursorState::V2 {
                next_partition: 0,
                cur_partition: None,
                next_block: 0,
            },
        };
        Self {
            table,
            open_files,
            partition_cache,
            state,
            buffered: VecDeque::with_capacity(64),
            block_buf: Vec::new(),
        }
    }

    /// Creates a cursor positioned at the first entry with `key >= start_key` using `O(log B)`
    /// binary search over the SSTable's index.
    fn seek_to(
        table: &'a SstTable,
        open_files: &'a Mutex<OpenFileLru>,
        partition_cache: &'a Mutex<GlobalPartitionLru>,
        start_key: &[u8],
    ) -> io::Result<Self> {
        if start_key > table.max_key.as_slice() {
            let state = match &table.meta {
                SstFormatMeta::V1(v1) => CursorState::V1 {
                    next_slot: v1.index.len(),
                },
                SstFormatMeta::V2(v2) => CursorState::V2 {
                    next_partition: v2.top_index.len(),
                    cur_partition: None,
                    next_block: 0,
                },
            };
            return Ok(Self {
                table,
                open_files,
                partition_cache,
                state,
                buffered: VecDeque::new(),
                block_buf: Vec::new(),
            });
        }
        if start_key <= table.min_key.as_slice() {
            return Ok(Self::new(table, open_files, partition_cache));
        }

        let mut cursor = match &table.meta {
            SstFormatMeta::V1(v1) => {
                let slot = v1
                    .index
                    .partition_point(|e| e.key.as_slice() <= start_key)
                    .saturating_sub(1);
                Self {
                    table,
                    open_files,
                    partition_cache,
                    state: CursorState::V1 { next_slot: slot },
                    buffered: VecDeque::with_capacity(64),
                    block_buf: Vec::new(),
                }
            }
            SstFormatMeta::V2(v2) => {
                let part_idx = v2
                    .top_index
                    .partition_point(|p| p.first_key.as_slice() <= start_key)
                    .saturating_sub(1);
                let part = table.load_v2_partition(v2, part_idx, open_files, partition_cache)?;
                let blk_idx = part
                    .blocks
                    .partition_point(|b| b.first_key.as_slice() <= start_key)
                    .saturating_sub(1);
                Self {
                    table,
                    open_files,
                    partition_cache,
                    state: CursorState::V2 {
                        next_partition: part_idx + 1,
                        cur_partition: Some(part),
                        next_block: blk_idx,
                    },
                    buffered: VecDeque::with_capacity(64),
                    block_buf: Vec::new(),
                }
            }
        };

        // Advance past keys in the starting block strictly smaller than `start_key`.
        while let Some(entry) = cursor.next_entry()? {
            if entry.0.as_slice() >= start_key {
                cursor.buffered.push_front(entry);
                break;
            }
        }
        Ok(cursor)
    }

    fn next_entry(&mut self) -> io::Result<Option<KvEntry>> {
        while self.buffered.is_empty() {
            match (&self.table.meta, &mut self.state) {
                (SstFormatMeta::V1(v1), CursorState::V1 { next_slot }) => {
                    if *next_slot >= v1.index.len() {
                        return Ok(None);
                    }
                    let start = v1.index[*next_slot].offset;
                    let end = v1
                        .index
                        .get(*next_slot + 1)
                        .map_or(v1.index_offset, |e| e.offset);
                    *next_slot += 1;
                    let block_len = end.checked_sub(start).ok_or_else(|| {
                        invalid_data("SSTable sparse index offsets are not monotonic")
                    })?;
                    if block_len > MAX_V1_SSTABLE_BLOCK_BYTES {
                        return Err(invalid_data("SSTable V1 data block exceeds bound"));
                    }
                    let block_len_usize = usize::try_from(block_len).map_err(|_| {
                        invalid_data("SSTable V1 data block length overflows usize")
                    })?;
                    self.block_buf.resize(block_len_usize, 0);
                    self.table
                        .read_exact_at(self.open_files, start, &mut self.block_buf)?;
                }
                (
                    SstFormatMeta::V2(v2),
                    CursorState::V2 {
                        next_partition,
                        cur_partition,
                        next_block,
                    },
                ) => {
                    loop {
                        let cur_len = cur_partition.as_ref().map_or(0, |p| p.blocks.len());
                        if *next_block < cur_len {
                            break;
                        }
                        if *next_partition >= v2.top_index.len() {
                            return Ok(None);
                        }
                        let part = self.table.load_v2_partition(
                            v2,
                            *next_partition,
                            self.open_files,
                            self.partition_cache,
                        )?;
                        *next_partition += 1;
                        *cur_partition = Some(part);
                        *next_block = 0;
                    }
                    let blk = cur_partition
                        .as_ref()
                        .and_then(|p| p.blocks.get(*next_block))
                        .ok_or_else(|| invalid_data("SSTable V2 block cursor out of bounds"))?;
                    let blk_offset = blk.offset;
                    let blk_len = blk.len;
                    let blk_checksum = blk.checksum;
                    *next_block += 1;
                    self.table.read_v2_block_raw(
                        v2,
                        blk_offset,
                        blk_len,
                        blk_checksum,
                        self.open_files,
                        &mut self.block_buf,
                    )?;
                }
                _ => {
                    return Err(invalid_data(
                        "SSTable block cursor state does not match table format",
                    ));
                }
            }

            let decoded = kv_sst_decode_all_records(&self.block_buf).map_err(disk_format_err)?;
            self.buffered.extend(decoded);
        }
        Ok(self.buffered.pop_front())
    }
}

/// Min-heap item for k-way streaming merge (smallest key first, then newest source index).
struct MergeHeapItem {
    key: Vec<u8>,
    val: Option<Vec<u8>>,
    source_idx: usize,
}

impl PartialEq for MergeHeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.source_idx == other.source_idx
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
            .then_with(|| other.source_idx.cmp(&self.source_idx))
    }
}

/// Internal result metadata of writing one `XCRSST02` file.
struct WrittenV2Sst {
    path: PathBuf,
    entry_count: u64,
    file_bytes: u64,
    min_key: Vec<u8>,
    max_key: Vec<u8>,
    top_index_bytes: usize,
}

impl SstTable {
    /// Streams sorted `(key, Option<val>)` records into a new immutable `XCRSST02` two-level
    /// partitioned SSTable at `target_path` using bounded `O(single partition)` RAM.
    ///
    /// When `split_at_bytes` is `Some(cap)`, stops cleanly at a record boundary once the data
    /// written reaches `cap` (leaving any remaining records in `next_item` for the caller to emit
    /// into the next non-overlapping SSTable). Returns `Ok(None)` when zero records are yielded.
    fn write_v2_streaming<I>(
        target_path: &Path,
        level: u8,
        leveled: LeveledCompactionConfig,
        split_at_bytes: Option<u64>,
        mut next_item: I,
    ) -> io::Result<Option<WrittenV2Sst>>
    where
        I: FnMut() -> io::Result<Option<(Vec<u8>, Option<Vec<u8>>)>>,
    {
        let (tmp_file, tmp_path) = open_unique_sibling_tmp(target_path)?;
        let write_res: io::Result<Option<WrittenV2Sst>> = (|| {
            let mut hw = HashingSstWriter::new(tmp_file);
            let mut top_index: Vec<SstV2TopIndexEntry> = Vec::new();
            let mut cur_part_blocks: Vec<SstV2BlockHandle> = Vec::new();
            let mut cur_part_keys: Vec<Vec<u8>> = Vec::new();
            let mut cur_part_leaf_bytes: usize = 4;

            let mut cur_block_buf: Vec<u8> = Vec::with_capacity(leveled.target_data_block_bytes);
            let mut cur_block_first_key: Option<Vec<u8>> = None;
            let mut cur_part_last_key: Option<Vec<u8>> = None;

            let mut min_key: Option<Vec<u8>> = None;
            let mut max_key: Option<Vec<u8>> = None;
            let mut prev_key: Option<Vec<u8>> = None;
            let mut rec_buf: Vec<u8> = Vec::with_capacity(256);
            let mut leaf_buf: Vec<u8> = Vec::with_capacity(leveled.target_index_partition_bytes);
            let mut bloom_buf: Vec<u8> = Vec::new();

            let mut entry_count = 0u64;
            let mut block_count = 0u64;

            let flush_block = |hw: &mut HashingSstWriter,
                               cur_block_buf: &mut Vec<u8>,
                               cur_block_first_key: &mut Option<Vec<u8>>,
                               cur_part_blocks: &mut Vec<SstV2BlockHandle>,
                               cur_part_leaf_bytes: &mut usize,
                               block_count: &mut u64|
             -> io::Result<()> {
                if cur_block_buf.is_empty() {
                    return Ok(());
                }
                let first_key = cur_block_first_key.take().unwrap_or_default();
                let offset = hw.bytes_written;
                let len = u32::try_from(cur_block_buf.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "SSTable V2 block exceeds u32")
                })?;
                if u64::from(len) > MAX_V2_DATA_BLOCK_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "SSTable V2 block exceeds MAX_V2_DATA_BLOCK_BYTES",
                    ));
                }
                let checksum = v2_section_checksum(V2_SEC_DATA, offset, cur_block_buf);
                hw.write_hashed(cur_block_buf)?;
                *cur_part_leaf_bytes =
                    cur_part_leaf_bytes.saturating_add(8 + 4 + 8 + 4 + first_key.len());
                cur_part_blocks.push(SstV2BlockHandle {
                    first_key,
                    offset,
                    len,
                    checksum,
                });
                cur_block_buf.clear();
                *block_count += 1;
                Ok(())
            };

            let flush_partition = |hw: &mut HashingSstWriter,
                                   cur_part_blocks: &mut Vec<SstV2BlockHandle>,
                                   cur_part_keys: &mut Vec<Vec<u8>>,
                                   cur_part_leaf_bytes: &mut usize,
                                   cur_part_last_key: &mut Option<Vec<u8>>,
                                   top_index: &mut Vec<SstV2TopIndexEntry>,
                                   leaf_buf: &mut Vec<u8>,
                                   bloom_buf: &mut Vec<u8>|
             -> io::Result<()> {
                if cur_part_blocks.is_empty() {
                    return Ok(());
                }
                let first_key = cur_part_blocks[0].first_key.clone();
                let last_key = cur_part_last_key
                    .take()
                    .unwrap_or_else(|| first_key.clone());

                let mut bloom = KvBloomFilter::new(cur_part_keys.len().max(1));
                for k in cur_part_keys.iter() {
                    bloom.insert(k);
                }
                bloom_buf.clear();
                bloom.encode_into(bloom_buf).map_err(disk_format_err)?;
                let bloom_offset = hw.bytes_written;
                let bloom_len = u32::try_from(bloom_buf.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "partition bloom exceeds u32")
                })?;
                let bloom_checksum = v2_section_checksum(V2_SEC_BLOOM, bloom_offset, bloom_buf);
                hw.write_hashed(bloom_buf)?;

                leaf_buf.clear();
                encode_v2_leaf_index(cur_part_blocks, true, leaf_buf)?;
                let leaf_index_offset = hw.bytes_written;
                let leaf_index_len = u32::try_from(leaf_buf.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "partition leaf index exceeds u32",
                    )
                })?;
                let leaf_checksum = v2_section_checksum(V2_SEC_LEAF, leaf_index_offset, leaf_buf);
                hw.write_hashed(leaf_buf)?;

                top_index.push(SstV2TopIndexEntry {
                    first_key,
                    last_key,
                    leaf_index_offset,
                    leaf_index_len,
                    leaf_checksum,
                    bloom_offset,
                    bloom_len,
                    bloom_checksum,
                });
                cur_part_blocks.clear();
                cur_part_keys.clear();
                *cur_part_leaf_bytes = 4;
                Ok(())
            };

            while let Some((key, val)) = next_item()? {
                if let Some(prev) = &prev_key
                    && key.as_slice() <= prev.as_slice()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "SSTable V2 keys must be strictly ascending",
                    ));
                }
                rec_buf.clear();
                encode_kv_record(&key, val.as_deref(), &mut rec_buf).map_err(disk_format_err)?;

                if !cur_block_buf.is_empty()
                    && cur_block_buf.len().saturating_add(rec_buf.len())
                        > leveled.target_data_block_bytes
                {
                    flush_block(
                        &mut hw,
                        &mut cur_block_buf,
                        &mut cur_block_first_key,
                        &mut cur_part_blocks,
                        &mut cur_part_leaf_bytes,
                        &mut block_count,
                    )?;
                    if cur_part_leaf_bytes >= leveled.target_index_partition_bytes
                        || cur_part_keys.len() >= SST_V2_PARTITION_MAX_KEYS
                    {
                        flush_partition(
                            &mut hw,
                            &mut cur_part_blocks,
                            &mut cur_part_keys,
                            &mut cur_part_leaf_bytes,
                            &mut cur_part_last_key,
                            &mut top_index,
                            &mut leaf_buf,
                            &mut bloom_buf,
                        )?;
                    }
                }

                if min_key.is_none() {
                    min_key = Some(key.clone());
                }
                if cur_block_first_key.is_none() {
                    cur_block_first_key = Some(key.clone());
                }
                cur_block_buf.extend_from_slice(&rec_buf);
                cur_part_keys.push(key.clone());
                cur_part_last_key = Some(key.clone());
                max_key = Some(key.clone());
                prev_key = Some(key);
                entry_count += 1;

                if let Some(cap) = split_at_bytes
                    && hw.bytes_written.saturating_add(cur_block_buf.len() as u64) >= cap
                {
                    break;
                }
            }

            if entry_count == 0 {
                drop(hw);
                return Ok(None);
            }

            flush_block(
                &mut hw,
                &mut cur_block_buf,
                &mut cur_block_first_key,
                &mut cur_part_blocks,
                &mut cur_part_leaf_bytes,
                &mut block_count,
            )?;
            flush_partition(
                &mut hw,
                &mut cur_part_blocks,
                &mut cur_part_keys,
                &mut cur_part_leaf_bytes,
                &mut cur_part_last_key,
                &mut top_index,
                &mut leaf_buf,
                &mut bloom_buf,
            )?;

            let top_index_offset = hw.bytes_written;
            let partition_count = top_index.len() as u64;
            let mut top_buf: Vec<u8> = Vec::with_capacity(top_index.len().saturating_mul(96) + 8);
            top_buf.extend_from_slice(&partition_count.to_le_bytes());
            for part in &top_index {
                top_buf.extend_from_slice(&part.leaf_index_offset.to_le_bytes());
                top_buf.extend_from_slice(&part.leaf_index_len.to_le_bytes());
                top_buf.extend_from_slice(&part.leaf_checksum);
                top_buf.extend_from_slice(&part.bloom_offset.to_le_bytes());
                top_buf.extend_from_slice(&part.bloom_len.to_le_bytes());
                top_buf.extend_from_slice(&part.bloom_checksum);
                let flen = u32::try_from(part.first_key.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "first_key exceeds u32")
                })?;
                top_buf.extend_from_slice(&flen.to_le_bytes());
                top_buf.extend_from_slice(&part.first_key);
                let llen = u32::try_from(part.last_key.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "last_key exceeds u32")
                })?;
                top_buf.extend_from_slice(&llen.to_le_bytes());
                top_buf.extend_from_slice(&part.last_key);
            }
            hw.write_hashed(&top_buf)?;
            let footer_offset = hw.bytes_written;
            let top_index_bytes = top_buf.len();

            let min_key = min_key.unwrap_or_default();
            let max_key = max_key.unwrap_or_default();
            let min_len = u32::try_from(min_key.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "SSTable min_key exceeds u32")
            })?;
            let max_len = u32::try_from(max_key.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "SSTable max_key exceeds u32")
            })?;
            let mut footer_prefix = Vec::with_capacity(17 + min_key.len() + max_key.len());
            footer_prefix.extend_from_slice(&min_len.to_le_bytes());
            footer_prefix.extend_from_slice(&min_key);
            footer_prefix.extend_from_slice(&max_len.to_le_bytes());
            footer_prefix.extend_from_slice(&max_key);
            footer_prefix.push(level);
            footer_prefix
                .extend_from_slice(&(leveled.target_data_block_bytes as u32).to_le_bytes());
            footer_prefix.extend_from_slice(&V2_FOOTER_FLAG_BLOCK_CHECKSUMS.to_le_bytes());

            let mut trailer = KvSstV2Trailer {
                top_index_offset,
                footer_offset,
                entry_count,
                block_count,
                partition_count,
                checksum: [0u8; 32],
            };
            let prefix = trailer.encode();
            let meta_checksum = compute_v2_meta_checksum(&top_buf, &footer_prefix, &prefix[..40]);
            hw.write_hashed(&footer_prefix)?;
            hw.write_hashed(&meta_checksum)?;
            hw.write_hashed(&prefix[..40])?;
            trailer.checksum = hw.hasher.finalize();
            let encoded_trailer = trailer.encode();
            hw.writer.write_all(&encoded_trailer[40..])?;
            let file_bytes = hw.bytes_written.saturating_add(40);
            hw.writer.flush()?;
            hw.writer
                .into_inner()
                .map_err(|e| e.into_error())?
                .sync_all()?;

            Ok(Some(WrittenV2Sst {
                path: target_path.to_path_buf(),
                entry_count,
                file_bytes,
                min_key,
                max_key,
                top_index_bytes,
            }))
        })();

        match write_res {
            Ok(None) => {
                let _ = fs::remove_file(&tmp_path);
                Ok(None)
            }
            Ok(Some(info)) => {
                if let Err(e) = rename_durably(&tmp_path, target_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
                Ok(Some(info))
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
        leveled: LeveledCompactionConfig,
        memtable: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    ) -> io::Result<PathBuf> {
        let path = sst_path(dir, id);
        let mut iter = memtable.iter();
        let written = Self::write_v2_streaming(&path, 0, leveled, None, || {
            Ok(iter.next().map(|(k, v)| (k.clone(), v.clone())))
        })?;
        written
            .map(|w| w.path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "SSTable cannot be empty"))
    }

    /// Fast-opens an immutable `XCRSST01` (legacy) or `XCRSST02` (two-level partitioned) SSTable,
    /// verifying trailer, footer, and top-level index metadata (including `XCRSST02`'s 32-byte
    /// SHA3-256 `meta_checksum`) without scanning data blocks and without retaining an open OS file
    /// handle (`S3-09`).
    fn open_fast(path: PathBuf, id: u64) -> io::Result<Self> {
        Self::open_inner(path, id, false)
    }

    /// Opens an immutable SSTable AND stream-verifies its full-file SHA3-256 checksum in
    /// `O(64 KiB)` RAM (used before adopting external/in-flight staging SSTables).
    fn open_verified(path: PathBuf, id: u64) -> io::Result<Self> {
        Self::open_inner(path, id, true)
    }

    fn open_inner(path: PathBuf, id: u64, verify_full_file: bool) -> io::Result<Self> {
        let mut file = open_regular_nofollow(&path)?;
        let file_bytes = file.metadata()?.len();
        if file_bytes < 48 {
            return Err(invalid_data(format!(
                "SSTable {} is shorter than trailer",
                path.display()
            )));
        }

        let mut magic = [0u8; 8];
        file.seek(SeekFrom::Start(file_bytes - 8))?;
        file.read_exact(&mut magic)?;

        if magic == KV_SST_MAGIC {
            Self::open_v1(file, path, id, file_bytes, verify_full_file)
        } else if magic == KV_SST_V2_MAGIC {
            Self::open_v2(file, path, id, file_bytes, verify_full_file)
        } else {
            Err(invalid_data(format!(
                "SSTable {} has invalid magic",
                path.display()
            )))
        }
    }

    fn verify_full_checksum(
        file: &mut File,
        path: &Path,
        file_bytes: u64,
        expected: &[u8; 32],
    ) -> io::Result<()> {
        let hashed_len = file_bytes - KV_SST_CHECKSUM_AND_MAGIC_BYTES as u64;
        file.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha3_256::new();
        let mut remaining = hashed_len;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut chunk = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = (remaining as usize).min(chunk.len());
            reader.read_exact(&mut chunk[..want])?;
            hasher.update(&chunk[..want]);
            remaining -= want as u64;
        }
        let computed = hasher.finalize();
        if &computed != expected {
            return Err(invalid_data(format!(
                "SSTable {} checksum mismatch",
                path.display()
            )));
        }
        Ok(())
    }

    /// Stream-verifies the full-file SHA3-256 checksum of this SSTable using a transient file
    /// handle so scrubbing never evicts hot working-set FDs from [`OpenFileLru`] (`S3-09`).
    fn verify_full_file_checksum(&self) -> io::Result<()> {
        let mut file = open_regular_nofollow(&self.path)?;
        let actual_len = file.metadata()?.len();
        if actual_len != self.file_bytes {
            return Err(invalid_data(format!(
                "SSTable {} length changed on disk (expected {}, got {actual_len})",
                self.path.display(),
                self.file_bytes
            )));
        }
        Self::verify_full_checksum(&mut file, &self.path, self.file_bytes, &self.full_checksum)
    }

    fn open_v1(
        mut file: File,
        path: PathBuf,
        id: u64,
        file_bytes: u64,
        _verify_full_file: bool,
    ) -> io::Result<Self> {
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

        // `HI-17`: Legacy `XCRSST01` files carry no per-block/per-partition checksums, so
        // `open_fast` MUST ALWAYS verify the full-file SHA3-256 trailer checksum.
        Self::verify_full_checksum(&mut file, &path, file_bytes, &trailer.checksum)?;

        let footer_len = trailer_start - trailer.footer_offset;
        let bloom_len = trailer.footer_offset - trailer.bloom_offset;
        let index_len = trailer.bloom_offset - trailer.index_offset;
        if footer_len > MAX_V1_META_SECTION_BYTES
            || bloom_len > MAX_V1_META_SECTION_BYTES
            || index_len > MAX_V1_META_SECTION_BYTES
        {
            return Err(invalid_data(format!(
                "SSTable {} metadata section exceeds maximum bound",
                path.display()
            )));
        }

        let footer_len_usize = usize::try_from(footer_len)
            .map_err(|_| invalid_data("SSTable footer length overflows usize"))?;
        let mut footer_buf = vec![0u8; footer_len_usize];
        file.seek(SeekFrom::Start(trailer.footer_offset))?;
        file.read_exact(&mut footer_buf)?;
        let (min_key, max_key) = decode_kv_sst_footer(&footer_buf).map_err(disk_format_err)?;

        let bloom_len_usize = usize::try_from(bloom_len)
            .map_err(|_| invalid_data("SSTable bloom length overflows usize"))?;
        let mut bloom_buf = vec![0u8; bloom_len_usize];
        file.seek(SeekFrom::Start(trailer.bloom_offset))?;
        file.read_exact(&mut bloom_buf)?;
        let bloom = KvBloomFilter::decode(&bloom_buf).map_err(disk_format_err)?;

        let index_len_usize = usize::try_from(index_len)
            .map_err(|_| invalid_data("SSTable index length overflows usize"))?;
        let mut index_buf = vec![0u8; index_len_usize];
        file.seek(SeekFrom::Start(trailer.index_offset))?;
        file.read_exact(&mut index_buf)?;
        let index = decode_kv_sst_sparse_index(&index_buf, trailer.index_offset)
            .map_err(disk_format_err)?;

        let cache_key = NEXT_SST_CACHE_KEY.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            id,
            cache_key,
            level: 0,
            path,
            file_bytes,
            entry_count: trailer.entry_count,
            min_key,
            max_key,
            full_checksum: trailer.checksum,
            meta: SstFormatMeta::V1(SstV1Meta {
                index_offset: trailer.index_offset,
                index,
                bloom,
            }),
        })
    }

    fn open_v2(
        mut file: File,
        path: PathBuf,
        id: u64,
        file_bytes: u64,
        verify_full_file: bool,
    ) -> io::Result<Self> {
        if file_bytes < KV_SST_V2_TRAILER_BYTES as u64 {
            return Err(invalid_data(format!(
                "SSTable V2 {} is shorter than trailer",
                path.display()
            )));
        }
        let trailer_start = file_bytes - KV_SST_V2_TRAILER_BYTES as u64;
        file.seek(SeekFrom::Start(trailer_start))?;
        let mut tbuf = [0u8; KV_SST_V2_TRAILER_BYTES];
        file.read_exact(&mut tbuf)?;

        let trailer = KvSstV2Trailer::decode(&tbuf, file_bytes).map_err(disk_format_err)?;
        let top_index_offset = trailer.top_index_offset;
        let footer_offset = trailer.footer_offset;
        let entry_count = trailer.entry_count;
        let block_count = trailer.block_count;
        let partition_count = trailer.partition_count;

        if verify_full_file {
            Self::verify_full_checksum(&mut file, &path, file_bytes, &trailer.checksum)?;
        }

        let top_index_len = footer_offset - top_index_offset;
        let footer_len = trailer_start - footer_offset;
        if top_index_len > MAX_V2_TOP_INDEX_BYTES || footer_len > MAX_V2_TOP_INDEX_BYTES {
            return Err(invalid_data(format!(
                "SSTable V2 {} top-level metadata exceeds maximum bound",
                path.display()
            )));
        }

        let footer_len_usize = usize::try_from(footer_len)
            .map_err(|_| invalid_data("SSTable V2 footer length overflows usize"))?;
        let mut footer_buf = vec![0u8; footer_len_usize];
        file.seek(SeekFrom::Start(footer_offset))?;
        file.read_exact(&mut footer_buf)?;
        let footer = decode_v2_footer(&footer_buf)?;

        // `HI-17`: Un-checksummed legacy `XCRSST02` files lack per-block/per-partition checksums
        // and `meta_checksum`, so `open_fast` MUST verify the full-file SHA3-256 checksum whenever
        // `verify_full_file || !footer.has_block_checksums`.
        if !verify_full_file && !footer.has_block_checksums {
            Self::verify_full_checksum(&mut file, &path, file_bytes, &trailer.checksum)?;
        }

        let top_index_len_usize = usize::try_from(top_index_len)
            .map_err(|_| invalid_data("SSTable V2 top-level index length overflows usize"))?;
        let mut top_buf = vec![0u8; top_index_len_usize];
        file.seek(SeekFrom::Start(top_index_offset))?;
        file.read_exact(&mut top_buf)?;

        if let Some(expected_meta) = footer.meta_checksum {
            let computed = compute_v2_meta_checksum(
                &top_buf,
                &footer_buf[..footer_buf.len() - 32],
                &tbuf[..40],
            );
            if computed != expected_meta {
                return Err(invalid_data(format!(
                    "SSTable V2 {} footer/top-index metadata checksum mismatch",
                    path.display()
                )));
            }
        }

        let top_index = decode_v2_top_index(
            &top_buf,
            top_index_offset,
            partition_count,
            footer.has_block_checksums,
        )?;
        if top_index.is_empty() {
            return Err(invalid_data(format!(
                "SSTable V2 {} top-level index is empty",
                path.display()
            )));
        }

        let cache_key = NEXT_SST_CACHE_KEY.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            id,
            cache_key,
            level: footer.level,
            path,
            file_bytes,
            entry_count,
            min_key: footer.min_key,
            max_key: footer.max_key,
            full_checksum: trailer.checksum,
            meta: SstFormatMeta::V2(SstV2Meta {
                top_index,
                top_index_bytes: top_index_len,
                block_count,
                target_block_bytes: footer.target_block_bytes,
                has_block_checksums: footer.has_block_checksums,
            }),
        })
    }

    fn read_exact_at(
        &self,
        open_files: &Mutex<OpenFileLru>,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<()> {
        let handle = OpenFileLru::get_or_open(open_files, self.cache_key, &self.path)?;
        let mut f = handle.lock().map_err(|_| lock_poisoned())?;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(dst)
    }

    fn read_v2_block_raw(
        &self,
        v2: &SstV2Meta,
        offset: u64,
        len: u32,
        expected_checksum: [u8; 8],
        open_files: &Mutex<OpenFileLru>,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        if u64::from(len) > MAX_V2_DATA_BLOCK_BYTES {
            return Err(invalid_data("SSTable V2 data block exceeds bound"));
        }
        let len_usize = usize::try_from(len)
            .map_err(|_| invalid_data("SSTable V2 data block length overflows usize"))?;
        out.resize(len_usize, 0);
        self.read_exact_at(open_files, offset, out)?;
        if v2.has_block_checksums
            && v2_section_checksum(V2_SEC_DATA, offset, out) != expected_checksum
        {
            return Err(invalid_data(format!(
                "SSTable V2 {} data block at offset {offset} failed checksum verification",
                self.path.display()
            )));
        }
        Ok(())
    }

    fn load_v2_partition(
        &self,
        v2: &SstV2Meta,
        partition_idx: usize,
        open_files: &Mutex<OpenFileLru>,
        partition_cache: &Mutex<GlobalPartitionLru>,
    ) -> io::Result<Arc<CachedV2Partition>> {
        let cache_key = (self.cache_key, partition_idx);
        {
            let mut cache = partition_cache.lock().map_err(|_| lock_poisoned())?;
            if let Some(hit) = cache.get(cache_key) {
                return Ok(hit);
            }
        }
        let part = v2
            .top_index
            .get(partition_idx)
            .ok_or_else(|| invalid_data("SSTable V2 partition index out of bounds"))?;
        if u64::from(part.bloom_len) > MAX_V2_PARTITION_SECTION_BYTES
            || u64::from(part.leaf_index_len) > MAX_V2_PARTITION_SECTION_BYTES
        {
            return Err(invalid_data(
                "SSTable V2 partition metadata section exceeds bound",
            ));
        }
        let bloom_len_usize = usize::try_from(part.bloom_len)
            .map_err(|_| invalid_data("SSTable V2 bloom length overflows usize"))?;
        let leaf_len_usize = usize::try_from(part.leaf_index_len)
            .map_err(|_| invalid_data("SSTable V2 leaf index length overflows usize"))?;
        let mut bloom_buf = vec![0u8; bloom_len_usize];
        let mut leaf_buf = vec![0u8; leaf_len_usize];
        {
            let handle = OpenFileLru::get_or_open(open_files, self.cache_key, &self.path)?;
            let mut f = handle.lock().map_err(|_| lock_poisoned())?;
            f.seek(SeekFrom::Start(part.bloom_offset))?;
            f.read_exact(&mut bloom_buf)?;
            f.seek(SeekFrom::Start(part.leaf_index_offset))?;
            f.read_exact(&mut leaf_buf)?;
        }
        if v2.has_block_checksums {
            if v2_section_checksum(V2_SEC_BLOOM, part.bloom_offset, &bloom_buf)
                != part.bloom_checksum
            {
                return Err(invalid_data(format!(
                    "SSTable V2 {} partition {partition_idx} Bloom filter checksum mismatch",
                    self.path.display()
                )));
            }
            if v2_section_checksum(V2_SEC_LEAF, part.leaf_index_offset, &leaf_buf)
                != part.leaf_checksum
            {
                return Err(invalid_data(format!(
                    "SSTable V2 {} partition {partition_idx} leaf index checksum mismatch",
                    self.path.display()
                )));
            }
        }
        let bloom = KvBloomFilter::decode(&bloom_buf).map_err(disk_format_err)?;
        let blocks = decode_v2_leaf_index(&leaf_buf, self.file_bytes, v2.has_block_checksums)?;
        let cached = Arc::new(CachedV2Partition::new(bloom, blocks));
        {
            let mut cache = partition_cache.lock().map_err(|_| lock_poisoned())?;
            cache.insert(cache_key, Arc::clone(&cached));
        }
        Ok(cached)
    }

    fn get(
        &self,
        key: &[u8],
        open_files: &Mutex<OpenFileLru>,
        partition_cache: &Mutex<GlobalPartitionLru>,
        bloom_skips: &AtomicU64,
    ) -> io::Result<KvSstLookup> {
        if key < self.min_key.as_slice() || key > self.max_key.as_slice() {
            return Ok(KvSstLookup::NotFound);
        }
        match &self.meta {
            SstFormatMeta::V1(v1) => {
                if !v1.bloom.may_contain(key) {
                    bloom_skips.fetch_add(1, Ordering::Relaxed);
                    return Ok(KvSstLookup::NotFound);
                }
                let (start, end) = kv_sst_block_range(&v1.index, v1.index_offset, key);
                let block_len = end
                    .checked_sub(start)
                    .ok_or_else(|| invalid_data("SSTable V1 block range inverted"))?;
                if block_len > MAX_V1_SSTABLE_BLOCK_BYTES {
                    return Err(invalid_data("SSTable V1 data block exceeds bound"));
                }
                let block_len_usize = usize::try_from(block_len)
                    .map_err(|_| invalid_data("SSTable V1 data block length overflows usize"))?;
                let mut block = vec![0u8; block_len_usize];
                self.read_exact_at(open_files, start, &mut block)?;
                kv_sst_lookup_in_block(&block, key).map_err(disk_format_err)
            }
            SstFormatMeta::V2(v2) => {
                let part_idx = v2
                    .top_index
                    .partition_point(|p| p.first_key.as_slice() <= key)
                    .saturating_sub(1);
                let Some(top) = v2.top_index.get(part_idx) else {
                    return Err(invalid_data("SSTable V2 top-level index is empty"));
                };
                if key < top.first_key.as_slice() || key > top.last_key.as_slice() {
                    return Ok(KvSstLookup::NotFound);
                }
                let part = self.load_v2_partition(v2, part_idx, open_files, partition_cache)?;
                if !part.bloom.may_contain(key) {
                    bloom_skips.fetch_add(1, Ordering::Relaxed);
                    return Ok(KvSstLookup::NotFound);
                }
                let blk_idx = part
                    .blocks
                    .partition_point(|b| b.first_key.as_slice() <= key)
                    .saturating_sub(1);
                let Some(blk) = part.blocks.get(blk_idx) else {
                    return Err(invalid_data("SSTable V2 leaf block index is empty"));
                };
                let mut block = Vec::new();
                self.read_v2_block_raw(
                    v2,
                    blk.offset,
                    blk.len,
                    blk.checksum,
                    open_files,
                    &mut block,
                )?;
                kv_sst_lookup_in_block(&block, key).map_err(disk_format_err)
            }
        }
    }

    fn scan_prefix_into(
        &self,
        prefix: &[u8],
        upper: Option<&[u8]>,
        open_files: &Mutex<OpenFileLru>,
        partition_cache: &Mutex<GlobalPartitionLru>,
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
        let mut cursor = SstBlockCursor::seek_to(self, open_files, partition_cache, prefix)?;
        while let Some((k, v)) = cursor.next_entry()? {
            if let Some(bound) = upper
                && k.as_slice() >= bound
            {
                break;
            }
            if k.starts_with(prefix) {
                out.entry(k).or_insert(v);
            } else if k.as_slice() > prefix {
                break;
            }
        }
        Ok(())
    }

    fn top_index_bytes(&self) -> u64 {
        match &self.meta {
            SstFormatMeta::V1(v1) => v1
                .index
                .iter()
                .map(|e| (12 + e.key.len()) as u64)
                .sum::<u64>()
                .saturating_add(v1.bloom.bits.len() as u64),
            SstFormatMeta::V2(v2) => v2.top_index_bytes,
        }
    }

    fn is_v2(&self) -> bool {
        matches!(self.meta, SstFormatMeta::V2(_))
    }

    fn overlaps_range(&self, min_key: &[u8], max_key: &[u8]) -> bool {
        !(self.max_key.as_slice() < min_key || self.min_key.as_slice() > max_key)
    }
}

/// Orders live SSTables by `(level ASC, newest-first in L0, min_key ASC in L1..=L3)`.
fn sort_sstables_canonical(sstables: &mut [SstTable]) {
    sstables.sort_by(|a, b| {
        a.level.cmp(&b.level).then_with(|| {
            if a.level == 0 {
                // Within L0, higher SSTable ID is newer and must shadow older L0 tables.
                b.id.cmp(&a.id)
            } else {
                a.min_key.cmp(&b.min_key).then_with(|| b.id.cmp(&a.id))
            }
        })
    });
}

/// Returns `true` iff every sorted level `L1..=L3` in `tables` has strictly non-overlapping key
/// ranges (`prev.max_key < cur.min_key` when ordered by `min_key`).
fn sorted_levels_strictly_non_overlapping<'a>(
    tables: impl IntoIterator<Item = &'a SstTable>,
) -> bool {
    let mut by_level: [Vec<(&'a [u8], &'a [u8])>; MAX_LSM_LEVELS] = Default::default();
    for tbl in tables {
        let lvl = usize::from(tbl.level);
        if lvl == 0 || lvl >= MAX_LSM_LEVELS {
            continue;
        }
        by_level[lvl].push((tbl.min_key.as_slice(), tbl.max_key.as_slice()));
    }
    for runs in by_level.iter_mut().skip(1) {
        runs.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
        for pair in runs.windows(2) {
            if pair[0].1 >= pair[1].0 {
                return false;
            }
        }
    }
    true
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
        } else if kv_parse_numbered_file(&name, "staging-sst-", ".dat").is_some() {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Streaming k-way merge iterator over a slice of SSTable cursors ordered newest-first.
struct StreamingKWayMerge<'a> {
    cursors: Vec<SstBlockCursor<'a>>,
    heap: BinaryHeap<MergeHeapItem>,
    drop_tombstones: bool,
}

impl<'a> StreamingKWayMerge<'a> {
    fn new(
        tables: &[&'a SstTable],
        open_files: &'a Mutex<OpenFileLru>,
        partition_cache: &'a Mutex<GlobalPartitionLru>,
        start_key: Option<&[u8]>,
        drop_tombstones: bool,
    ) -> io::Result<Self> {
        let mut cursors = Vec::with_capacity(tables.len());
        for &tbl in tables {
            let cur = match start_key {
                Some(sk) => SstBlockCursor::seek_to(tbl, open_files, partition_cache, sk)?,
                None => SstBlockCursor::new(tbl, open_files, partition_cache),
            };
            cursors.push(cur);
        }
        let mut heap = BinaryHeap::with_capacity(cursors.len());
        for (source_idx, cursor) in cursors.iter_mut().enumerate() {
            if let Some((key, val)) = cursor.next_entry()? {
                heap.push(MergeHeapItem {
                    key,
                    val,
                    source_idx,
                });
            }
        }
        Ok(Self {
            cursors,
            heap,
            drop_tombstones,
        })
    }

    fn next_entry(&mut self) -> io::Result<Option<KvEntry>> {
        while let Some(winner) = self.heap.pop() {
            if let Some((next_k, next_v)) = self.cursors[winner.source_idx].next_entry()? {
                self.heap.push(MergeHeapItem {
                    key: next_k,
                    val: next_v,
                    source_idx: winner.source_idx,
                });
            }
            while self.heap.peek().is_some_and(|top| top.key == winner.key) {
                if let Some(dup) = self.heap.pop()
                    && let Some((next_k, next_v)) = self.cursors[dup.source_idx].next_entry()?
                {
                    self.heap.push(MergeHeapItem {
                        key: next_k,
                        val: next_v,
                        source_idx: dup.source_idx,
                    });
                }
            }
            if self.drop_tombstones && winner.val.is_none() {
                continue;
            }
            return Ok(Some((winner.key, winner.val)));
        }
        Ok(None)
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

    fn l0_count(&self) -> usize {
        self.sstables.iter().filter(|s| s.level == 0).count()
    }

    fn level_total_bytes(&self, level: u8) -> u64 {
        self.sstables
            .iter()
            .filter(|s| s.level == level)
            .map(|s| s.file_bytes)
            .sum()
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

        let new_sst_path =
            SstTable::write_memtable(&self.dir, sst_id, self.leveled, &self.memtable)?;
        let new_sst = SstTable::open_fast(new_sst_path, sst_id)?;

        let new_wal_path = wal_path(&self.dir, new_wal_seq);
        let new_wal_file = create_fresh_wal(&new_wal_path)?;

        let mut new_manifest = self.manifest();
        new_manifest.wal_seq = new_wal_seq;
        new_manifest.next_sst_id = next_sst_id;
        new_manifest.sst_ids.insert(0, sst_id);
        let manifest_res = write_manifest_atomic(&new_manifest, &self.dir);
        let committed_on_disk =
            manifest_res.is_ok() || manifest_matches_on_disk(&self.dir, &new_manifest);
        if !committed_on_disk {
            drop(new_wal_file);
            drop(new_sst);
            let _ = fs::remove_file(&new_wal_path);
            let _ = fs::remove_file(sst_path(&self.dir, sst_id));
            return manifest_res;
        }

        let old_wal_path = wal_path(&self.dir, self.wal_seq);
        self.wal_seq = new_wal_seq;
        // Drops and closes the old WAL file handle before removal (required on Windows).
        self.wal_file = new_wal_file;
        self.wal_bytes = KV_WAL_MAGIC.len() as u64;
        self.next_sst_id = next_sst_id;
        self.sstables.insert(0, new_sst);
        sort_sstables_canonical(&mut self.sstables);
        self.memtable.clear();
        self.memtable_bytes = 0;
        self.total_flushes += 1;

        manifest_res?;
        let _ = fs::remove_file(old_wal_path);
        Ok(())
    }

    /// Runs automatic leveled LSM compaction (`L0 -> L1 -> L2 -> L3`) whenever `L0` exceeds
    /// `config.max_sstables` or any `L1`/`L2` exceeds its size-ratio budget. Returns the number of
    /// level compaction rounds performed.
    fn maybe_compact_leveled(&mut self) -> io::Result<usize> {
        let mut rounds = 0usize;
        if self.l0_count() > self.config.max_sstables {
            self.compact_level_to_next(0)?;
            rounds += 1;
        }
        for level in 1..(MAX_LSM_LEVELS - 1) {
            let budget = self.leveled.level_budget_bytes(level);
            // Bound consecutive promotions per trigger to avoid unbounded stalls.
            for _ in 0..4 {
                if self.level_total_bytes(level as u8) <= budget {
                    break;
                }
                if !self.compact_level_to_next(level as u8)? {
                    break;
                }
                rounds += 1;
            }
        }
        Ok(rounds)
    }

    /// Compacts `src_level` (all L0 tables, or oldest/largest table in `L1`/`L2`) together with
    /// all overlapping tables in `src_level + 1` into bounded non-overlapping `XCRSST02` tables at
    /// `dst_level = src_level + 1`.
    fn compact_level_to_next(&mut self, src_level: u8) -> io::Result<bool> {
        let dst_level = src_level + 1;
        if usize::from(dst_level) >= MAX_LSM_LEVELS {
            return Ok(false);
        }

        let mut selected_indices: Vec<usize> = Vec::new();
        if src_level == 0 {
            for (idx, sst) in self.sstables.iter().enumerate() {
                if sst.level == 0 {
                    selected_indices.push(idx);
                }
            }
        } else {
            // Pick the largest SSTable at `src_level` (tie-break oldest ID).
            if let Some((pick_idx, _)) = self
                .sstables
                .iter()
                .enumerate()
                .filter(|(_, s)| s.level == src_level)
                .max_by(|(_, a), (_, b)| {
                    a.file_bytes
                        .cmp(&b.file_bytes)
                        .then_with(|| b.id.cmp(&a.id))
                })
            {
                selected_indices.push(pick_idx);
            }
        }

        if selected_indices.is_empty() {
            return Ok(false);
        }

        let (Some(mut merged_min), Some(mut merged_max)) = (
            selected_indices
                .iter()
                .map(|&i| self.sstables[i].min_key.as_slice())
                .min()
                .map(ToOwned::to_owned),
            selected_indices
                .iter()
                .map(|&i| self.sstables[i].max_key.as_slice())
                .max()
                .map(ToOwned::to_owned),
        ) else {
            return Ok(false);
        };

        // Expand `[merged_min, merged_max]` to fixpoint across ALL overlapping tables at
        // `dst_level` so (i) output runs at `dst_level` remain strictly non-overlapping with every
        // unpicked `dst_level` table, and (ii) tombstone drop checks ALL deeper levels against the
        // FULL merged key span (never dropping a `dst_level` tombstone whose key sits outside the
        // narrower `src_level` span and shadows an older L2/L3 value).
        let mut selected_set: BTreeSet<usize> = selected_indices.iter().copied().collect();
        loop {
            let mut added = false;
            for (idx, sst) in self.sstables.iter().enumerate() {
                if sst.level == dst_level
                    && !selected_set.contains(&idx)
                    && sst.overlaps_range(&merged_min, &merged_max)
                {
                    selected_set.insert(idx);
                    if sst.min_key < merged_min {
                        merged_min = sst.min_key.clone();
                    }
                    if sst.max_key > merged_max {
                        merged_max = sst.max_key.clone();
                    }
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        // Order newest-first: `src_level` before `dst_level`, and higher SSTable ID first within
        // each level so `StreamingKWayMerge` always picks the newest value for duplicate keys.
        selected_indices = selected_set.iter().copied().collect();
        selected_indices.sort_unstable_by(|&a, &b| {
            self.sstables[a]
                .level
                .cmp(&self.sstables[b].level)
                .then_with(|| self.sstables[b].id.cmp(&self.sstables[a].id))
        });

        // Drop tombstones ONLY if NO SSTable exists at ANY deeper level `> dst_level` overlapping
        // the FULL expanded `[merged_min, merged_max]` range.
        let has_deeper = self.sstables.iter().enumerate().any(|(i, s)| {
            !selected_set.contains(&i)
                && s.level > dst_level
                && s.overlaps_range(&merged_min, &merged_max)
        });
        let drop_tombstones = !has_deeper;

        self.merge_selected_sstables(
            &selected_indices,
            dst_level,
            drop_tombstones,
            Some(
                self.leveled
                    .target_sst_file_bytes_for_level(usize::from(dst_level)),
            ),
        )?;
        Ok(true)
    }

    /// Full compaction: merges ALL live SSTables into the bottommost level (`L6`), dropping all
    /// shadowed keys and tombstones. Emits one `XCRSST02` table when total bytes fit within the
    /// bottom-level target size, or strictly non-overlapping bounded `XCRSST02` tables otherwise.
    fn compact_all_sstables(&mut self) -> io::Result<()> {
        if self.sstables.is_empty() {
            return Ok(());
        }
        let all_indices: Vec<usize> = (0..self.sstables.len()).collect();
        let bottom_level = (MAX_LSM_LEVELS - 1) as u8;
        self.merge_selected_sstables(
            &all_indices,
            bottom_level,
            true,
            Some(
                self.leveled
                    .target_sst_file_bytes_for_level(usize::from(bottom_level)),
            ),
        )
    }

    fn merge_selected_sstables(
        &mut self,
        selected_indices: &[usize],
        dst_level: u8,
        drop_tombstones: bool,
        split_at_bytes: Option<u64>,
    ) -> io::Result<()> {
        let selected_tables: Vec<&SstTable> = selected_indices
            .iter()
            .map(|&i| &self.sstables[i])
            .collect();
        let mut merge = StreamingKWayMerge::new(
            &selected_tables,
            &self.open_files,
            &self.partition_cache,
            None,
            drop_tombstones,
        )?;

        let mut new_ssts: Vec<SstTable> = Vec::new();
        let mut next_id = self.next_sst_id;
        let mut peeked: Option<KvEntry> = merge.next_entry()?;

        while peeked.is_some() {
            let cur_id = next_id;
            next_id = cur_id
                .checked_add(1)
                .ok_or_else(|| io::Error::other("SSTable ID overflow"))?;
            let path = sst_path(&self.dir, cur_id);
            let write_res = SstTable::write_v2_streaming(
                &path,
                dst_level,
                self.leveled,
                split_at_bytes,
                || {
                    let item = peeked.take();
                    if item.is_some() {
                        peeked = merge.next_entry()?;
                    }
                    Ok(item)
                },
            );
            match write_res {
                Ok(Some(written)) => match SstTable::open_fast(written.path, cur_id) {
                    Ok(tbl) => new_ssts.push(tbl),
                    Err(e) => {
                        for created in &new_ssts {
                            let _ = fs::remove_file(&created.path);
                        }
                        let _ = fs::remove_file(&path);
                        return Err(e);
                    }
                },
                Ok(None) => break,
                Err(e) => {
                    for created in &new_ssts {
                        let _ = fs::remove_file(&created.path);
                    }
                    return Err(e);
                }
            }
        }
        drop(merge);

        let selected_set: BTreeSet<usize> = selected_indices.iter().copied().collect();
        let old_paths: Vec<PathBuf> = selected_indices
            .iter()
            .map(|&i| self.sstables[i].path.clone())
            .collect();
        let old_cache_keys: Vec<u64> = selected_indices
            .iter()
            .map(|&i| self.sstables[i].cache_key)
            .collect();

        // Build replacement live SSTable list and commit atomically to MANIFEST BEFORE deleting old files.
        let mut remaining: Vec<SstTable> = Vec::with_capacity(
            self.sstables.len().saturating_sub(selected_set.len()) + new_ssts.len(),
        );
        let mut old_tables = std::mem::take(&mut self.sstables);
        let mut to_drop = Vec::with_capacity(selected_set.len());
        for (idx, tbl) in old_tables.drain(..).enumerate() {
            if selected_set.contains(&idx) {
                to_drop.push(tbl);
            } else {
                remaining.push(tbl);
            }
        }
        remaining.extend(new_ssts);
        sort_sstables_canonical(&mut remaining);

        let new_manifest = KvManifest {
            wal_seq: self.wal_seq,
            next_sst_id: next_id,
            sst_ids: remaining.iter().map(|s| s.id).collect(),
        };
        let manifest_res = write_manifest_atomic(&new_manifest, &self.dir);
        let committed_on_disk =
            manifest_res.is_ok() || manifest_matches_on_disk(&self.dir, &new_manifest);
        if !committed_on_disk {
            // Restore previous in-memory table set on manifest write error.
            let mut restored: Vec<SstTable> = remaining
                .into_iter()
                .filter(|s| s.id < self.next_sst_id)
                .collect();
            restored.extend(to_drop);
            sort_sstables_canonical(&mut restored);
            self.sstables = restored;
            return manifest_res;
        }

        // Evict cached OS handles and partitions BEFORE unlinking obsolete files (required on Windows).
        evict_table_caches(&self.open_files, &self.partition_cache, &old_cache_keys);
        drop(to_drop);
        self.sstables = remaining;
        self.next_sst_id = next_id;
        self.total_compactions += 1;

        manifest_res?;
        for path in old_paths {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }
}

impl DiskStateStore {
    /// Opens an existing [`DiskStateStore`] in `dir` or initializes a new empty store using
    /// default [`LeveledCompactionConfig`] and [`DiskStateStoreCacheConfig`].
    ///
    /// Fast-verifies the `MANIFEST` checksum plus every referenced SSTable's trailer, footer, and
    /// top-level index header (`meta_checksum` SHA3-256 on `XCRSST02`) without scanning data
    /// blocks (`< 1s` startup on multi-TB databases, `S3-09`), replays all checksum-valid frames
    /// from the active WAL into the memtable, and truncates any torn trailing WAL frame. Every
    /// subsequent block and partition read verifies its checksum; call
    /// [`Self::verify_all_sst_checksums`] for an explicit full-file SHA3-256 scrub.
    pub fn open(dir: impl AsRef<Path>, config: DiskStateStoreConfig) -> io::Result<Self> {
        Self::open_with_compaction_config(dir, config, LeveledCompactionConfig::default())
    }

    /// Like [`Self::open`], with explicit `XCRSST02` block sizing and 7-level LSM compaction
    /// tuning (`L0 -> L1 -> ... -> L6`).
    pub fn open_with_compaction_config(
        dir: impl AsRef<Path>,
        config: DiskStateStoreConfig,
        leveled: LeveledCompactionConfig,
    ) -> io::Result<Self> {
        Self::open_with_cache_config(dir, config, leveled, DiskStateStoreCacheConfig::default())
    }

    /// Like [`Self::open_with_compaction_config`], with explicit store-wide bounded LRU cache
    /// limits for open SSTable file descriptors and decoded `XCRSST02` partitions (`S3-09`).
    pub fn open_with_cache_config(
        dir: impl AsRef<Path>,
        config: DiskStateStoreConfig,
        leveled: LeveledCompactionConfig,
        cache_config: DiskStateStoreCacheConfig,
    ) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        if matches!(is_symlink_or_reparse(&dir), Ok(true)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to open DiskStateStore through symbolic link or reparse point",
            ));
        }
        fs::create_dir_all(&dir)?;
        let dir_lock = acquire_state_lock(&dir)?;
        let leveled = leveled.normalized();
        let cache_config = cache_config.normalized();

        let mpath = manifest_path(&dir);
        let manifest = match is_symlink_or_reparse(&mpath) {
            Ok(true) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to open MANIFEST through symbolic link or reparse point",
                ));
            }
            Ok(false) => {
                let raw = read_regular_nofollow(&mpath, MAX_MANIFEST_FILE_BYTES)?;
                KvManifest::decode(&raw).map_err(disk_format_err)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let initial = KvManifest {
                    wal_seq: 1,
                    next_sst_id: 1,
                    sst_ids: Vec::new(),
                };
                let _wal = create_fresh_wal(&wal_path(&dir, initial.wal_seq))?;
                write_manifest_atomic(&initial, &dir)?;
                sync_dir(&dir)?;
                initial
            }
            Err(e) => return Err(e),
        };

        let mut sstables = Vec::with_capacity(manifest.sst_ids.len());
        for &id in &manifest.sst_ids {
            let path = sst_path(&dir, id);
            sstables.push(SstTable::open_fast(path, id)?);
        }
        sort_sstables_canonical(&mut sstables);

        let mut memtable = BTreeMap::new();
        let mut memtable_bytes = 0usize;
        let (wal_file, wal_bytes) = open_and_replay_wal(
            &wal_path(&dir, manifest.wal_seq),
            &mut memtable,
            &mut memtable_bytes,
        )?;

        cleanup_orphans(&dir, manifest.wal_seq, &sstables);

        let open_files = Arc::new(Mutex::new(OpenFileLru::new(cache_config.max_open_files)));
        let partition_cache = Arc::new(Mutex::new(GlobalPartitionLru::new(
            cache_config.partition_cache_bytes,
        )));

        Ok(Self {
            inner: RwLock::new(StoreInner {
                dir,
                _dir_lock: dir_lock,
                config,
                leveled,
                open_files: Arc::clone(&open_files),
                partition_cache: Arc::clone(&partition_cache),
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
            open_files,
            partition_cache,
            bloom_filter_skips: AtomicU64::new(0),
        })
    }

    /// Returns the root directory of this store.
    pub fn dir(&self) -> io::Result<PathBuf> {
        let guard = self.inner.read().map_err(|_| lock_poisoned())?;
        Ok(guard.dir.clone())
    }

    /// Returns the raw value stored at `key`, if present and not deleted.
    ///
    /// Checks memtable, then `L0` newest-first, then binary-searches non-overlapping sorted runs
    /// in `L1..=L6` (`O(log F_L + log P + log B_p)` per level), verifying per-partition and
    /// per-block checksums on every read (`S3-09`).
    pub fn try_get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let guard = self.inner.read().map_err(|_| lock_poisoned())?;
        if let Some(entry) = guard.memtable.get(key) {
            return Ok(entry.clone());
        }

        // L0 tables may overlap; check newest-first.
        let mut idx = 0usize;
        while idx < guard.sstables.len() && guard.sstables[idx].level == 0 {
            match guard.sstables[idx].get(
                key,
                &self.open_files,
                &self.partition_cache,
                &self.bloom_filter_skips,
            )? {
                KvSstLookup::Found(val) => return Ok(val),
                KvSstLookup::NotFound => {}
            }
            idx += 1;
        }

        // L1..=L6 tables within each level are non-overlapping and sorted by `min_key`:
        // binary search to touch at most one candidate SSTable per level.
        for level in 1..(MAX_LSM_LEVELS as u8) {
            let start = idx;
            while idx < guard.sstables.len() && guard.sstables[idx].level == level {
                idx += 1;
            }
            let slice = &guard.sstables[start..idx];
            if slice.is_empty() {
                continue;
            }
            let cand = slice
                .partition_point(|s| s.min_key.as_slice() <= key)
                .saturating_sub(1);
            // Check candidate (and any immediate duplicate-range neighbor if legacy overlap existed).
            let lo = cand;
            let hi = (cand + 1).min(slice.len());
            for sst in &slice[lo..hi] {
                match sst.get(
                    key,
                    &self.open_files,
                    &self.partition_cache,
                    &self.bloom_filter_skips,
                )? {
                    KvSstLookup::Found(val) => return Ok(val),
                    KvSstLookup::NotFound => {}
                }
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
    /// configured, applies the operations to the memtable, and triggers flush + leveled LSM
    /// compaction if thresholds are exceeded.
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

        // The WAL write and memtable apply have ALREADY committed durably above. Do not fail the
        // caller's write if best-effort auto-flush or background compaction hits a transient I/O
        // error (`13 M-03`): explicit `flush()` / `compact()` calls still propagate errors.
        if guard.memtable_bytes >= guard.config.memtable_flush_bytes {
            if let Err(err) = guard.flush() {
                eprintln!(
                    "[xcr-wal-store] DiskStateStore auto-flush deferred after durable WAL commit: {err}"
                );
            } else if let Err(err) = guard.maybe_compact_leveled() {
                eprintln!(
                    "[xcr-wal-store] DiskStateStore auto-compaction deferred after durable WAL commit: {err}"
                );
            }
        }
        Ok(())
    }

    /// Flushes the current memtable into a new immutable sorted `XCRSST02` SSTable at `L0` and
    /// rotates the active WAL.
    pub fn flush(&self) -> io::Result<()> {
        let mut guard = self.inner.write().map_err(|_| lock_poisoned())?;
        guard.flush()
    }

    /// Runs incremental leveled LSM compaction (`L0 -> L1 -> L2 -> L3`) whenever level thresholds
    /// are exceeded, returning the number of compaction rounds performed.
    pub fn compact_leveled(&self) -> io::Result<usize> {
        let mut guard = self.inner.write().map_err(|_| lock_poisoned())?;
        guard.flush()?;
        guard.maybe_compact_leveled()
    }

    /// Performs a full compaction: flushes any pending memtable entries, merges all live SSTables
    /// into bounded non-overlapping `XCRSST02` SSTables at the bottommost level (dropping
    /// overwritten keys and tombstones), atomically updates `MANIFEST`, and deletes obsolete files.
    pub fn compact(&self) -> io::Result<()> {
        let mut guard = self.inner.write().map_err(|_| lock_poisoned())?;
        guard.flush()?;
        guard.compact_all_sstables()
    }

    /// Returns all live `(key, value)` pairs whose key begins with `prefix`, sorted
    /// lexicographically.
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
            sst.scan_prefix_into(
                prefix,
                upper.as_deref(),
                &self.open_files,
                &self.partition_cache,
                &mut merged,
            )?;
        }
        Ok(merged
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k, val)))
            .collect())
    }

    /// Streams live `(key, value)` entries in `[start_key, end_key_exclusive)` in exact
    /// lexicographical order using `O(1)` per-SSTable block buffers (no full-range RAM copy).
    ///
    /// Invokes `visitor(key, value)` for each live entry; stops early when `visitor` returns
    /// `Ok(false)`. Returns the number of entries delivered to `visitor`.
    pub fn for_each_range<F>(
        &self,
        start_key: Option<&[u8]>,
        end_key_exclusive: Option<&[u8]>,
        mut visitor: F,
    ) -> io::Result<u64>
    where
        F: FnMut(&[u8], &[u8]) -> io::Result<bool>,
    {
        let guard = self.inner.read().map_err(|_| lock_poisoned())?;
        let mut mem_iter = match start_key {
            Some(sk) => guard
                .memtable
                .range::<[u8], _>((std::ops::Bound::Included(sk), std::ops::Bound::Unbounded)),
            None => guard.memtable.range::<[u8], _>(..),
        }
        .peekable();

        let sst_refs: Vec<&SstTable> = guard
            .sstables
            .iter()
            .filter(|s| {
                let after_start = start_key.is_none_or(|sk| s.max_key.as_slice() >= sk);
                let before_end = end_key_exclusive.is_none_or(|ek| s.min_key.as_slice() < ek);
                after_start && before_end
            })
            .collect();
        let mut sst_merge = StreamingKWayMerge::new(
            &sst_refs,
            &self.open_files,
            &self.partition_cache,
            start_key,
            false,
        )?;
        let mut next_sst = sst_merge.next_entry()?;
        let mut visited = 0u64;

        loop {
            let mem_key = mem_iter.peek().map(|(k, _)| k.as_slice());
            let sst_key = next_sst.as_ref().map(|(k, _)| k.as_slice());

            let (key, val) = match (mem_key, sst_key) {
                (None, None) => break,
                (Some(_), None) => {
                    let Some((k, v)) = mem_iter.next() else {
                        break;
                    };
                    (k.as_slice(), v.as_deref())
                }
                (None, Some(_)) => {
                    let Some((k, v)) = next_sst.take() else {
                        break;
                    };
                    next_sst = sst_merge.next_entry()?;
                    if let Some(end) = end_key_exclusive
                        && k.as_slice() >= end
                    {
                        break;
                    }
                    if let Some(val) = v {
                        visited += 1;
                        if !visitor(&k, &val)? {
                            break;
                        }
                    }
                    continue;
                }
                (Some(mk), Some(sk)) => match mk.cmp(sk) {
                    CmpOrdering::Less => {
                        let Some((k, v)) = mem_iter.next() else {
                            break;
                        };
                        (k.as_slice(), v.as_deref())
                    }
                    CmpOrdering::Equal => {
                        // Memtable shadows SSTable for the same key.
                        let Some((k, v)) = mem_iter.next() else {
                            break;
                        };
                        next_sst = sst_merge.next_entry()?;
                        (k.as_slice(), v.as_deref())
                    }
                    CmpOrdering::Greater => {
                        let Some((k, v)) = next_sst.take() else {
                            break;
                        };
                        next_sst = sst_merge.next_entry()?;
                        if let Some(end) = end_key_exclusive
                            && k.as_slice() >= end
                        {
                            break;
                        }
                        if let Some(val) = v {
                            visited += 1;
                            if !visitor(&k, &val)? {
                                break;
                            }
                        }
                        continue;
                    }
                },
            };

            if let Some(end) = end_key_exclusive
                && key >= end
            {
                break;
            }
            if let Some(val) = val {
                visited += 1;
                if !visitor(key, val)? {
                    break;
                }
            }
        }
        Ok(visited)
    }

    /// Streaming paginated range reader (`[S2-EXIST-2]`): reads at most `limit` live `(key, val)`
    /// entries starting at `start_key` (inclusive) up to `end_key_exclusive` using `O(limit)` RAM.
    pub fn scan_range_stream(
        &self,
        start_key: Option<&[u8]>,
        end_key_exclusive: Option<&[u8]>,
        limit: usize,
    ) -> io::Result<DiskRangePage> {
        if limit == 0 {
            return Ok(DiskRangePage {
                entries: Vec::new(),
                next_start_key: start_key.map(ToOwned::to_owned),
                has_more: false,
            });
        }
        let mut entries = Vec::with_capacity(limit.min(4096));
        let mut next_start_key: Option<Vec<u8>> = None;
        let mut has_more = false;
        self.for_each_range(start_key, end_key_exclusive, |k, v| {
            if entries.len() < limit {
                entries.push((k.to_vec(), v.to_vec()));
                Ok(true)
            } else {
                next_start_key = Some(k.to_vec());
                has_more = true;
                Ok(false)
            }
        })?;
        Ok(DiskRangePage {
            entries,
            next_start_key,
            has_more,
        })
    }

    /// Like [`Self::scan_range_stream`], additionally computing the deterministic binary Merkle
    /// root over the returned page for incremental Merkle-range state sync (`[S2-EXIST-2]`).
    pub fn scan_range_merkle_stream(
        &self,
        start_key: Option<&[u8]>,
        end_key_exclusive: Option<&[u8]>,
        limit: usize,
    ) -> io::Result<DiskMerkleRangePage> {
        let page = self.scan_range_stream(start_key, end_key_exclusive, limit)?;
        let range_merkle_root = compute_kv_range_merkle_root(&page.entries);
        Ok(DiskMerkleRangePage {
            entries: page.entries,
            range_merkle_root,
            next_start_key: page.next_start_key,
            has_more: page.has_more,
        })
    }

    /// Streams a verified, strictly-ascending sync chunk straight to an immutable staging
    /// `XCRSST02` SSTable (`<dir>/staging-sst-<staging_id>.dat`) in `O(1)` RAM (`[S2-EXIST-2]`).
    ///
    /// Enables `xcr-node` (`CW3`) to download 1B-account state sync chunks directly onto disk
    /// without accumulating state in RAM, then atomically ingest or swap them via
    /// [`Self::ingest_staging_ssts`] or [`Self::replace_all_from_staging_ssts`].
    pub fn write_verified_sync_chunk_to_staging_sst<I>(
        &self,
        staging_id: u64,
        sorted_records: I,
    ) -> io::Result<Option<StagedSstInfo>>
    where
        I: IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    {
        let (dir, leveled) = {
            let guard = self.inner.read().map_err(|_| lock_poisoned())?;
            (guard.dir.clone(), guard.leveled)
        };
        let path = staging_sst_path(&dir, staging_id);
        let mut iter = sorted_records.into_iter();
        let bottom_level = (MAX_LSM_LEVELS - 1) as u8;
        let written = SstTable::write_v2_streaming(&path, bottom_level, leveled, None, || {
            Ok(iter.next().map(|(k, v)| (k, Some(v))))
        })?;
        Ok(written.map(|w| StagedSstInfo {
            path: w.path,
            entry_count: w.entry_count,
            file_bytes: w.file_bytes,
            min_key: w.min_key,
            max_key: w.max_key,
            top_index_bytes: w.top_index_bytes,
        }))
    }

    /// Opens a temporary staging [`DiskStateStore`] inside `dir` wrapped in a
    /// [`TempStagingDiskStateStore`] RAII guard that automatically closes handles and deletes
    /// `dir` on drop or error.
    pub fn open_staging_temp(
        dir: impl AsRef<Path>,
        config: DiskStateStoreConfig,
    ) -> io::Result<TempStagingDiskStateStore> {
        TempStagingDiskStateStore::open(dir, config)
    }

    /// Atomically ingests one or more checksum-verified staging `XCRSST02` files produced by
    /// [`Self::write_verified_sync_chunk_to_staging_sst`] into this live store, preserving the
    /// strict non-overlapping sorted-run invariant across `L1..=L3`, updating `MANIFEST` durably,
    /// and returning the number of newly committed live SSTables.
    ///
    /// - When all staged SSTables are strictly non-overlapping with each other and with existing
    ///   tables at their target sorted level (`L1..=L3`), takes the zero-copy atomic rename path.
    /// - When any staged SSTables overlap each other or overlap existing `L1..=L3` tables,
    ///   streams them through a bounded-RAM range-merged compaction into strictly non-overlapping
    ///   `XCRSST02` runs so binary search over `L1..=L3` never misses or returns stale keys.
    pub fn ingest_staging_ssts(&self, staged_paths: &[PathBuf]) -> io::Result<usize> {
        if staged_paths.is_empty() {
            return Ok(0);
        }
        let mut unique_paths: BTreeSet<&Path> = BTreeSet::new();
        for p in staged_paths {
            if !unique_paths.insert(p.as_path()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("duplicate staging SSTable path: {}", p.display()),
                ));
            }
        }

        let mut guard = self.inner.write().map_err(|_| lock_poisoned())?;

        // Verify full checksums and headers of ALL staged SSTables BEFORE mutating any live state.
        let mut verified_staged: Vec<(PathBuf, SstTable)> = Vec::with_capacity(staged_paths.len());
        for (i, src) in staged_paths.iter().enumerate() {
            let tbl = SstTable::open_verified(src.clone(), i as u64)?;
            verified_staged.push((src.clone(), tbl));
        }

        // Flush active memtable first so previously buffered writes remain in L0 (newer than
        // ingested bottom-level tables).
        guard.flush()?;

        let all_disjoint = sorted_levels_strictly_non_overlapping(
            guard
                .sstables
                .iter()
                .chain(verified_staged.iter().map(|(_, t)| t)),
        );

        let prev_next_sst_id = guard.next_sst_id;
        let mut next_id = guard.next_sst_id;
        let mut produced_ssts: Vec<SstTable> = Vec::new();
        let mut replaced_existing_indices: BTreeSet<usize> = BTreeSet::new();
        let mut merged_staged_paths: Vec<PathBuf> = Vec::new();
        let mut renamed_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();

        if all_disjoint {
            // Fast path: close verification handles before atomic rename (required on Windows).
            drop(verified_staged);
            for src in staged_paths {
                let id = next_id;
                next_id = id
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("SSTable ID overflow"))?;
                let dst = sst_path(&guard.dir, id);
                if let Err(e) = rename_durably(src, &dst) {
                    drop(produced_ssts);
                    for (orig_src, created_dst) in renamed_pairs.into_iter().rev() {
                        let _ = rename_durably(&created_dst, &orig_src);
                    }
                    return Err(e);
                }
                renamed_pairs.push((src.clone(), dst.clone()));
                match SstTable::open_fast(dst, id) {
                    Ok(tbl) => produced_ssts.push(tbl),
                    Err(e) => {
                        drop(produced_ssts);
                        for (orig_src, created_dst) in renamed_pairs.into_iter().rev() {
                            let _ = rename_durably(&created_dst, &orig_src);
                        }
                        return Err(e);
                    }
                }
            }
        } else {
            // Overlap path: preserve strict non-overlap on every sorted level `L1..=L6` via
            // bounded-RAM streaming range-merge compaction.
            let mut direct_l0_paths: Vec<PathBuf> = Vec::new();
            let mut direct_sorted_paths: Vec<PathBuf> = Vec::new();
            let mut created_merge_paths: Vec<PathBuf> = Vec::new();

            for (src, tbl) in &verified_staged {
                if tbl.level == 0 {
                    direct_l0_paths.push(src.clone());
                }
            }

            let merge_res: io::Result<()> = (|| {
                for dst_level in 1..(MAX_LSM_LEVELS as u8) {
                    let level_staged: Vec<(usize, &PathBuf, &SstTable)> = verified_staged
                        .iter()
                        .enumerate()
                        .filter(|(_, (_, t))| t.level == dst_level)
                        .map(|(idx, (p, t))| (idx, p, t))
                        .collect();
                    if level_staged.is_empty() {
                        continue;
                    }
                    let level_disjoint = sorted_levels_strictly_non_overlapping(
                        guard
                            .sstables
                            .iter()
                            .filter(|s| s.level == dst_level)
                            .chain(level_staged.iter().map(|(_, _, t)| *t)),
                    );
                    if level_disjoint {
                        for (_, p, _) in level_staged {
                            direct_sorted_paths.push(p.clone());
                        }
                        continue;
                    }

                    let (Some(mut merged_min), Some(mut merged_max)) = (
                        level_staged
                            .iter()
                            .map(|(_, _, t)| t.min_key.as_slice())
                            .min()
                            .map(ToOwned::to_owned),
                        level_staged
                            .iter()
                            .map(|(_, _, t)| t.max_key.as_slice())
                            .max()
                            .map(ToOwned::to_owned),
                    ) else {
                        continue;
                    };

                    // Expand `[merged_min, merged_max]` to fixpoint across existing tables at `dst_level`.
                    let mut level_existing: BTreeSet<usize> = BTreeSet::new();
                    loop {
                        let mut added = false;
                        for (idx, sst) in guard.sstables.iter().enumerate() {
                            if sst.level == dst_level
                                && !level_existing.contains(&idx)
                                && sst.overlaps_range(&merged_min, &merged_max)
                            {
                                level_existing.insert(idx);
                                if sst.min_key < merged_min {
                                    merged_min = sst.min_key.clone();
                                }
                                if sst.max_key > merged_max {
                                    merged_max = sst.max_key.clone();
                                }
                                added = true;
                            }
                        }
                        if !added {
                            break;
                        }
                    }

                    // Order merge sources newest-first: later staged paths first, then overlapping
                    // existing `dst_level` tables newest-ID-first.
                    let mut merge_sources: Vec<&SstTable> =
                        Vec::with_capacity(level_staged.len() + level_existing.len());
                    for (_, _, tbl) in level_staged.iter().rev() {
                        merge_sources.push(*tbl);
                    }
                    let mut existing_sorted: Vec<usize> = level_existing.iter().copied().collect();
                    existing_sorted
                        .sort_unstable_by(|&a, &b| guard.sstables[b].id.cmp(&guard.sstables[a].id));
                    for idx in &existing_sorted {
                        merge_sources.push(&guard.sstables[*idx]);
                    }

                    let has_deeper = guard.sstables.iter().enumerate().any(|(i, s)| {
                        !level_existing.contains(&i)
                            && s.level > dst_level
                            && s.overlaps_range(&merged_min, &merged_max)
                    }) || verified_staged.iter().any(|(_, t)| {
                        t.level > dst_level && t.overlaps_range(&merged_min, &merged_max)
                    });
                    let drop_tombstones = !has_deeper;

                    let mut merge = StreamingKWayMerge::new(
                        &merge_sources,
                        &self.open_files,
                        &self.partition_cache,
                        None,
                        drop_tombstones,
                    )?;
                    let mut peeked: Option<KvEntry> = merge.next_entry()?;
                    let level_split_bytes = guard
                        .leveled
                        .target_sst_file_bytes_for_level(usize::from(dst_level));
                    while peeked.is_some() {
                        let cur_id = next_id;
                        next_id = cur_id
                            .checked_add(1)
                            .ok_or_else(|| io::Error::other("SSTable ID overflow"))?;
                        let out_path = sst_path(&guard.dir, cur_id);
                        let written = SstTable::write_v2_streaming(
                            &out_path,
                            dst_level,
                            guard.leveled,
                            Some(level_split_bytes),
                            || {
                                let item = peeked.take();
                                if item.is_some() {
                                    peeked = merge.next_entry()?;
                                }
                                Ok(item)
                            },
                        )?;
                        match written {
                            Some(w) => {
                                created_merge_paths.push(w.path.clone());
                                produced_ssts.push(SstTable::open_fast(w.path, cur_id)?);
                            }
                            None => break,
                        }
                    }
                    drop(merge);

                    replaced_existing_indices.extend(level_existing);
                    for (_, p, _) in level_staged {
                        merged_staged_paths.push(p.clone());
                    }
                }
                Ok(())
            })();

            // Evict any cached handles for staged tables before renaming or unlinking (required on Windows).
            let staged_cache_keys: Vec<u64> =
                verified_staged.iter().map(|(_, t)| t.cache_key).collect();
            evict_table_caches(&self.open_files, &self.partition_cache, &staged_cache_keys);
            drop(verified_staged);

            if let Err(e) = merge_res {
                let prod_keys: Vec<u64> = produced_ssts.iter().map(|t| t.cache_key).collect();
                evict_table_caches(&self.open_files, &self.partition_cache, &prod_keys);
                drop(produced_ssts);
                for p in created_merge_paths {
                    let _ = fs::remove_file(p);
                }
                return Err(e);
            }

            for src in direct_l0_paths.into_iter().chain(direct_sorted_paths) {
                let id = next_id;
                next_id = id
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("SSTable ID overflow"))?;
                let dst = sst_path(&guard.dir, id);
                if let Err(e) = rename_durably(&src, &dst) {
                    let prod_keys: Vec<u64> = produced_ssts.iter().map(|t| t.cache_key).collect();
                    evict_table_caches(&self.open_files, &self.partition_cache, &prod_keys);
                    drop(produced_ssts);
                    for p in created_merge_paths {
                        let _ = fs::remove_file(p);
                    }
                    for (orig_src, created_dst) in renamed_pairs.into_iter().rev() {
                        let _ = rename_durably(&created_dst, &orig_src);
                    }
                    return Err(e);
                }
                renamed_pairs.push((src, dst.clone()));
                match SstTable::open_fast(dst, id) {
                    Ok(tbl) => produced_ssts.push(tbl),
                    Err(e) => {
                        let prod_keys: Vec<u64> =
                            produced_ssts.iter().map(|t| t.cache_key).collect();
                        evict_table_caches(&self.open_files, &self.partition_cache, &prod_keys);
                        drop(produced_ssts);
                        for p in created_merge_paths {
                            let _ = fs::remove_file(p);
                        }
                        for (orig_src, created_dst) in renamed_pairs.into_iter().rev() {
                            let _ = rename_durably(&created_dst, &orig_src);
                        }
                        return Err(e);
                    }
                }
            }
        }

        let produced_count = produced_ssts.len();
        let old_replaced_paths: Vec<PathBuf> = replaced_existing_indices
            .iter()
            .map(|&idx| guard.sstables[idx].path.clone())
            .collect();
        let old_replaced_keys: Vec<u64> = replaced_existing_indices
            .iter()
            .map(|&idx| guard.sstables[idx].cache_key)
            .collect();

        let mut old_tables = std::mem::take(&mut guard.sstables);
        let mut combined = Vec::with_capacity(
            old_tables
                .len()
                .saturating_sub(replaced_existing_indices.len())
                + produced_count,
        );
        let mut to_drop = Vec::with_capacity(replaced_existing_indices.len());
        for (idx, tbl) in old_tables.drain(..).enumerate() {
            if replaced_existing_indices.contains(&idx) {
                to_drop.push(tbl);
            } else {
                combined.push(tbl);
            }
        }
        combined.extend(produced_ssts);
        sort_sstables_canonical(&mut combined);

        if !sorted_levels_strictly_non_overlapping(combined.iter()) {
            let mut restored: Vec<SstTable> = combined
                .into_iter()
                .filter(|s| s.id < prev_next_sst_id)
                .collect();
            restored.extend(to_drop);
            sort_sstables_canonical(&mut restored);
            guard.sstables = restored;
            return Err(io::Error::other(
                "post-ingest SSTable invariant violation: overlapping sorted level run",
            ));
        }

        let new_manifest = KvManifest {
            wal_seq: guard.wal_seq,
            next_sst_id: next_id,
            sst_ids: combined.iter().map(|s| s.id).collect(),
        };
        let manifest_res = write_manifest_atomic(&new_manifest, &guard.dir);
        let committed_on_disk =
            manifest_res.is_ok() || manifest_matches_on_disk(&guard.dir, &new_manifest);
        if !committed_on_disk {
            let mut restored: Vec<SstTable> = Vec::with_capacity(combined.len());
            let mut cleanup_new_paths: Vec<PathBuf> = Vec::new();
            let mut cleanup_new_keys: Vec<u64> = Vec::new();
            for s in combined {
                if s.id < prev_next_sst_id {
                    restored.push(s);
                } else {
                    cleanup_new_keys.push(s.cache_key);
                    cleanup_new_paths.push(s.path.clone());
                }
            }
            evict_table_caches(&self.open_files, &self.partition_cache, &cleanup_new_keys);
            restored.extend(to_drop);
            sort_sstables_canonical(&mut restored);
            guard.sstables = restored;
            for p in cleanup_new_paths {
                let _ = fs::remove_file(p);
            }
            return manifest_res.map(|()| 0);
        }

        // Evict cached handles & partitions BEFORE removing obsolete files (required on Windows).
        evict_table_caches(&self.open_files, &self.partition_cache, &old_replaced_keys);
        drop(to_drop);
        guard.sstables = combined;
        guard.next_sst_id = next_id;
        manifest_res?;
        for path in old_replaced_paths {
            let _ = fs::remove_file(path);
        }
        for path in merged_staged_paths {
            let _ = fs::remove_file(path);
        }
        Ok(produced_count)
    }

    /// Atomically replaces ALL existing state in this store (memtable, active WAL, and old
    /// SSTables) with a set of verified staging `XCRSST02` files produced during catch-up state
    /// sync (`[S2-EXIST-2]`), preserving strict non-overlapping runs in `L1..=L6`, avoiding
    /// double state loading, and keeping RAM `O(top_index)`.
    pub fn replace_all_from_staging_ssts(&self, staged_paths: &[PathBuf]) -> io::Result<usize> {
        let mut unique_paths: BTreeSet<&Path> = BTreeSet::new();
        for p in staged_paths {
            if !unique_paths.insert(p.as_path()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("duplicate staging SSTable path: {}", p.display()),
                ));
            }
        }

        let mut guard = self.inner.write().map_err(|_| lock_poisoned())?;
        let new_wal_seq = guard
            .wal_seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("WAL sequence overflow"))?;
        let mut next_id = guard.next_sst_id;

        // Verify ALL staged SSTables BEFORE renaming or mutating live state.
        let mut verified_staged: Vec<(PathBuf, SstTable)> = Vec::with_capacity(staged_paths.len());
        for (i, src) in staged_paths.iter().enumerate() {
            verified_staged.push((src.clone(), SstTable::open_verified(src.clone(), i as u64)?));
        }

        let all_disjoint =
            sorted_levels_strictly_non_overlapping(verified_staged.iter().map(|(_, t)| t));

        let mut new_ssts: Vec<SstTable> = Vec::with_capacity(staged_paths.len());
        let mut merged_staged_paths: Vec<PathBuf> = Vec::new();
        let mut renamed_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();

        if all_disjoint {
            drop(verified_staged);
            for src in staged_paths {
                let id = next_id;
                next_id = id
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("SSTable ID overflow"))?;
                let dst = sst_path(&guard.dir, id);
                if let Err(e) = rename_durably(src, &dst) {
                    drop(new_ssts);
                    for (orig_src, created_dst) in renamed_pairs.into_iter().rev() {
                        let _ = rename_durably(&created_dst, &orig_src);
                    }
                    return Err(e);
                }
                renamed_pairs.push((src.clone(), dst.clone()));
                match SstTable::open_fast(dst, id) {
                    Ok(tbl) => new_ssts.push(tbl),
                    Err(e) => {
                        drop(new_ssts);
                        for (orig_src, created_dst) in renamed_pairs.into_iter().rev() {
                            let _ = rename_durably(&created_dst, &orig_src);
                        }
                        return Err(e);
                    }
                }
            }
        } else {
            // Stream-merge overlapping staged SSTables into strictly non-overlapping bottom-level runs.
            let bottom_level = (MAX_LSM_LEVELS - 1) as u8;
            let mut order: Vec<usize> = (0..verified_staged.len()).collect();
            order.sort_unstable_by(|&a, &b| {
                verified_staged[a]
                    .1
                    .level
                    .cmp(&verified_staged[b].1.level)
                    .then_with(|| b.cmp(&a))
            });
            let merge_sources: Vec<&SstTable> =
                order.iter().map(|&idx| &verified_staged[idx].1).collect();
            let mut created_paths: Vec<PathBuf> = Vec::new();
            let bottom_split_bytes = guard
                .leveled
                .target_sst_file_bytes_for_level(usize::from(bottom_level));
            let merge_res: io::Result<()> = (|| {
                let mut merge = StreamingKWayMerge::new(
                    &merge_sources,
                    &self.open_files,
                    &self.partition_cache,
                    None,
                    true,
                )?;
                let mut peeked: Option<KvEntry> = merge.next_entry()?;
                while peeked.is_some() {
                    let cur_id = next_id;
                    next_id = cur_id
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("SSTable ID overflow"))?;
                    let out_path = sst_path(&guard.dir, cur_id);
                    let written = SstTable::write_v2_streaming(
                        &out_path,
                        bottom_level,
                        guard.leveled,
                        Some(bottom_split_bytes),
                        || {
                            let item = peeked.take();
                            if item.is_some() {
                                peeked = merge.next_entry()?;
                            }
                            Ok(item)
                        },
                    )?;
                    match written {
                        Some(w) => {
                            created_paths.push(w.path.clone());
                            new_ssts.push(SstTable::open_fast(w.path, cur_id)?);
                        }
                        None => break,
                    }
                }
                Ok(())
            })();
            let staged_cache_keys: Vec<u64> =
                verified_staged.iter().map(|(_, t)| t.cache_key).collect();
            for (p, _) in &verified_staged {
                merged_staged_paths.push(p.clone());
            }
            evict_table_caches(&self.open_files, &self.partition_cache, &staged_cache_keys);
            drop(verified_staged);
            if let Err(e) = merge_res {
                let new_keys: Vec<u64> = new_ssts.iter().map(|t| t.cache_key).collect();
                evict_table_caches(&self.open_files, &self.partition_cache, &new_keys);
                drop(new_ssts);
                for p in created_paths {
                    let _ = fs::remove_file(p);
                }
                return Err(e);
            }
        }
        sort_sstables_canonical(&mut new_ssts);

        let new_wal_path = wal_path(&guard.dir, new_wal_seq);
        let new_wal_file = match create_fresh_wal(&new_wal_path) {
            Ok(f) => f,
            Err(e) => {
                let cleanup_new: Vec<PathBuf> = new_ssts.iter().map(|s| s.path.clone()).collect();
                let cleanup_keys: Vec<u64> = new_ssts.iter().map(|s| s.cache_key).collect();
                evict_table_caches(&self.open_files, &self.partition_cache, &cleanup_keys);
                drop(new_ssts);
                let mut restored_dsts: BTreeSet<PathBuf> = BTreeSet::new();
                for (orig_src, created_dst) in renamed_pairs.into_iter().rev() {
                    if fs::rename(&created_dst, &orig_src).is_ok() {
                        restored_dsts.insert(created_dst);
                    }
                }
                for p in cleanup_new {
                    if !restored_dsts.contains(&p) {
                        let _ = fs::remove_file(p);
                    }
                }
                return Err(e);
            }
        };

        let new_manifest = KvManifest {
            wal_seq: new_wal_seq,
            next_sst_id: next_id,
            sst_ids: new_ssts.iter().map(|s| s.id).collect(),
        };
        let manifest_res = write_manifest_atomic(&new_manifest, &guard.dir);
        let committed_on_disk =
            manifest_res.is_ok() || manifest_matches_on_disk(&guard.dir, &new_manifest);
        if !committed_on_disk {
            let cleanup_new: Vec<PathBuf> = new_ssts.iter().map(|s| s.path.clone()).collect();
            let cleanup_keys: Vec<u64> = new_ssts.iter().map(|s| s.cache_key).collect();
            evict_table_caches(&self.open_files, &self.partition_cache, &cleanup_keys);
            drop(new_ssts);
            drop(new_wal_file);
            let _ = fs::remove_file(&new_wal_path);
            // `LO-06`: Restore caller-staged files moved via `renamed_pairs` BEFORE unlinking any
            // remaining newly generated SSTable files so a manifest write error never destroys
            // staged catch-up sync files.
            let mut restored_dsts: BTreeSet<PathBuf> = BTreeSet::new();
            for (orig_src, created_dst) in renamed_pairs.into_iter().rev() {
                if fs::rename(&created_dst, &orig_src).is_ok() {
                    restored_dsts.insert(created_dst);
                }
            }
            for p in cleanup_new {
                if !restored_dsts.contains(&p) {
                    let _ = fs::remove_file(p);
                }
            }
            return manifest_res.map(|()| 0);
        }

        let old_wal_path = wal_path(&guard.dir, guard.wal_seq);
        let old_sst_paths: Vec<PathBuf> = guard.sstables.iter().map(|s| s.path.clone()).collect();
        let old_sst_keys: Vec<u64> = guard.sstables.iter().map(|s| s.cache_key).collect();
        let count = new_ssts.len();

        // Evict cached handles & partitions BEFORE removing obsolete files (required on Windows).
        evict_table_caches(&self.open_files, &self.partition_cache, &old_sst_keys);
        guard.wal_file = new_wal_file;
        guard.wal_seq = new_wal_seq;
        guard.wal_bytes = KV_WAL_MAGIC.len() as u64;
        guard.next_sst_id = next_id;
        guard.sstables = new_ssts;
        guard.memtable.clear();
        guard.memtable_bytes = 0;

        manifest_res?;
        let _ = fs::remove_file(old_wal_path);
        for p in old_sst_paths {
            let _ = fs::remove_file(p);
        }
        for p in merged_staged_paths {
            let _ = fs::remove_file(p);
        }
        Ok(count)
    }

    /// Explicitly stream-verifies the full-file SHA3-256 checksum of every live SSTable
    /// (`XCRSST01` and `XCRSST02`) in `O(64 KiB)` RAM without evicting hot FDs from the open-file
    /// LRU cache, returning the number of verified SSTables (`S3-09`).
    pub fn verify_all_sst_checksums(&self) -> io::Result<usize> {
        let guard = self.inner.read().map_err(|_| lock_poisoned())?;
        for sst in &guard.sstables {
            sst.verify_full_file_checksum()?;
        }
        Ok(guard.sstables.len())
    }

    /// Returns point-in-time occupancy and hit/miss/eviction diagnostics for the store-wide
    /// bounded open-file LRU cache and byte-budgeted `XCRSST02` partition LRU cache (`S3-09`).
    pub fn cache_stats(&self) -> io::Result<DiskStateStoreCacheStats> {
        let files = self.open_files.lock().map_err(|_| lock_poisoned())?;
        let parts = self.partition_cache.lock().map_err(|_| lock_poisoned())?;
        Ok(DiskStateStoreCacheStats {
            open_files: files.entries.len(),
            max_open_files: files.cap,
            file_reopens: files.reopens,
            file_evictions: files.evictions,
            partition_cache_entries: parts.entries.len(),
            partition_cache_bytes: parts.current_bytes,
            partition_cache_cap_bytes: parts.cap_bytes,
            partition_cache_hits: parts.hits,
            partition_cache_misses: parts.misses,
            partition_cache_evictions: parts.evictions,
        })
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

    /// Returns per-level LSM occupancy and `XCRSST02` top-level index RAM footprint metrics.
    pub fn level_stats(&self) -> io::Result<DiskStateStoreLevelStats> {
        let guard = self.inner.read().map_err(|_| lock_poisoned())?;
        let mut out = DiskStateStoreLevelStats::default();
        for sst in &guard.sstables {
            let lvl = usize::from(sst.level).min(MAX_LSM_LEVELS - 1);
            out.levels[lvl].sstable_count += 1;
            out.levels[lvl].total_bytes =
                out.levels[lvl].total_bytes.saturating_add(sst.file_bytes);
            out.levels[lvl].entry_count =
                out.levels[lvl].entry_count.saturating_add(sst.entry_count);
            out.total_top_index_bytes = out
                .total_top_index_bytes
                .saturating_add(sst.top_index_bytes());
            if sst.is_v2() {
                out.v2_sstable_count += 1;
            } else {
                out.v1_sstable_count += 1;
            }
        }
        Ok(out)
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

    /// Writes a legacy `XCRSST01` file for backwards-compatibility tests.
    fn write_legacy_v1_sst(path: &Path, entries: &[(Vec<u8>, Option<Vec<u8>>)]) {
        let (tmp_file, tmp_path) = open_unique_sibling_tmp(path).unwrap();
        let mut hw = HashingSstWriter::new(tmp_file);
        let mut index = Vec::new();
        let mut bloom = KvBloomFilter::new(entries.len().max(1));
        let mut rec_buf = Vec::new();
        for (i, (k, v)) in entries.iter().enumerate() {
            if i.is_multiple_of(xcr_state::disk_formats::KV_SPARSE_INDEX_STRIDE) {
                index.push(KvSparseIndexEntry {
                    key: k.clone(),
                    offset: hw.bytes_written,
                });
            }
            bloom.insert(k);
            rec_buf.clear();
            encode_kv_record(k, v.as_deref(), &mut rec_buf).unwrap();
            hw.write_hashed(&rec_buf).unwrap();
        }
        let index_offset = hw.bytes_written;
        hw.write_hashed(&(index.len() as u32).to_le_bytes())
            .unwrap();
        for e in &index {
            hw.write_hashed(&e.offset.to_le_bytes()).unwrap();
            hw.write_hashed(&(e.key.len() as u32).to_le_bytes())
                .unwrap();
            hw.write_hashed(&e.key).unwrap();
        }
        let bloom_offset = hw.bytes_written;
        let mut bloom_bytes = Vec::new();
        bloom.encode_into(&mut bloom_bytes).unwrap();
        hw.write_hashed(&bloom_bytes).unwrap();
        let footer_offset = hw.bytes_written;
        let min_key = &entries.first().unwrap().0;
        let max_key = &entries.last().unwrap().0;
        hw.write_hashed(&(min_key.len() as u32).to_le_bytes())
            .unwrap();
        hw.write_hashed(min_key).unwrap();
        hw.write_hashed(&(max_key.len() as u32).to_le_bytes())
            .unwrap();
        hw.write_hashed(max_key).unwrap();
        hw.write_hashed(&index_offset.to_le_bytes()).unwrap();
        hw.write_hashed(&bloom_offset.to_le_bytes()).unwrap();
        hw.write_hashed(&footer_offset.to_le_bytes()).unwrap();
        hw.write_hashed(&(entries.len() as u64).to_le_bytes())
            .unwrap();
        hw.finish_with_magic(&KV_SST_MAGIC).unwrap();
        rename_durably(&tmp_path, path).unwrap();
    }

    #[test]
    fn is_send_and_sync() {
        assert_send_sync::<DiskStateStore>();
    }

    #[test]
    fn put_get_delete_and_batch_atomicity() {
        let dir = TempDir::new("basic");
        let store = DiskStateStore::open(dir.path(), DiskStateStoreConfig::default()).unwrap();

        assert_eq!(store.try_get(b"missing").unwrap(), None);
        store.try_put(b"k1".to_vec(), b"v1".to_vec()).unwrap();
        store.try_put(b"".to_vec(), b"".to_vec()).unwrap();
        assert_eq!(store.try_get(b"k1").unwrap(), Some(b"v1".to_vec()));
        assert_eq!(store.try_get(b"").unwrap(), Some(b"".to_vec()));

        store
            .try_put_batch(&[
                BatchOp::Put(b"k2".to_vec(), b"v2".to_vec()),
                BatchOp::Put(b"k3".to_vec(), b"v3".to_vec()),
                BatchOp::Delete(b"k1".to_vec()),
                BatchOp::Put(b"k2".to_vec(), b"v2-updated".to_vec()),
            ])
            .unwrap();
        assert_eq!(store.try_get(b"k1").unwrap(), None);
        assert_eq!(store.try_get(b"k2").unwrap(), Some(b"v2-updated".to_vec()));
        assert_eq!(store.try_get(b"k3").unwrap(), Some(b"v3".to_vec()));

        store.try_delete(b"k3".to_vec()).unwrap();
        assert_eq!(store.try_get(b"k3").unwrap(), None);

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

        let sst_files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("sst-"))
            .collect();
        assert_eq!(sst_files.len(), 1);

        drop(store);
        let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
        assert_eq!(reopened.try_get(b"a").unwrap(), Some(b"v2".to_vec()));
        assert_eq!(reopened.try_get(b"b").unwrap(), None);
        assert_eq!(reopened.try_get(b"c").unwrap(), None);
        assert_eq!(reopened.try_get(b"d").unwrap(), Some(b"v3".to_vec()));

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
        assert!(stats.sstable_count <= cfg.max_sstables + 1);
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

        let mut torn = original.clone();
        torn.truncate(original.len() - 5);
        fs::write(&wal, &torn).unwrap();
        {
            let store = DiskStateStore::open(dir.path(), cfg).unwrap();
            assert_eq!(store.try_get(b"good").unwrap(), Some(b"1".to_vec()));
            assert_eq!(store.try_get(b"second").unwrap(), None);
            store.try_put(b"after".to_vec(), b"3".to_vec()).unwrap();
        }
        {
            let store = DiskStateStore::open(dir.path(), cfg).unwrap();
            assert_eq!(store.try_get(b"good").unwrap(), Some(b"1".to_vec()));
            assert_eq!(store.try_get(b"after").unwrap(), Some(b"3".to_vec()));
        }

        let mut corrupt = original.clone();
        let frame1_payload_byte = KV_WAL_MAGIC.len() + KV_WAL_FRAME_HEADER_BYTES + 2;
        corrupt[frame1_payload_byte] ^= 0xFF;
        fs::write(&wal, &corrupt).unwrap();
        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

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

        let sst = sst_path(dir.path(), 1);
        let good_sst = fs::read(&sst).unwrap();
        // Flipping a data byte fails closed on read (per-block checksum) AND on explicit full-file scrub.
        let mut bad_sst = good_sst.clone();
        bad_sst[0] ^= 0x01;
        fs::write(&sst, &bad_sst).unwrap();
        {
            let opened = DiskStateStore::open(dir.path(), cfg).unwrap();
            let read_err = opened.try_get(b"k").unwrap_err();
            assert_eq!(read_err.kind(), io::ErrorKind::InvalidData);
            let scrub_err = opened.verify_all_sst_checksums().unwrap_err();
            assert_eq!(scrub_err.kind(), io::ErrorKind::InvalidData);
        }
        // Flipping a footer/meta byte fails closed IMMEDIATELY on fast `open()`.
        let mut bad_footer = good_sst.clone();
        let footer_byte = bad_footer.len() - KV_SST_V2_TRAILER_BYTES - 1;
        bad_footer[footer_byte] ^= 0x01;
        fs::write(&sst, &bad_footer).unwrap();
        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        fs::write(&sst, &good_sst).unwrap();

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

            let huge_val = vec![0x5Au8; MAX_KV_WAL_FRAME_BYTES + 1];
            let err = store.try_put(b"huge".to_vec(), huge_val).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(store.try_get(b"huge").unwrap(), None);

            let half = vec![0x33u8; (MAX_KV_WAL_FRAME_BYTES / 2) + 512];
            let err = store
                .try_put_batch(&[
                    BatchOp::Put(b"a".to_vec(), half.clone()),
                    BatchOp::Put(b"b".to_vec(), half),
                ])
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

            let chunk = vec![0x77u8; 32 * 1024];
            for i in 0..40u32 {
                store
                    .try_put(format!("k{i:03}").into_bytes(), chunk.clone())
                    .unwrap();
            }
        }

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

    #[test]
    fn legacy_xcrsst01_is_backwards_readable_and_upgrades_to_xcrsst02_on_compaction() {
        let dir = TempDir::new("v1_compat");
        let entries: Vec<(Vec<u8>, Option<Vec<u8>>)> = (0..128u32)
            .map(|i| {
                (
                    format!("legacy-{i:04}").into_bytes(),
                    Some(format!("val-{i:04}").into_bytes()),
                )
            })
            .collect();
        write_legacy_v1_sst(&sst_path(dir.path(), 1), &entries);
        create_fresh_wal(&wal_path(dir.path(), 1)).unwrap();
        write_manifest_atomic(
            &KvManifest {
                wal_seq: 1,
                next_sst_id: 2,
                sst_ids: vec![1],
            },
            dir.path(),
        )
        .unwrap();

        let store = DiskStateStore::open(dir.path(), DiskStateStoreConfig::default()).unwrap();
        let ls = store.level_stats().unwrap();
        assert_eq!(ls.v1_sstable_count, 1);
        assert_eq!(ls.v2_sstable_count, 0);
        assert_eq!(
            store.try_get(b"legacy-0042").unwrap(),
            Some(b"val-0042".to_vec())
        );

        // Overwrite one key and compact -> upgrades cleanly into `XCRSST02`.
        store
            .try_put(b"legacy-0042".to_vec(), b"upgraded".to_vec())
            .unwrap();
        store.compact().unwrap();
        let ls_after = store.level_stats().unwrap();
        assert_eq!(ls_after.v1_sstable_count, 0);
        assert_eq!(ls_after.v2_sstable_count, 1);
        assert_eq!(
            store.try_get(b"legacy-0042").unwrap(),
            Some(b"upgraded".to_vec())
        );
        assert_eq!(
            store.try_get(b"legacy-0127").unwrap(),
            Some(b"val-0127".to_vec())
        );
    }

    #[test]
    fn v2_two_level_sst_scales_past_100k_keys_with_tiny_top_index_and_streaming_sync() {
        let dir = TempDir::new("v2_100k_scale");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 2 * 1024 * 1024,
            max_sstables: 4,
            sync_on_write: false,
        };
        let leveled = LeveledCompactionConfig {
            target_data_block_bytes: 4 * 1024,
            target_index_partition_bytes: 8 * 1024,
            l1_max_bytes: 1024 * 1024,
            level_size_multiplier: 4,
            max_sst_file_bytes: 4 * 1024 * 1024,
        };
        let store = DiskStateStore::open_with_compaction_config(dir.path(), cfg, leveled).unwrap();

        // Stream 120,000 synthetic account records directly through staged `XCRSST02` chunks
        // (matching how CW3 syncs 1B accounts straight to disk in O(1) RAM!).
        let mut staged_paths = Vec::new();
        for chunk_idx in 0..4u64 {
            let base = chunk_idx * 30_000;
            let iter = (base..base + 30_000).map(|i| {
                let mut k = Vec::with_capacity(16);
                k.extend_from_slice(b"acct:");
                k.extend_from_slice(&i.to_be_bytes());
                let v = vec![(i % 251) as u8; 48];
                (k, v)
            });
            let info = store
                .write_verified_sync_chunk_to_staging_sst(chunk_idx, iter)
                .unwrap()
                .unwrap();
            assert_eq!(info.entry_count, 30_000);
            // Tiny top-level index: < 8 KiB for 30,000 keys!
            assert!(
                info.top_index_bytes < 16 * 1024,
                "top_index_bytes too large: {}",
                info.top_index_bytes
            );
            staged_paths.push(info.path);
        }

        let replaced = store.replace_all_from_staging_ssts(&staged_paths).unwrap();
        assert_eq!(replaced, 4);

        let ls = store.level_stats().unwrap();
        assert_eq!(ls.v2_sstable_count, 4);
        assert_eq!(ls.levels[MAX_LSM_LEVELS - 1].entry_count, 120_000);
        // Total top-level index RAM for all 120,000 keys must be well under 64 KiB!
        assert!(
            ls.total_top_index_bytes < 64 * 1024,
            "total_top_index_bytes={} should be tiny",
            ls.total_top_index_bytes
        );

        // Verify point lookups across all 4 SSTables + Bloom skips on absent keys.
        for probe in [0u64, 15_123, 29_999, 30_000, 77_777, 119_999] {
            let mut k = b"acct:".to_vec();
            k.extend_from_slice(&probe.to_be_bytes());
            assert_eq!(
                store.try_get(&k).unwrap(),
                Some(vec![(probe % 251) as u8; 48])
            );
        }
        let skips_before = store.stats().unwrap().bloom_filter_skips;
        for absent in 120_000u64..120_050 {
            let mut k = b"acct:".to_vec();
            k.extend_from_slice(&absent.to_be_bytes());
            assert_eq!(store.try_get(&k).unwrap(), None);
        }
        let mut mid_absent = b"acct:".to_vec();
        mid_absent.extend_from_slice(&50_000u64.to_be_bytes());
        mid_absent.push(0xFF);
        assert_eq!(store.try_get(&mid_absent).unwrap(), None);
        assert!(store.stats().unwrap().bloom_filter_skips >= skips_before);

        // Verify streaming Merkle-range reader paginates cleanly with deterministic Merkle roots.
        let mut start = b"acct:".to_vec();
        start.extend_from_slice(&29_995u64.to_be_bytes());
        let mut end = b"acct:".to_vec();
        end.extend_from_slice(&30_010u64.to_be_bytes());
        let page1 = store
            .scan_range_merkle_stream(Some(&start), Some(&end), 10)
            .unwrap();
        assert_eq!(page1.entries.len(), 10);
        assert!(page1.has_more);
        assert_eq!(
            page1.range_merkle_root,
            compute_kv_range_merkle_root(&page1.entries)
        );
        let page2 = store
            .scan_range_merkle_stream(page1.next_start_key.as_deref(), Some(&end), 10)
            .unwrap();
        assert_eq!(page2.entries.len(), 5);
        assert!(!page2.has_more);

        // Reopen from disk and verify zero self-brick and exact values.
        drop(store);
        let reopened =
            DiskStateStore::open_with_compaction_config(dir.path(), cfg, leveled).unwrap();
        let mut probe_k = b"acct:".to_vec();
        probe_k.extend_from_slice(&99_999u64.to_be_bytes());
        assert_eq!(
            reopened.try_get(&probe_k).unwrap(),
            Some(vec![(99_999 % 251) as u8; 48])
        );
    }

    #[test]
    fn leveled_lsm_compaction_promotes_l0_to_l1_to_l2_preserving_tombstones() {
        let dir = TempDir::new("leveled_lsm");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 4 * 1024,
            max_sstables: 2,
            sync_on_write: false,
        };
        let leveled = LeveledCompactionConfig {
            target_data_block_bytes: 2 * 1024,
            target_index_partition_bytes: 4 * 1024,
            l1_max_bytes: 20 * 1024,
            level_size_multiplier: 2,
            max_sst_file_bytes: 16 * 1024,
        };
        let store = DiskStateStore::open_with_compaction_config(dir.path(), cfg, leveled).unwrap();

        for i in 0..800u32 {
            let k = format!("k-{i:05}").into_bytes();
            let v = vec![(i % 199) as u8; 80];
            store.try_put(k, v).unwrap();
        }
        // Delete every 10th key AFTER earlier flushes reached deeper levels -> tombstones must mask them!
        for i in (0..800u32).step_by(10) {
            store.try_delete(format!("k-{i:05}").into_bytes()).unwrap();
        }
        store.flush().unwrap();
        let _ = store.compact_leveled().unwrap();

        let ls = store.level_stats().unwrap();
        let promoted_count: usize = ls.levels[1..].iter().map(|l| l.sstable_count).sum();
        assert!(
            promoted_count > 0,
            "expected leveled promotion out of L0: {ls:?}"
        );
        for i in 0..800u32 {
            let k = format!("k-{i:05}").into_bytes();
            if i % 10 == 0 {
                assert_eq!(
                    store.try_get(&k).unwrap(),
                    None,
                    "deleted key {i} resurfaced"
                );
            } else {
                assert_eq!(
                    store.try_get(&k).unwrap(),
                    Some(vec![(i % 199) as u8; 80]),
                    "live key {i} missing"
                );
            }
        }
    }

    #[test]
    fn leveled_compaction_expands_dst_range_and_never_resurrects_deleted_l2_l3_keys() {
        // Adversarial regression for LSM tombstone drop bug (`disk_state_store.rs:1885`):
        // - L3 holds `["k", "z"]` containing `Put("m", "RESURRECTED_VALUE")`.
        // - L1 holds `["a", "z"]` containing `Put("a", "v1")`, `Delete("m")`, `Put("z", "v1")`.
        // - L0 holds narrow range `["a", "a"]` (`Put("a", "v2")`).
        // Compacting L0 -> L1 MUST expand `[min_key, max_key]` to `["a", "z"]` BEFORE checking
        // deeper levels (`L2`/`L3`), so the `Delete("m")` tombstone in L1 is preserved and `"m"`
        // NEVER resurrects from L3!
        let dir = TempDir::new("tombstone_expand");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 16,
            sync_on_write: false,
        };
        let leveled = LeveledCompactionConfig::default();
        let store = DiskStateStore::open_with_compaction_config(dir.path(), cfg, leveled).unwrap();

        // 1. Place older `Put("k", ...)` .. `Put("m", "OLD_L3")` .. `Put("z", ...)` directly at L3.
        let l3_staged = store
            .write_verified_sync_chunk_to_staging_sst(
                1,
                vec![
                    (b"k".to_vec(), b"old-k".to_vec()),
                    (b"m".to_vec(), b"OLD_L3_SHOULD_STAY_DELETED".to_vec()),
                    (b"z".to_vec(), b"old-z".to_vec()),
                ],
            )
            .unwrap()
            .unwrap();
        store.ingest_staging_ssts(&[l3_staged.path]).unwrap();
        assert_eq!(
            store.try_get(b"m").unwrap(),
            Some(b"OLD_L3_SHOULD_STAY_DELETED".to_vec())
        );

        // 2. Write L1 SSTable spanning `["a", "z"]` with a tombstone for `"m"`.
        store
            .try_put_batch(&[
                BatchOp::Put(b"a".to_vec(), b"v1".to_vec()),
                BatchOp::Delete(b"m".to_vec()),
                BatchOp::Put(b"z".to_vec(), b"v1-z".to_vec()),
            ])
            .unwrap();
        store.flush().unwrap();
        {
            let mut guard = store.inner.write().unwrap();
            assert!(guard.compact_level_to_next(0).unwrap());
        }
        assert_eq!(store.try_get(b"m").unwrap(), None);

        // Verify L1 holds the wide table and the bottom level holds the older `["k", "z"]` table.
        let ls_mid = store.level_stats().unwrap();
        assert_eq!(ls_mid.levels[1].sstable_count, 1);
        assert_eq!(ls_mid.levels[MAX_LSM_LEVELS - 1].sstable_count, 1);

        // 3. Flush narrow L0 table `["a", "a"]` (does NOT overlap L3's `["k", "z"]`!) and compact L0 -> L1.
        store.try_put(b"a".to_vec(), b"v2".to_vec()).unwrap();
        store.flush().unwrap();
        {
            let mut guard = store.inner.write().unwrap();
            assert!(guard.compact_level_to_next(0).unwrap());
        }

        // `"m"` MUST STILL BE DELETED (tombstone retained in L1 because expanded range overlaps L3)!
        assert_eq!(store.try_get(b"a").unwrap(), Some(b"v2".to_vec()));
        assert_eq!(
            store.try_get(b"m").unwrap(),
            None,
            "deleted L3 key resurrected after L0->L1 compaction!"
        );
        assert_eq!(store.try_get(b"k").unwrap(), Some(b"old-k".to_vec()));
        assert_eq!(store.try_get(b"z").unwrap(), Some(b"v1-z".to_vec()));

        // Reopen and verify persistence + full compaction keeps `"m"` permanently deleted.
        drop(store);
        let reopened =
            DiskStateStore::open_with_compaction_config(dir.path(), cfg, leveled).unwrap();
        assert_eq!(reopened.try_get(b"m").unwrap(), None);
        reopened.compact().unwrap();
        assert_eq!(reopened.try_get(b"m").unwrap(), None);
        assert_eq!(reopened.try_get(b"a").unwrap(), Some(b"v2".to_vec()));
    }

    #[test]
    fn ingest_staging_ssts_and_replace_all_enforce_strictly_non_overlapping_l3_runs() {
        let dir = TempDir::new("staging_overlap_l3");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 16,
            sync_on_write: false,
        };
        let leveled = LeveledCompactionConfig {
            target_data_block_bytes: 2 * 1024,
            target_index_partition_bytes: 4 * 1024,
            l1_max_bytes: 64 * 1024,
            level_size_multiplier: 2,
            max_sst_file_bytes: 16 * 1024,
        };
        let store = DiskStateStore::open_with_compaction_config(dir.path(), cfg, leveled).unwrap();

        // Seed an existing L3 SSTable covering `[k000, k099]`.
        let seed = store
            .write_verified_sync_chunk_to_staging_sst(
                1,
                (0u32..100).map(|i| {
                    (
                        format!("k{i:03}").into_bytes(),
                        format!("seed-{i}").into_bytes(),
                    )
                }),
            )
            .unwrap()
            .unwrap();
        store.ingest_staging_ssts(&[seed.path]).unwrap();

        // Now ingest TWO overlapping staging SSTables:
        // - chunk A covers `[k020, k080]` (overlapping `seed` AND chunk B!)
        // - chunk B covers `[k040, k120]` (overlapping `seed` AND chunk A, newer on `[k040..=k080]`)
        let chunk_a = store
            .write_verified_sync_chunk_to_staging_sst(
                2,
                (20u32..=80).map(|i| {
                    (
                        format!("k{i:03}").into_bytes(),
                        format!("a-{i}").into_bytes(),
                    )
                }),
            )
            .unwrap()
            .unwrap();
        let chunk_b = store
            .write_verified_sync_chunk_to_staging_sst(
                3,
                (40u32..=120).map(|i| {
                    (
                        format!("k{i:03}").into_bytes(),
                        format!("b-{i}").into_bytes(),
                    )
                }),
            )
            .unwrap()
            .unwrap();
        let ingested = store
            .ingest_staging_ssts(&[chunk_a.path.clone(), chunk_b.path.clone()])
            .unwrap();
        assert!(ingested >= 1);
        assert!(
            !chunk_a.path.exists(),
            "consumed staged file must be removed"
        );
        assert!(
            !chunk_b.path.exists(),
            "consumed staged file must be removed"
        );

        // Strictly non-overlapping L1..=L3 invariant MUST hold!
        {
            let guard = store.inner.read().unwrap();
            assert!(
                sorted_levels_strictly_non_overlapping(guard.sstables.iter()),
                "L1..=L3 must have strictly non-overlapping sorted key ranges after ingest_staging_ssts"
            );
        }

        // Every key must resolve cleanly via binary search with deterministic newest-chunk precedence.
        for i in 0u32..=120 {
            let k = format!("k{i:03}").into_bytes();
            let expected = if i >= 40 {
                format!("b-{i}").into_bytes()
            } else if i >= 20 {
                format!("a-{i}").into_bytes()
            } else {
                format!("seed-{i}").into_bytes()
            };
            assert_eq!(
                store.try_get(&k).unwrap(),
                Some(expected),
                "lookup mismatch for key k{i:03}"
            );
        }

        // Also test `replace_all_from_staging_ssts` with overlapping staging SSTs.
        let r1 = store
            .write_verified_sync_chunk_to_staging_sst(
                10,
                vec![
                    (b"aa".to_vec(), b"old-aa".to_vec()),
                    (b"zz".to_vec(), b"old-zz".to_vec()),
                ],
            )
            .unwrap()
            .unwrap();
        let r2 = store
            .write_verified_sync_chunk_to_staging_sst(
                11,
                vec![
                    (b"cc".to_vec(), b"new-cc".to_vec()),
                    (b"dd".to_vec(), b"new-dd".to_vec()),
                ],
            )
            .unwrap()
            .unwrap();
        store
            .replace_all_from_staging_ssts(&[r1.path, r2.path])
            .unwrap();
        {
            let guard = store.inner.read().unwrap();
            assert!(sorted_levels_strictly_non_overlapping(
                guard.sstables.iter()
            ));
        }
        // Previously, L3 overlap `[aa, zz]` + `[cc, dd]` caused binary search for `"zz"` to only
        // probe `[cc, dd]` and return `None`!
        assert_eq!(store.try_get(b"aa").unwrap(), Some(b"old-aa".to_vec()));
        assert_eq!(store.try_get(b"cc").unwrap(), Some(b"new-cc".to_vec()));
        assert_eq!(store.try_get(b"dd").unwrap(), Some(b"new-dd".to_vec()));
        assert_eq!(store.try_get(b"zz").unwrap(), Some(b"old-zz".to_vec()));
        assert_eq!(store.try_get(b"k000").unwrap(), None);
    }

    #[test]
    fn corrupted_sst_files_fail_closed_without_panicking() {
        let dir = TempDir::new("corrupt_sst_no_panic");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 8,
            sync_on_write: false,
        };
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();
        for i in 0..32u32 {
            store
                .try_put(
                    format!("key-{i:03}").into_bytes(),
                    format!("val-{i:03}").into_bytes(),
                )
                .unwrap();
        }
        store.flush().unwrap();
        let sst_file = sst_path(dir.path(), 1);
        let original = fs::read(&sst_file).unwrap();
        assert_eq!(&original[original.len() - 8..], &KV_SST_V2_MAGIC);

        // 1. Corrupt data bytes after open -> `try_get` fails closed with `Err`, zero panic!
        let mut corrupt_data = original.clone();
        corrupt_data[0] = 0xFF; // invalid KV record kind + checksum mismatch inside first data block
        fs::write(&sst_file, &corrupt_data).unwrap();
        let lookup_res = store.try_get(b"key-000");
        assert!(
            lookup_res.is_err(),
            "corrupted SSTable data block must return Err, not panic"
        );
        drop(store);

        // 2. Fast reopen succeeds without scanning data blocks, while reading the corrupted block
        //    AND explicit full-file `verify_all_sst_checksums()` both fail closed (`S3-09`).
        {
            let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
            assert_eq!(
                reopened.try_get(b"key-000").unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                reopened.verify_all_sst_checksums().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }

        // 3. Corrupt trailer magic -> fails closed.
        let mut bad_magic = original.clone();
        let last = bad_magic.len() - 1;
        bad_magic[last] ^= 0xFF;
        fs::write(&sst_file, &bad_magic).unwrap();
        assert!(DiskStateStore::open(dir.path(), cfg).is_err());

        // 4. Truncated SSTable shorter than trailer -> fails closed.
        fs::write(&sst_file, &original[..16]).unwrap();
        assert!(DiskStateStore::open(dir.path(), cfg).is_err());

        // 5. Corrupt staging SSTable passed to `ingest_staging_ssts` -> fails closed cleanly.
        fs::write(&sst_file, &original).unwrap();
        let healthy = DiskStateStore::open(dir.path(), cfg).unwrap();
        let bad_staged = dir.path().join("staging-sst-999.dat");
        fs::write(&bad_staged, &bad_magic).unwrap();
        assert!(healthy.ingest_staging_ssts(&[bad_staged]).is_err());
        assert_eq!(
            healthy.try_get(b"key-000").unwrap(),
            Some(b"val-000".to_vec())
        );
    }

    #[test]
    fn temp_staging_disk_state_store_cleans_up_directory_on_drop_and_error() {
        let parent = TempDir::new("temp_staging_raii");
        let stage_dir = parent.path().join("sync_stage_sst");

        // 1. Early return / error unwind cleans up `sync_stage_sst/` completely on Drop!
        let simulated_err: io::Result<()> = (|| {
            let guard =
                DiskStateStore::open_staging_temp(&stage_dir, DiskStateStoreConfig::default())?;
            let store = guard.store().unwrap();
            let info = store
                .write_verified_sync_chunk_to_staging_sst(
                    1,
                    vec![(b"acct:a".to_vec(), b"v1".to_vec())],
                )?
                .unwrap();
            assert!(info.path.exists());
            assert!(stage_dir.exists());
            Err(io::Error::other("simulated sync abort"))
        })();
        assert!(simulated_err.is_err());
        assert!(
            !stage_dir.exists(),
            "TempStagingDiskStateStore must remove sync_stage_sst/ on drop/error"
        );

        // 2. Explicit `close_and_remove()` cleans up cleanly too.
        let guard2 =
            TempStagingDiskStateStore::open(&stage_dir, DiskStateStoreConfig::default()).unwrap();
        assert!(stage_dir.exists());
        guard2.close_and_remove().unwrap();
        assert!(!stage_dir.exists());
    }

    #[test]
    fn ingest_staging_ssts_preserves_l1_tombstone_when_deeper_staged_l2_exists_rb1_med_04() {
        let dir = TempDir::new("rb1_med_04_deeper_staged");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 16,
            sync_on_write: false,
        };
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();

        let write_sst = |path: &Path, level: u8, entries: Vec<(Vec<u8>, Option<Vec<u8>>)>| {
            let mut it = entries.into_iter();
            SstTable::write_v2_streaming(
                path,
                level,
                LeveledCompactionConfig::default(),
                None,
                || Ok(it.next()),
            )
            .unwrap()
            .unwrap();
        };

        // Create an existing L1 SSTable covering ["k1" .. "k9"] so an overlapping staged L1
        // SSTable triggers an L1 merge inside `ingest_staging_ssts`.
        let seed_l1 = dir.path().join("seed-l1.sst");
        write_sst(
            &seed_l1,
            1,
            vec![
                (b"k1".to_vec(), Some(b"old-l1".to_vec())),
                (b"k9".to_vec(), Some(b"stay-l1".to_vec())),
            ],
        );
        store.ingest_staging_ssts(&[seed_l1]).unwrap();
        assert_eq!(store.try_get(b"k1").unwrap(), Some(b"old-l1".to_vec()));

        // Stage BOTH:
        // - an overlapping L1 SSTable deleting `"k5"` (tombstone) and updating `"k1"`, AND
        // - a deeper L2 SSTable containing an older live value `"resurrected-l2"` for `"k5"`.
        // `has_deeper` MUST account for the staged L2 table so the L1 tombstone is NOT dropped!
        let staged_l1 = dir.path().join("staged-l1.sst");
        write_sst(
            &staged_l1,
            1,
            vec![
                (b"k1".to_vec(), Some(b"new-l1".to_vec())),
                (b"k5".to_vec(), None),
            ],
        );
        let staged_l2 = dir.path().join("staged-l2.sst");
        write_sst(
            &staged_l2,
            2,
            vec![
                (b"k4".to_vec(), Some(b"live-l2".to_vec())),
                (b"k5".to_vec(), Some(b"resurrected-l2".to_vec())),
            ],
        );

        store.ingest_staging_ssts(&[staged_l1, staged_l2]).unwrap();
        assert_eq!(store.try_get(b"k1").unwrap(), Some(b"new-l1".to_vec()));
        assert_eq!(store.try_get(b"k4").unwrap(), Some(b"live-l2".to_vec()));
        assert_eq!(store.try_get(b"k9").unwrap(), Some(b"stay-l1".to_vec()));
        assert_eq!(
            store.try_get(b"k5").unwrap(),
            None,
            "L1 tombstone MUST be retained over deeper staged L2 table to prevent key resurrection"
        );
    }

    /// Regression (`S3-09`): verifies 7-level LSM compaction thresholds (`L1..=L6` up to `6.4 TiB`)
    /// and level-scaled target SSTable file sizes (`64 MiB -> 128 MiB -> 256 MiB -> 512 MiB`) plus
    /// actual multi-level promotion past `L3` into `L4..=L6` with full key fidelity.
    #[test]
    fn seven_level_lsm_budgets_target_sizes_and_deep_compaction_s3_09() {
        assert_eq!(MAX_LSM_LEVELS, 7);
        let default_leveled = LeveledCompactionConfig::default();
        assert_eq!(default_leveled.level_budget_bytes(0), 0);
        assert_eq!(default_leveled.level_budget_bytes(1), 64 * 1024 * 1024);
        assert_eq!(default_leveled.level_budget_bytes(2), 640 * 1024 * 1024);
        assert_eq!(default_leveled.level_budget_bytes(3), 6_400 * 1024 * 1024);
        assert_eq!(default_leveled.level_budget_bytes(4), 64_000 * 1024 * 1024);
        assert_eq!(default_leveled.level_budget_bytes(5), 640_000 * 1024 * 1024);
        assert_eq!(
            default_leveled.level_budget_bytes(6),
            6_400_000 * 1024 * 1024
        );
        assert_eq!(
            default_leveled.target_sst_file_bytes_for_level(1),
            64 * 1024 * 1024
        );
        assert_eq!(
            default_leveled.target_sst_file_bytes_for_level(2),
            64 * 1024 * 1024
        );
        assert_eq!(
            default_leveled.target_sst_file_bytes_for_level(3),
            128 * 1024 * 1024
        );
        assert_eq!(
            default_leveled.target_sst_file_bytes_for_level(4),
            256 * 1024 * 1024
        );
        assert_eq!(
            default_leveled.target_sst_file_bytes_for_level(5),
            512 * 1024 * 1024
        );
        assert_eq!(
            default_leveled.target_sst_file_bytes_for_level(6),
            512 * 1024 * 1024
        );

        // Drive live writes through tight budgets so compaction promotes past L3 into L4+.
        let dir = TempDir::new("s3_09_seven_levels");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 8 * 1024,
            max_sstables: 2,
            sync_on_write: false,
        };
        let leveled = LeveledCompactionConfig {
            target_data_block_bytes: 2 * 1024,
            target_index_partition_bytes: 4 * 1024,
            l1_max_bytes: 16 * 1024,
            level_size_multiplier: 2,
            max_sst_file_bytes: 16 * 1024,
        };
        let store = DiskStateStore::open_with_compaction_config(dir.path(), cfg, leveled).unwrap();
        for i in 0..2_000u32 {
            let k = format!("deep-{i:06}").into_bytes();
            let v = vec![(i % 239) as u8; 160];
            store.try_put(k, v).unwrap();
        }
        store.flush().unwrap();
        while store.compact_leveled().unwrap() > 0 {}

        let ls = store.level_stats().unwrap();
        let deep_tables: usize = ls.levels[4..].iter().map(|l| l.sstable_count).sum();
        assert!(
            deep_tables > 0,
            "expected SSTables promoted into L4..=L6 under 7-level LSM, got {ls:?}"
        );
        assert_eq!(
            store.verify_all_sst_checksums().unwrap(),
            store.stats().unwrap().sstable_count
        );
        for probe in [0u32, 333, 999, 1_500, 1_999] {
            let k = format!("deep-{probe:06}").into_bytes();
            assert_eq!(
                store.try_get(&k).unwrap(),
                Some(vec![(probe % 239) as u8; 160])
            );
        }
    }

    /// Regression (`S3-09`): verifies bounded open-file LRU cache (`open_files <= max_open_files`
    /// even with `12` distinct SSTables and `max_open_files = 3`), clean FD eviction + reopen
    /// parity, and global byte-budgeted partition LRU cache (`partition_cache_bytes <= cap`).
    #[test]
    fn bounded_fd_lru_and_global_partition_byte_budget_s3_09() {
        let dir = TempDir::new("s3_09_bounded_caches");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 64 * 1024 * 1024,
            max_sstables: 64,
            sync_on_write: false,
        };
        let leveled = LeveledCompactionConfig {
            target_data_block_bytes: 1024,
            target_index_partition_bytes: 1024,
            l1_max_bytes: 64 * 1024 * 1024,
            level_size_multiplier: 10,
            max_sst_file_bytes: 64 * 1024 * 1024,
        };
        let cache_cfg = DiskStateStoreCacheConfig {
            max_open_files: 3,
            partition_cache_bytes: 3 * 1024,
        };
        let store =
            DiskStateStore::open_with_cache_config(dir.path(), cfg, leveled, cache_cfg).unwrap();

        // Create 12 distinct L0 SSTables (4x the `max_open_files = 3` cap), each with multiple
        // data blocks and partitions.
        for sst_idx in 0..12u32 {
            for k_idx in 0..80u32 {
                let k = format!("s{sst_idx:02}-k{k_idx:03}").into_bytes();
                let v = vec![(sst_idx.wrapping_add(k_idx) % 251) as u8; 96];
                store.try_put(k, v).unwrap();
            }
            store.flush().unwrap();
        }
        assert_eq!(store.stats().unwrap().sstable_count, 12);
        // Fast open/flush leaves ZERO open SST FDs until read!
        assert_eq!(store.cache_stats().unwrap().open_files, 0);

        // Read keys across all 12 SSTables in two full passes to force FD and partition evictions
        // followed by clean reopens.
        for _pass in 0..2 {
            for sst_idx in 0..12u32 {
                for k_idx in [0u32, 39, 79] {
                    let k = format!("s{sst_idx:02}-k{k_idx:03}").into_bytes();
                    let expected = vec![(sst_idx.wrapping_add(k_idx) % 251) as u8; 96];
                    assert_eq!(store.try_get(&k).unwrap(), Some(expected));
                    let cs = store.cache_stats().unwrap();
                    assert!(
                        cs.open_files <= cache_cfg.max_open_files,
                        "open FD count {} exceeded cap {}",
                        cs.open_files,
                        cache_cfg.max_open_files
                    );
                    assert!(
                        cs.partition_cache_bytes <= cache_cfg.partition_cache_bytes,
                        "partition cache bytes {} exceeded hard cap {}",
                        cs.partition_cache_bytes,
                        cache_cfg.partition_cache_bytes
                    );
                }
            }
        }
        let cs = store.cache_stats().unwrap();
        assert!(
            cs.file_evictions >= 9,
            "expected FD cache evictions across 12 SSTs with cap 3, got {cs:?}"
        );
        assert!(
            cs.file_reopens >= 12,
            "expected clean FD reopens across 12 SSTs, got {cs:?}"
        );
        assert!(
            cs.partition_cache_evictions > 0,
            "expected byte-budgeted partition cache evictions, got {cs:?}"
        );

        // Reopen store cleanly with same tight cache limits and verify zero open FDs on startup
        // plus exact values on read.
        drop(store);
        let reopened =
            DiskStateStore::open_with_cache_config(dir.path(), cfg, leveled, cache_cfg).unwrap();
        assert_eq!(reopened.cache_stats().unwrap().open_files, 0);
        for sst_idx in 0..12u32 {
            let k = format!("s{sst_idx:02}-k040").into_bytes();
            let expected = vec![(sst_idx.wrapping_add(40) % 251) as u8; 96];
            assert_eq!(reopened.try_get(&k).unwrap(), Some(expected));
        }
        assert!(reopened.cache_stats().unwrap().open_files <= cache_cfg.max_open_files);
    }

    /// Regression (`S3-09`): flipping ANY single value byte inside a data block (even when record
    /// framing stays syntactically valid!) or flipping a Bloom filter / leaf-index / footer byte
    /// MUST fail closed with `InvalidData` via per-block/per-partition/footer SHA3-256 checksums,
    /// AND `verify_all_sst_checksums()` catches corruption even without reading that key.
    #[test]
    fn per_block_and_per_partition_checksums_reject_silent_value_bit_flip_s3_09() {
        let dir = TempDir::new("s3_09_read_integrity");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 8,
            sync_on_write: false,
        };
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();
        let target_val = b"SILENT_BIT_FLIP_VALUE_PAYLOAD_0001".to_vec();
        for i in 0..40u32 {
            let k = format!("row-{i:03}").into_bytes();
            let v = if i == 17 {
                target_val.clone()
            } else {
                format!("other-val-{i:03}").into_bytes()
            };
            store.try_put(k, v).unwrap();
        }
        store.flush().unwrap();
        assert_eq!(store.verify_all_sst_checksums().unwrap(), 1);
        drop(store);

        let sst_file = sst_path(dir.path(), 1);
        let original = fs::read(&sst_file).unwrap();
        // Locate `target_val` bytes inside the data block and flip 1 bit inside the payload
        // (leaving KV record framing 100% syntactically decodable!).
        let val_pos = original
            .windows(target_val.len())
            .position(|w| w == target_val.as_slice())
            .expect("target value present in SSTable data block");
        let mut bit_flipped_val = original.clone();
        bit_flipped_val[val_pos + 5] ^= 0x01;
        fs::write(&sst_file, &bit_flipped_val).unwrap();

        {
            let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
            let err = reopened.try_get(b"row-017").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.to_string().contains("checksum"),
                "expected per-block checksum error, got: {err}"
            );
            assert_eq!(
                reopened.verify_all_sst_checksums().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }

        // Now flip a byte inside partition 0's Bloom filter (while leaving footer/top-index intact):
        // fast `open()` succeeds, and reading ANY key in partition 0 fails closed on Bloom checksum!
        let trailer = KvSstV2Trailer::decode(
            &original[original.len() - KV_SST_V2_TRAILER_BYTES..],
            original.len() as u64,
        )
        .unwrap();
        let top_bytes =
            &original[trailer.top_index_offset as usize..trailer.footer_offset as usize];
        let top = decode_v2_top_index(
            top_bytes,
            trailer.top_index_offset,
            trailer.partition_count,
            true,
        )
        .unwrap();
        let mut bad_bloom = original.clone();
        bad_bloom[top[0].bloom_offset as usize] ^= 0x01;
        fs::write(&sst_file, &bad_bloom).unwrap();
        {
            let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
            let err = reopened.try_get(b"row-017").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.to_string().contains("Bloom"),
                "expected Bloom checksum error, got: {err}"
            );
        }

        // Now flip a byte inside partition 0's leaf index: fails closed on leaf index checksum!
        let mut bad_leaf = original.clone();
        bad_leaf[top[0].leaf_index_offset as usize] ^= 0x01;
        fs::write(&sst_file, &bad_leaf).unwrap();
        {
            let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
            let err = reopened.try_get(b"row-017").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.to_string().contains("leaf index"),
                "expected leaf index checksum error, got: {err}"
            );
        }

        // Now flip a byte inside the top-level index: fast `open()` rejects IMMEDIATELY via meta_checksum!
        let mut bad_top = original;
        bad_top[trailer.top_index_offset as usize] ^= 0x01;
        fs::write(&sst_file, &bad_top).unwrap();
        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// Regression (`S3-DIFF-REDTEAM` P2 #5): corrupt V2 and V1 SSTables claiming an oversized
    /// single data block length (e.g. `> MAX_V2_DATA_BLOCK_BYTES` / `> MAX_V1_SSTABLE_BLOCK_BYTES`
    /// up to `512 MiB`) MUST fail closed with `InvalidData` without panicking or allocating huge
    /// buffers.
    #[test]
    fn corrupt_sstable_oversized_block_fails_closed_without_oom() {
        // 1. V2 leaf index claiming a 512 MiB single data block inside a 512 MiB file fails in
        //    `decode_v2_leaf_index` BEFORE any allocation happens.
        let oversized_v2_len = u32::try_from(MAX_V2_DATA_BLOCK_BYTES + 1).unwrap();
        let bad_handle = SstV2BlockHandle {
            first_key: b"k0".to_vec(),
            offset: 0,
            len: oversized_v2_len,
            checksum: [0u8; 8],
        };
        let mut leaf_bytes = Vec::new();
        encode_v2_leaf_index(&[bad_handle], true, &mut leaf_bytes).unwrap();
        let err = decode_v2_leaf_index(&leaf_bytes, MAX_SCALED_SST_FILE_BYTES, true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Direct `read_v2_block_raw` also enforces `MAX_V2_DATA_BLOCK_BYTES` independently.
        let open_files = Mutex::new(OpenFileLru::new(4));
        let partition_cache = Mutex::new(GlobalPartitionLru::new(64 * 1024));
        let v2_meta = SstV2Meta {
            top_index: Vec::new(),
            top_index_bytes: 0,
            block_count: 1,
            target_block_bytes: SST_V2_DEFAULT_BLOCK_BYTES as u32,
            has_block_checksums: true,
        };
        let dummy_v2 = SstTable {
            id: 99,
            cache_key: 99,
            level: 0,
            path: PathBuf::from("nonexistent_oversized_v2.dat"),
            file_bytes: MAX_SCALED_SST_FILE_BYTES,
            entry_count: 1,
            min_key: b"a".to_vec(),
            max_key: b"z".to_vec(),
            full_checksum: [0u8; 32],
            meta: SstFormatMeta::V2(v2_meta),
        };
        let SstFormatMeta::V2(ref v2_ref) = dummy_v2.meta else {
            unreachable!();
        };
        let mut out_buf = Vec::new();
        let err = dummy_v2
            .read_v2_block_raw(
                v2_ref,
                0,
                u32::try_from(MAX_SCALED_SST_FILE_BYTES).unwrap(),
                [0u8; 8],
                &open_files,
                &mut out_buf,
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            out_buf.is_empty(),
            "oversized V2 block must be rejected before allocating block_buf"
        );

        // 3. Corrupt legacy V1 SSTable whose sparse index claims a single block exceeding
        //    `MAX_V1_SSTABLE_BLOCK_BYTES` fails cleanly in BOTH `SstBlockCursor::next_entry`
        //    and `SstTable::get` without allocating!
        let mut bloom = KvBloomFilter::new(1);
        bloom.insert(b"k0");
        let dummy_v1 = SstTable {
            id: 100,
            cache_key: 100,
            level: 0,
            path: PathBuf::from("nonexistent_oversized_v1.dat"),
            file_bytes: MAX_SCALED_SST_FILE_BYTES,
            entry_count: 1,
            min_key: b"a".to_vec(),
            max_key: b"z".to_vec(),
            full_checksum: [0u8; 32],
            meta: SstFormatMeta::V1(SstV1Meta {
                index_offset: MAX_V1_SSTABLE_BLOCK_BYTES + 1024,
                index: vec![KvSparseIndexEntry {
                    key: b"k0".to_vec(),
                    offset: 0,
                }],
                bloom,
            }),
        };
        let mut cursor = SstBlockCursor::new(&dummy_v1, &open_files, &partition_cache);
        let err = cursor.next_entry().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            cursor.block_buf.is_empty(),
            "oversized V1 block must be rejected before allocating cursor.block_buf"
        );
        let bloom_skips = AtomicU64::new(0);
        let err = dummy_v1
            .get(b"k0", &open_files, &partition_cache, &bloom_skips)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// Writes a legacy un-checksummed `XCRSST02` file (`has_block_checksums == false`, no footer
    /// flags or `meta_checksum`) to exercise `HI-17`.
    fn write_legacy_unchecksummed_v2_sst(path: &Path, entries: &[(Vec<u8>, Option<Vec<u8>>)]) {
        let (tmp_file, tmp_path) = open_unique_sibling_tmp(path).unwrap();
        let mut hw = HashingSstWriter::new(tmp_file);
        let block_offset = hw.bytes_written;
        let mut block_buf = Vec::new();
        let mut bloom = KvBloomFilter::new(entries.len().max(1));
        for (k, v) in entries {
            bloom.insert(k);
            encode_kv_record(k, v.as_deref(), &mut block_buf).unwrap();
        }
        hw.write_hashed(&block_buf).unwrap();
        let blk = SstV2BlockHandle {
            first_key: entries.first().unwrap().0.clone(),
            offset: block_offset,
            len: u32::try_from(block_buf.len()).unwrap(),
            checksum: [0u8; 8],
        };
        let leaf_offset = hw.bytes_written;
        let mut leaf_bytes = Vec::new();
        encode_v2_leaf_index(&[blk], false, &mut leaf_bytes).unwrap();
        hw.write_hashed(&leaf_bytes).unwrap();

        let bloom_offset = hw.bytes_written;
        let mut bloom_bytes = Vec::new();
        bloom.encode_into(&mut bloom_bytes).unwrap();
        hw.write_hashed(&bloom_bytes).unwrap();

        let top_index_offset = hw.bytes_written;
        let min_key = &entries.first().unwrap().0;
        let max_key = &entries.last().unwrap().0;
        let mut top_bytes = Vec::new();
        top_bytes.extend_from_slice(&1u64.to_le_bytes()); // partition_count = 1
        top_bytes.extend_from_slice(&leaf_offset.to_le_bytes());
        top_bytes.extend_from_slice(&(leaf_bytes.len() as u32).to_le_bytes());
        top_bytes.extend_from_slice(&bloom_offset.to_le_bytes());
        top_bytes.extend_from_slice(&(bloom_bytes.len() as u32).to_le_bytes());
        top_bytes.extend_from_slice(&(min_key.len() as u32).to_le_bytes());
        top_bytes.extend_from_slice(min_key);
        top_bytes.extend_from_slice(&(max_key.len() as u32).to_le_bytes());
        top_bytes.extend_from_slice(max_key);
        hw.write_hashed(&top_bytes).unwrap();

        let footer_offset = hw.bytes_written;
        let mut footer = Vec::new();
        footer.extend_from_slice(&(min_key.len() as u32).to_le_bytes());
        footer.extend_from_slice(min_key);
        footer.extend_from_slice(&(max_key.len() as u32).to_le_bytes());
        footer.extend_from_slice(max_key);
        footer.push(0u8); // level 0
        footer.extend_from_slice(&(SST_V2_DEFAULT_BLOCK_BYTES as u32).to_le_bytes());
        // No flags / no meta_checksum => legacy un-checksummed V2 footer (`remaining == 0`).
        hw.write_hashed(&footer).unwrap();

        hw.write_hashed(&top_index_offset.to_le_bytes()).unwrap();
        hw.write_hashed(&footer_offset.to_le_bytes()).unwrap();
        hw.write_hashed(&(entries.len() as u64).to_le_bytes())
            .unwrap();
        hw.write_hashed(&1u64.to_le_bytes()).unwrap(); // block_count = 1
        hw.write_hashed(&1u64.to_le_bytes()).unwrap(); // partition_count = 1
        hw.finish_with_magic(&KV_SST_V2_MAGIC).unwrap();
        rename_durably(&tmp_path, path).unwrap();
    }

    /// Regression (`HI-17`): flipping 1 byte inside either a legacy `XCRSST01` OR an
    /// un-checksummed `XCRSST02` SSTable MUST be rejected immediately by `SstTable::open_fast`
    /// with `io::ErrorKind::InvalidData`.
    #[test]
    fn open_fast_rejects_corrupted_legacy_v1_and_unchecksummed_v2_sstables_hi17() {
        let dir = TempDir::new("hi17_open_fast_verify");
        let entries = vec![
            (b"acct:0001".to_vec(), Some(b"payload-alpha-12345".to_vec())),
            (b"acct:0002".to_vec(), Some(b"payload-beta-67890".to_vec())),
        ];

        // 1. Legacy `XCRSST01`: intact file opens cleanly, 1-byte flip in payload fails closed!
        let v1_path = dir.path().join("sst-00000001.dat");
        write_legacy_v1_sst(&v1_path, &entries);
        assert!(SstTable::open_fast(v1_path.clone(), 1).is_ok());
        let mut v1_bytes = fs::read(&v1_path).unwrap();
        let needle = b"payload-alpha-12345";
        let pos = v1_bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("v1 payload bytes present");
        v1_bytes[pos + 4] ^= 0x01;
        fs::write(&v1_path, &v1_bytes).unwrap();
        let err_v1 = SstTable::open_fast(v1_path, 1).err().unwrap();
        assert_eq!(err_v1.kind(), io::ErrorKind::InvalidData);

        // 2. Un-checksummed legacy `XCRSST02` (`has_block_checksums == false`): intact opens
        //    cleanly, 1-byte flip in payload fails closed in `open_fast`!
        let v2_path = dir.path().join("sst-00000002.dat");
        write_legacy_unchecksummed_v2_sst(&v2_path, &entries);
        let opened_v2 = SstTable::open_fast(v2_path.clone(), 2).unwrap();
        assert!(matches!(
            opened_v2.meta,
            SstFormatMeta::V2(ref m) if !m.has_block_checksums
        ));
        drop(opened_v2);

        let mut v2_bytes = fs::read(&v2_path).unwrap();
        let pos2 = v2_bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("v2 payload bytes present");
        v2_bytes[pos2 + 4] ^= 0x01;
        fs::write(&v2_path, &v2_bytes).unwrap();
        let err_v2 = SstTable::open_fast(v2_path, 2).err().unwrap();
        assert_eq!(err_v2.kind(), io::ErrorKind::InvalidData);
    }

    /// Regression (`LO-06`): `replace_all_from_staging_ssts` restores `renamed_pairs` back to
    /// their original staging paths when manifest commit fails, and `create_fresh_wal` refuses
    /// non-regular paths without truncating them.
    #[test]
    fn lo06_replace_all_restores_staged_ssts_on_manifest_error_and_create_fresh_wal_checks_type() {
        let dir = TempDir::new("lo06_restore_staging");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 4096,
            max_sstables: 4,
            sync_on_write: false,
        };
        let store = DiskStateStore::open(dir.path(), cfg).unwrap();
        store.try_put(b"k0".to_vec(), b"old-val".to_vec()).unwrap();

        let staged = store
            .write_verified_sync_chunk_to_staging_sst(
                42,
                vec![(b"k1".to_vec(), b"new-staged-val".to_vec())],
            )
            .unwrap()
            .expect("staged SST written");
        assert!(staged.path.exists());
        let expected_staged_bytes = fs::read(&staged.path).unwrap();

        // Replace `MANIFEST` with a non-empty directory so `write_manifest_atomic` fails on every OS!
        let mpath = manifest_path(dir.path());
        fs::remove_file(&mpath).unwrap();
        fs::create_dir(&mpath).unwrap();
        fs::write(mpath.join("blocker"), b"prevent-overwrite").unwrap();

        let err = store
            .replace_all_from_staging_ssts(std::slice::from_ref(&staged.path))
            .expect_err("manifest overwrite over directory must fail");
        assert_ne!(err.kind(), io::ErrorKind::NotFound);

        // `LO-06`: Original staged SST file MUST have been restored intact (not deleted!).
        assert!(
            staged.path.exists(),
            "LO-06: staging SST must be restored on manifest failure"
        );
        assert_eq!(fs::read(&staged.path).unwrap(), expected_staged_bytes);
        // Live store state remains untouched.
        assert_eq!(store.try_get(b"k0").unwrap(), Some(b"old-val".to_vec()));

        // `LO-06`: `create_fresh_wal` rejects non-regular directory path cleanly.
        let dir_as_wal = dir.path().join("not_a_regular_wal");
        fs::create_dir(&dir_as_wal).unwrap();
        assert_eq!(
            create_fresh_wal(&dir_as_wal).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// Regression (`DA-C1-2`): `DiskStateStore::open_and_replay_wal` cleanly truncates zero-filled
    /// pre-allocated EOF pages (`[0u8; 4096]`) and partial torn frames `> 36 B` at EOF, while
    /// failing closed on mid-log corruption whenever any valid frame follows.
    #[test]
    fn da_c1_2_wal_recovers_zero_page_and_torn_tail_over_36b_and_rejects_mid_log_corruption() {
        let dir = TempDir::new("da_c1_2_zero_page_wal");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 1024 * 1024,
            max_sstables: 4,
            sync_on_write: false,
        };
        {
            let store = DiskStateStore::open(dir.path(), cfg).unwrap();
            store.try_put(b"k1".to_vec(), b"v1".to_vec()).unwrap();
            store.try_put(b"k2".to_vec(), b"v2".to_vec()).unwrap();
        }
        let wal = wal_path(dir.path(), 1);
        let clean_bytes = fs::read(&wal).unwrap();

        // 1. Append a pre-allocated `[0u8; 4096]` zero page (> 36 B!) at EOF -> MUST recover cleanly!
        let mut with_zeros = clean_bytes.clone();
        with_zeros.extend_from_slice(&[0u8; 4096]);
        fs::write(&wal, &with_zeros).unwrap();
        {
            let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
            assert_eq!(reopened.try_get(b"k1").unwrap(), Some(b"v1".to_vec()));
            assert_eq!(reopened.try_get(b"k2").unwrap(), Some(b"v2".to_vec()));
        }
        assert_eq!(fs::read(&wal).unwrap(), clean_bytes);

        // 2. Append a partial torn frame > 36 B where the first 4 bytes decode as a small
        //    `payload_len` (12 B) followed by 128 torn bytes so `frame_end < file_len` -> MUST
        //    check `has_valid_frame_after` and cleanly truncate the uncommitted EOF tail!
        let mut with_torn_gt36 = clean_bytes.clone();
        with_torn_gt36.extend_from_slice(&12u32.to_le_bytes());
        with_torn_gt36.extend_from_slice(&[0xAB; 128]);
        fs::write(&wal, &with_torn_gt36).unwrap();
        {
            let reopened = DiskStateStore::open(dir.path(), cfg).unwrap();
            assert_eq!(reopened.try_get(b"k1").unwrap(), Some(b"v1".to_vec()));
            assert_eq!(reopened.try_get(b"k2").unwrap(), Some(b"v2".to_vec()));
        }
        assert_eq!(fs::read(&wal).unwrap(), clean_bytes);

        // 3. Mid-log corruption: flip a checksum byte in frame #1 while frame #2 remains intact
        //    after it -> MUST fail closed and leave the file untouched!
        let mut mid_corrupt = clean_bytes.clone();
        mid_corrupt[KV_WAL_MAGIC.len() + 6] ^= 0xFF;
        fs::write(&wal, &mid_corrupt).unwrap();
        let err = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&wal).unwrap(), mid_corrupt);

        // 4. Mid-log zero page followed by a valid frame #2 -> MUST fail closed!
        let frame1_len = u32::from_le_bytes([
            clean_bytes[KV_WAL_MAGIC.len()],
            clean_bytes[KV_WAL_MAGIC.len() + 1],
            clean_bytes[KV_WAL_MAGIC.len() + 2],
            clean_bytes[KV_WAL_MAGIC.len() + 3],
        ]) as usize;
        let frame2_start = KV_WAL_MAGIC.len() + KV_WAL_FRAME_HEADER_BYTES + frame1_len;
        let mut zero_between = clean_bytes[..frame2_start].to_vec();
        zero_between.extend_from_slice(&[0u8; 4096]);
        zero_between.extend_from_slice(&clean_bytes[frame2_start..]);
        fs::write(&wal, &zero_between).unwrap();
        let err2 = DiskStateStore::open(dir.path(), cfg).err().unwrap();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&wal).unwrap(), zero_between);
    }

    #[cfg(windows)]
    #[test]
    fn da_c1_5_disk_state_store_refuses_windows_ntfs_junction() {
        let dir = TempDir::new("da_c1_5_win_junction");
        let real_store = dir.path().join("real_store");
        let junction = dir.path().join("junction_store");
        let cfg = DiskStateStoreConfig {
            memtable_flush_bytes: 4096,
            max_sstables: 4,
            sync_on_write: false,
        };
        {
            let store = DiskStateStore::open(&real_store, cfg).unwrap();
            store.try_put(b"a".to_vec(), b"b".to_vec()).unwrap();
        }
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &real_store.to_string_lossy(),
            ])
            .status()
            .expect("invoke cmd /C mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");

        let err = DiskStateStore::open(&junction, cfg).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let staging_err = TempStagingDiskStateStore::open(&junction, cfg)
            .err()
            .unwrap();
        assert_eq!(staging_err.kind(), io::ErrorKind::InvalidInput);

        let _ = fs::remove_dir(&junction);
    }
}
