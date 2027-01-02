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

//! Crash-safe, owner-only, rolling-segment append log (`[S5-E7]`, `[S5-C3]`).
//!
//! Eliminates both the `16 MiB` monolithic file ceiling (`DEFAULT_MAX_OWNER_ONLY_FILE_BYTES`) and
//! `O(N^2)` full-file AEAD rewrite amplification for long-lived wallet and merchant logs
//! (`ReceiptBook`, `.poolcache`, `.history`, handle pin logs, etc.):
//!
//! - Stores rolling owner-only segment files (`<base>.seg.000000`, `<base>.seg.000001`, ...),
//!   each capped at [`DEFAULT_MAX_SEGMENT_BYTES`] (`4 MiB`, strictly `< 16 MiB`).
//! - Performs **`O(1)` authenticated append** under an OS file lock (`<base>.seg.lock`) with zero
//!   full-file rewrites and zero `16 MiB` total-store cap.
//! - Supports optional per-record ChaCha20-Poly1305 AEAD encryption bound to
//!   `(store_domain, segment_id, record_seq)`, preventing cross-store, cross-segment, and
//!   reordering attacks while refusing wrong/duress keys before touching any bytes on disk.
//! - Recovers automatically from torn trailing writes on the active segment without losing prior
//!   committed records.
//! - Supports forward streaming iteration ([`SegmentedOwnerOnlyStore::iter_records`]), reverse
//!   recent-N reading ([`SegmentedOwnerOnlyStore::read_tail`]), reverse lookup
//!   ([`SegmentedOwnerOnlyStore::find_last`]), and crash-safe non-overlapping generation-manifest
//!   compaction ([`SegmentedOwnerOnlyStore::compact_with_filter`]).
//! - Delegates 100% of `XCRSEG01` / `XCRSIX01` binary framing, AEAD AAD/nonce checks, and index
//!   serialization to `xcr_crypto::custody_codecs::sidecars`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_crypto::custody_codecs::sidecars::{
    self as proto_sidecars, RECORD_FRAME_V2, SEGMENT_FRAME_OVERHEAD, SEGMENT_FRAME_V2_OVERHEAD,
    SEGMENT_HEADER_LEN, SegmentHeaderRecord, SegmentIndexRecord, SegmentMetaRecord,
};
use xcr_crypto::{domain_hash, os_random_32};

pub use xcr_crypto::custody_codecs::sidecars::{
    DEFAULT_SEGMENTED_STORE_DOMAIN, SEGMENT_HEADER_MAGIC, SEGMENT_INDEX_MAGIC,
};

use crate::owner_only::{
    create_owner_only_dir, is_owner_only, open_or_create_lock_file, open_private_file_ro,
    open_private_file_rw, read_owner_only_file_capped, write_owner_only_file,
};
use crate::wipe::wipe_bytes;
use crate::zeroizing_seed::ZeroizingSeed;

/// Default per-segment byte cap (`4 MiB`), keeping every individual segment file well below
/// [`crate::DEFAULT_MAX_OWNER_ONLY_FILE_BYTES`] (`16 MiB`).
pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 4 * 1024 * 1024;

/// Minimum configurable per-segment byte cap (`4 KiB`).
pub const MIN_SEGMENT_BYTES: usize = 4 * 1024;

/// Hard per-segment byte cap (`15 MiB`, always strictly under `16 MiB`).
pub const HARD_MAX_SEGMENT_BYTES: usize = 15 * 1024 * 1024;

const MAX_INDEX_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Per-path in-process mutex registry so concurrent threads in one process serialize cleanly
/// before acquiring the OS kernel file lock on `<base>.seg.lock`.
static PROCESS_STORE_LOCKS: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());

fn process_mutex_for(base_path: &Path) -> Arc<Mutex<()>> {
    let key = base_path.to_path_buf();
    let mut map = PROCESS_STORE_LOCKS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    Arc::clone(map.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
}

/// Holds both the per-path in-process mutex and the cross-process OS kernel exclusive file lock.
struct LockedScope<'a> {
    _proc_guard: std::sync::MutexGuard<'a, ()>,
    file: File,
}

impl Drop for LockedScope<'_> {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn lock_path_for(base_path: &Path) -> PathBuf {
    let mut name = base_path.as_os_str().to_owned();
    name.push(".seg.lock");
    PathBuf::from(name)
}

fn index_path_for(base_path: &Path) -> PathBuf {
    let mut name = base_path.as_os_str().to_owned();
    name.push(".seg.idx");
    PathBuf::from(name)
}

fn segment_path_for(base_path: &Path, segment_id: u64) -> PathBuf {
    let mut name = base_path.as_os_str().to_owned();
    name.push(format!(".seg.{segment_id:06}"));
    PathBuf::from(name)
}

fn parent_dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn is_shared_or_root_dir(dir: &Path) -> bool {
    if dir == Path::new(".") || dir == Path::new("..") || dir.parent().is_none() {
        return true;
    }
    if dir == std::env::temp_dir() {
        return true;
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Some(val) = std::env::var_os(var)
            && Path::new(&val) == dir
        {
            return true;
        }
    }
    false
}

/// One authenticated record stored inside a [`SegmentedOwnerOnlyStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentedRecord {
    /// Strictly increasing monotonic record sequence number (`0, 1, 2, ...`).
    pub seq: u64,
    /// Rolling segment file id holding this record.
    pub segment_id: u64,
    /// Authenticated (and, if encrypted, decrypted) record payload bytes.
    pub payload: Vec<u8>,
}

/// Metadata summary of one rolling segment file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentMeta {
    pub segment_id: u64,
    pub first_seq: u64,
    pub record_count: u64,
    pub valid_bytes: u64,
}

/// Configuration for [`SegmentedOwnerOnlyStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentedStoreConfig {
    /// Domain separation tag bound into segment headers and per-record MAC/AEAD AAD.
    pub domain: String,
    /// Maximum byte size of each rolling segment file (`4 KiB..=15 MiB`, default `4 MiB`).
    pub max_segment_bytes: usize,
    /// If `true` (default), `sync_data()` is called on every append for crash-safe durability.
    pub sync_on_append: bool,
}

impl Default for SegmentedStoreConfig {
    fn default() -> Self {
        Self {
            domain: DEFAULT_SEGMENTED_STORE_DOMAIN.to_owned(),
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            sync_on_append: true,
        }
    }
}

impl SegmentedStoreConfig {
    /// Clamps `max_segment_bytes` into `[MIN_SEGMENT_BYTES, HARD_MAX_SEGMENT_BYTES]`.
    #[inline]
    pub fn clamped_max_segment_bytes(&self) -> usize {
        self.max_segment_bytes
            .clamp(MIN_SEGMENT_BYTES, HARD_MAX_SEGMENT_BYTES)
    }

    /// Largest single record payload that fits inside one rolling segment file.
    #[inline]
    pub fn max_record_bytes(&self) -> usize {
        self.clamped_max_segment_bytes()
            .saturating_sub(SEGMENT_HEADER_LEN + SEGMENT_FRAME_V2_OVERHEAD)
    }
}

#[derive(Clone, Debug)]
struct ParsedIndex {
    next_seq: u64,
    segments: Vec<SegmentMeta>,
}

fn encode_segment_header(
    key: Option<&ZeroizingSeed>,
    domain: &str,
    segment_id: u64,
    first_seq: u64,
) -> [u8; SEGMENT_HEADER_LEN] {
    proto_sidecars::encode_segment_header(
        key.map(ZeroizingSeed::as_bytes),
        domain,
        segment_id,
        first_seq,
    )
}

fn decode_and_verify_segment_header(
    raw: &[u8; SEGMENT_HEADER_LEN],
    expected_segment_id: u64,
    key: Option<&ZeroizingSeed>,
    domain: &str,
) -> io::Result<SegmentHeaderRecord> {
    proto_sidecars::decode_segment_header(
        raw,
        expected_segment_id,
        key.map(ZeroizingSeed::as_bytes),
        domain,
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "segment header authentication failed (wrong key, domain, id, or corrupted header)",
        )
    })
}

fn encode_frame(
    key: Option<&ZeroizingSeed>,
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let frame = if let Some(k) = key {
        let mut os_entropy = os_random_32();
        let mut nonce = proto_sidecars::derive_segment_record_nonce_v2(
            k.as_bytes(),
            domain,
            segment_id,
            record_seq,
            &os_entropy,
        );
        wipe_bytes(&mut os_entropy);
        let out = proto_sidecars::try_encode_segment_frame_v2(
            Some(k.as_bytes()),
            domain,
            segment_id,
            record_seq,
            payload,
            Some(nonce),
        );
        wipe_bytes(&mut nonce);
        out
    } else {
        proto_sidecars::try_encode_segment_frame(
            None, domain, segment_id, record_seq, payload, None,
        )
    };
    frame.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "record payload exceeds u32 length or invalid AEAD frame parameters",
        )
    })
}

#[inline]
fn frame_overhead_for_flags(flags: u8) -> usize {
    if flags == RECORD_FRAME_V2 {
        SEGMENT_FRAME_V2_OVERHEAD
    } else {
        SEGMENT_FRAME_OVERHEAD
    }
}

fn decode_and_verify_frame(
    frame_bytes: &[u8],
    key: Option<&ZeroizingSeed>,
    domain: &str,
    segment_id: u64,
    max_record_bytes: usize,
) -> Option<SegmentedRecord> {
    let rec = proto_sidecars::decode_segment_frame(
        frame_bytes,
        key.map(ZeroizingSeed::as_bytes),
        domain,
        segment_id,
        max_record_bytes,
    )?;
    Some(SegmentedRecord {
        seq: rec.seq,
        segment_id: rec.segment_id,
        payload: rec.payload,
    })
}

fn encode_index(
    key: Option<&ZeroizingSeed>,
    domain: &str,
    idx: &ParsedIndex,
) -> io::Result<Vec<u8>> {
    let wire = SegmentIndexRecord {
        next_seq: idx.next_seq,
        segments: idx
            .segments
            .iter()
            .map(|s| SegmentMetaRecord {
                segment_id: s.segment_id,
                first_seq: s.first_seq,
                record_count: s.record_count,
                valid_bytes: s.valid_bytes,
            })
            .collect(),
    };
    proto_sidecars::encode_segment_index(key.map(ZeroizingSeed::as_bytes), domain, &wire)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "segment index exceeds maximum supported segment count",
            )
        })
}

fn decode_index(raw: &[u8], key: Option<&ZeroizingSeed>, domain: &str) -> Option<ParsedIndex> {
    let wire = proto_sidecars::decode_segment_index(raw, key.map(ZeroizingSeed::as_bytes), domain)?;
    for pair in wire.segments.windows(2) {
        if pair[1].segment_id <= pair[0].segment_id {
            return None;
        }
    }
    Some(ParsedIndex {
        next_seq: wire.next_seq,
        segments: wire
            .segments
            .into_iter()
            .map(|s| SegmentMeta {
                segment_id: s.segment_id,
                first_seq: s.first_seq,
                record_count: s.record_count,
                valid_bytes: s.valid_bytes,
            })
            .collect(),
    })
}

/// Lists all existing `<base>.seg.<digits>` files in ascending `segment_id` order.
fn discover_segments(base_path: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let base_name = base_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "segmented store base path must have a valid UTF-8 file name",
            )
        })?;
    let dir = parent_dir_of(base_path);
    let prefix = format!("{base_name}.seg.");
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(&prefix) else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(seg_id) = suffix.parse::<u64>() else {
            continue;
        };
        found.push((seg_id, entry.path()));
    }
    found.sort_by_key(|(id, _)| *id);
    Ok(found)
}

/// Removes any leftover `.seg.tmp.<digits>` files from an interrupted compaction.
fn cleanup_stale_compact_temps(base_path: &Path) {
    let Some(base_name) = base_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let dir = parent_dir_of(base_path);
    let prefix = format!("{base_name}.seg.tmp.");
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let fname = entry.file_name();
        if let Some(s) = fname.to_str()
            && s.starts_with(&prefix)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Crash-safe, owner-only, rolling-segment append log (`[S5-E7]`, `[S5-C3]`).
///
/// Every rolling segment stays `<= max_segment_bytes` (default `4 MiB`, strictly under the
/// `16 MiB` monolithic secret cap), every append is `O(1)` without rewriting earlier data, and
/// every segment file enforces owner-only OS permissions (`0600` on Unix, protected NTFS owner ACL
/// on Windows).
pub struct SegmentedOwnerOnlyStore {
    base_path: PathBuf,
    config: SegmentedStoreConfig,
    aead_key: Option<ZeroizingSeed>,
}

impl std::fmt::Debug for SegmentedOwnerOnlyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentedOwnerOnlyStore")
            .field("base_path", &self.base_path)
            .field("domain", &self.config.domain)
            .field("max_segment_bytes", &self.config.max_segment_bytes)
            .field("encrypted", &self.aead_key.is_some())
            .finish()
    }
}

impl SegmentedOwnerOnlyStore {
    /// Opens (or initializes) an unencrypted authenticated segmented store at `base_path` with
    /// default `4 MiB` rolling segments.
    pub fn open(base_path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_with_config(base_path, SegmentedStoreConfig::default())
    }

    /// Opens (or initializes) an unencrypted authenticated segmented store with explicit config.
    pub fn open_with_config(
        base_path: impl Into<PathBuf>,
        config: SegmentedStoreConfig,
    ) -> io::Result<Self> {
        Self::open_internal(base_path.into(), config, None)
    }

    /// Opens (or initializes) a ChaCha20-Poly1305 AEAD-encrypted segmented store keyed by `key`
    /// and bound to `domain`.
    ///
    /// If existing segments fail header authentication under `(key, domain)` (e.g. wrong or
    /// duress key), returns `Err(InvalidData)` immediately without mutating or truncating any
    /// segment on disk.
    pub fn open_encrypted(
        base_path: impl Into<PathBuf>,
        domain: impl Into<String>,
        key: ZeroizingSeed,
        max_segment_bytes: usize,
    ) -> io::Result<Self> {
        let config = SegmentedStoreConfig {
            domain: domain.into(),
            max_segment_bytes,
            sync_on_append: true,
        };
        Self::open_internal(base_path.into(), config, Some(key))
    }

    /// Opens an encrypted segmented store with a custom [`SegmentedStoreConfig`].
    pub fn open_encrypted_with_config(
        base_path: impl Into<PathBuf>,
        config: SegmentedStoreConfig,
        key: ZeroizingSeed,
    ) -> io::Result<Self> {
        Self::open_internal(base_path.into(), config, Some(key))
    }

    fn open_internal(
        base_path: PathBuf,
        mut config: SegmentedStoreConfig,
        aead_key: Option<ZeroizingSeed>,
    ) -> io::Result<Self> {
        let _name = base_path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "segmented store base path has no file name",
            )
        })?;
        config.max_segment_bytes = config.clamped_max_segment_bytes();

        if let Some(explicit_parent) = base_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if !is_shared_or_root_dir(explicit_parent) {
                create_owner_only_dir(explicit_parent)?;
            } else if !explicit_parent.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is not a directory", explicit_parent.display()),
                ));
            }
        }

        let store = Self {
            base_path,
            config,
            aead_key,
        };
        let proc_mtx = process_mutex_for(&store.base_path);
        let _lock = store.acquire_lock(&proc_mtx)?;
        cleanup_stale_compact_temps(&store.base_path);
        // Validate existing segments (enforcing owner-only + header MAC) and recover any torn tail
        // on the active segment cleanly.
        let _ = store.recover_and_validate_locked()?;
        Ok(store)
    }

    fn acquire_lock<'a>(&self, proc_mtx: &'a Mutex<()>) -> io::Result<LockedScope<'a>> {
        let proc_guard = proc_mtx.lock().unwrap_or_else(|e| e.into_inner());
        let file = open_or_create_lock_file(&lock_path_for(&self.base_path))?;
        file.lock()?;
        Ok(LockedScope {
            _proc_guard: proc_guard,
            file,
        })
    }

    #[inline]
    pub fn base_path(&self) -> &Path {
        &self.base_path
    }

    #[inline]
    pub fn domain(&self) -> &str {
        &self.config.domain
    }

    #[inline]
    pub fn max_segment_bytes(&self) -> usize {
        self.config.max_segment_bytes
    }

    #[inline]
    pub fn max_record_bytes(&self) -> usize {
        self.config.max_record_bytes()
    }

    #[inline]
    pub fn is_encrypted(&self) -> bool {
        self.aead_key.is_some()
    }

    /// Returns all rolling segment file paths currently belonging to the committed generation of
    /// this store, ordered oldest-first.
    pub fn segment_paths(&self) -> io::Result<Vec<PathBuf>> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        Ok(self
            .resolve_live_segments_locked()?
            .into_iter()
            .map(|(_, p)| p)
            .collect())
    }

    /// Returns metadata summaries for all rolling segments.
    pub fn segment_metas(&self) -> io::Result<Vec<SegmentMeta>> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        let idx = self.load_or_rebuild_index_locked()?;
        Ok(idx.segments)
    }

    /// Total number of committed records across all segments.
    pub fn total_records(&self) -> io::Result<u64> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        let idx = self.load_or_rebuild_index_locked()?;
        Ok(idx
            .segments
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.record_count)))
    }

    /// Total byte size across all committed rolling segment files on disk.
    pub fn total_bytes(&self) -> io::Result<u64> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        let mut total = 0u64;
        for (_, path) in self.resolve_live_segments_locked()? {
            let f = open_private_file_ro(&path)?;
            total = total.saturating_add(f.metadata()?.len());
        }
        Ok(total)
    }

    /// Next sequence number that will be assigned by [`Self::append_record`].
    pub fn next_seq(&self) -> io::Result<u64> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        self.resolve_next_seq_o1_locked()
    }

    /// Explicitly scans the active segment and truncates any torn trailing bytes left by a crash,
    /// returning the number of torn bytes removed.
    pub fn recover_torn_tail(&self) -> io::Result<u64> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        self.recover_and_validate_locked()
    }

    /// `O(1)` crash-safe authenticated append of one record payload.
    ///
    /// Never rewrites previous records or earlier segments. Automatically rolls over to a new
    /// owner-only segment when the active segment would exceed [`Self::max_segment_bytes`].
    /// Returns the strictly increasing sequence number assigned to this record.
    pub fn append_record(&self, payload: &[u8]) -> io::Result<u64> {
        let seqs = self.append_batch(&[payload])?;
        Ok(seqs[0])
    }

    /// `O(k)` crash-safe authenticated batch append of `k` records under a single OS lock
    /// acquisition and batched per-segment syncs.
    pub fn append_batch(&self, payloads: &[&[u8]]) -> io::Result<Vec<u64>> {
        if payloads.is_empty() {
            return Ok(Vec::new());
        }
        let max_rec = self.max_record_bytes();
        for payload in payloads {
            if payload.len() > max_rec {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "record payload ({} bytes) exceeds maximum per-segment record size ({max_rec} bytes)",
                        payload.len()
                    ),
                ));
            }
        }

        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;

        let mut manifest = match self.load_authoritative_manifest_locked()? {
            Some(m) => m,
            None => {
                let _ = self.recover_and_validate_locked()?;
                self.load_authoritative_manifest_locked()?
                    .unwrap_or(ParsedIndex {
                        next_seq: 0,
                        segments: Vec::new(),
                    })
            }
        };

        let (mut active_seg_id, mut active_path, mut active_size, mut next_seq, mut active_file) =
            if let Some(last_meta) = manifest.segments.last().copied() {
                let last_path = segment_path_for(&self.base_path, last_meta.segment_id);
                let (size, seq, truncated) =
                    self.inspect_active_tail_o1_locked(last_meta.segment_id, &last_path)?;
                let seq = seq.max(manifest.next_seq);
                if truncated {
                    let (closed_meta, closed_next, _) =
                        self.scan_segment_full_locked(last_meta.segment_id, &last_path, false)?;
                    let seq = seq.max(closed_next);
                    if let Some(last) = manifest.segments.last_mut() {
                        *last = closed_meta;
                    }
                    let new_seg_id = self.next_fresh_segment_id_locked(&manifest, seq)?;
                    let new_path = segment_path_for(&self.base_path, new_seg_id);
                    let header = encode_segment_header(
                        self.aead_key.as_ref(),
                        &self.config.domain,
                        new_seg_id,
                        seq,
                    );
                    write_owner_only_file(&new_path, &header)?;
                    manifest.segments.push(SegmentMeta {
                        segment_id: new_seg_id,
                        first_seq: seq,
                        record_count: 0,
                        valid_bytes: SEGMENT_HEADER_LEN as u64,
                    });
                    manifest.next_seq = manifest.next_seq.max(seq);
                    self.write_manifest_durably_locked(&manifest)?;
                    let mut f = open_private_file_rw(&new_path)?;
                    f.seek(SeekFrom::Start(SEGMENT_HEADER_LEN as u64))?;
                    (new_seg_id, new_path, SEGMENT_HEADER_LEN as u64, seq, f)
                } else {
                    let mut f = open_private_file_rw(&last_path)?;
                    f.seek(SeekFrom::Start(size))?;
                    (last_meta.segment_id, last_path, size, seq, f)
                }
            } else {
                let start_seq = manifest.next_seq;
                let max_disk_id = discover_segments(&self.base_path)?
                    .iter()
                    .map(|(id, _)| *id)
                    .max();
                let seg_id = match max_disk_id {
                    None if start_seq == 0 => 0u64,
                    other => other
                        .unwrap_or(0)
                        .max(start_seq)
                        .checked_add(1)
                        .ok_or_else(|| {
                            io::Error::other("segmented store segment_id space exhausted")
                        })?,
                };
                let path = segment_path_for(&self.base_path, seg_id);
                let header = encode_segment_header(
                    self.aead_key.as_ref(),
                    &self.config.domain,
                    seg_id,
                    start_seq,
                );
                write_owner_only_file(&path, &header)?;
                manifest.segments.push(SegmentMeta {
                    segment_id: seg_id,
                    first_seq: start_seq,
                    record_count: 0,
                    valid_bytes: SEGMENT_HEADER_LEN as u64,
                });
                manifest.next_seq = start_seq;
                self.write_manifest_durably_locked(&manifest)?;
                let mut f = open_private_file_rw(&path)?;
                f.seek(SeekFrom::Start(SEGMENT_HEADER_LEN as u64))?;
                (seg_id, path, SEGMENT_HEADER_LEN as u64, start_seq, f)
            };

        let mut assigned = Vec::with_capacity(payloads.len());
        let max_seg_u64 = self.config.max_segment_bytes as u64;
        let write_frame_overhead = if self.aead_key.is_some() {
            SEGMENT_FRAME_V2_OVERHEAD
        } else {
            SEGMENT_FRAME_OVERHEAD
        };

        for payload in payloads {
            let frame_len = (write_frame_overhead + payload.len()) as u64;
            if active_size > SEGMENT_HEADER_LEN as u64
                && active_size.saturating_add(frame_len) > max_seg_u64
            {
                if self.config.sync_on_append {
                    xcr_durable_fs::sync_file_strict(&active_file)?;
                }
                drop(active_file);

                // Finalize the closed segment's metadata before publishing the rollover manifest.
                let (closed_meta, _, _) =
                    self.scan_segment_full_locked(active_seg_id, &active_path, false)?;
                if let Some(last) = manifest.segments.last_mut() {
                    *last = closed_meta;
                }

                let new_seg_id = self.next_fresh_segment_id_locked(&manifest, next_seq)?;
                let new_path = segment_path_for(&self.base_path, new_seg_id);
                let header = encode_segment_header(
                    self.aead_key.as_ref(),
                    &self.config.domain,
                    new_seg_id,
                    next_seq,
                );
                write_owner_only_file(&new_path, &header)?;

                // Atomically publish the new segment in the generation manifest BEFORE appending
                // records to it, so steady-state appends remain pure O(1) while a crash at any
                // point never orphans committed records.
                manifest.segments.push(SegmentMeta {
                    segment_id: new_seg_id,
                    first_seq: next_seq,
                    record_count: 0,
                    valid_bytes: SEGMENT_HEADER_LEN as u64,
                });
                manifest.next_seq = manifest.next_seq.max(next_seq);
                self.write_manifest_durably_locked(&manifest)?;

                let mut f = open_private_file_rw(&new_path)?;
                f.seek(SeekFrom::Start(SEGMENT_HEADER_LEN as u64))?;
                active_seg_id = new_seg_id;
                active_path = new_path;
                active_size = SEGMENT_HEADER_LEN as u64;
                active_file = f;
            }

            let seq = next_seq;
            let frame = encode_frame(
                self.aead_key.as_ref(),
                &self.config.domain,
                active_seg_id,
                seq,
                payload,
            )?;
            active_file.write_all(&frame)?;
            active_size = active_size.saturating_add(frame.len() as u64);
            next_seq = next_seq
                .checked_add(1)
                .ok_or_else(|| io::Error::other("segmented store record sequence overflow"))?;
            assigned.push(seq);
        }

        if self.config.sync_on_append {
            xcr_durable_fs::sync_file_strict(&active_file)?;
        }
        drop(active_file);
        let _ = &active_path;

        Ok(assigned)
    }

    /// Streams all authenticated records in chronological (`seq`) order with `O(1)` memory per
    /// record (loads one segment at a time rather than the entire store).
    pub fn iter_records(&self) -> io::Result<SegmentedRecordIter> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        let segments = self.resolve_live_segments_locked()?;
        // Validate ownership and headers of committed segments upfront so wrong keys fail
        // immediately on `iter_records()` even before iterating.
        for &(seg_id, ref path) in &segments {
            let mut f = open_private_file_ro(path)?;
            let _ = self.read_and_verify_header(&mut f, seg_id)?;
        }
        Ok(SegmentedRecordIter {
            segments,
            seg_cursor: 0,
            current_file: None,
            current_seg_id: 0,
            current_offset: 0,
            current_len: 0,
            domain: self.config.domain.clone(),
            max_record_bytes: self.max_record_bytes(),
            aead_key: self
                .aead_key
                .as_ref()
                .map(|k| ZeroizingSeed::new(*k.as_bytes())),
        })
    }

    /// Reads all records in chronological order. Prefer [`Self::iter_records`] or
    /// [`Self::read_tail`] for very large stores.
    pub fn read_all(&self) -> io::Result<Vec<SegmentedRecord>> {
        let mut out = Vec::new();
        for rec in self.iter_records()? {
            out.push(rec?);
        }
        Ok(out)
    }

    /// Reads up to the most recent `limit` records by scanning backwards from the newest segment
    /// using frame trailers (`O(limit)` I/O), returning them in ascending chronological `seq`
    /// order.
    pub fn read_tail(&self, limit: usize) -> io::Result<Vec<SegmentedRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        let segments = self.resolve_live_segments_locked()?;
        let mut collected_rev = Vec::with_capacity(limit.min(1024));

        for (idx_from_start, &(seg_id, ref path)) in segments.iter().enumerate().rev() {
            let is_last = idx_from_start + 1 == segments.len();
            let valid_len = if is_last {
                let (valid, _, _) = self.inspect_active_tail_o1_locked(seg_id, path)?;
                valid
            } else {
                open_private_file_ro(path)?.metadata()?.len()
            };
            let mut f = open_private_file_ro(path)?;
            let _hdr = self.read_and_verify_header(&mut f, seg_id)?;
            let mut pos = valid_len;
            while pos > SEGMENT_HEADER_LEN as u64 && collected_rev.len() < limit {
                if pos < (SEGMENT_HEADER_LEN + SEGMENT_FRAME_OVERHEAD) as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt frame trailer in segmented store",
                    ));
                }
                f.seek(SeekFrom::Start(pos - 4))?;
                let mut len_buf = [0u8; 4];
                f.read_exact(&mut len_buf)?;
                let frame_len = u32::from_le_bytes(len_buf) as u64;
                if frame_len < SEGMENT_FRAME_OVERHEAD as u64
                    || frame_len > (SEGMENT_FRAME_V2_OVERHEAD + self.max_record_bytes()) as u64
                    || pos < (SEGMENT_HEADER_LEN as u64) + frame_len
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid backward frame length in segmented store",
                    ));
                }
                let start = pos - frame_len;
                f.seek(SeekFrom::Start(start))?;
                let mut frame_buf = vec![0u8; frame_len as usize];
                f.read_exact(&mut frame_buf)?;
                let rec = decode_and_verify_frame(
                    &frame_buf,
                    self.aead_key.as_ref(),
                    &self.config.domain,
                    seg_id,
                    self.max_record_bytes(),
                )
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "record authentication failed while reading tail",
                    )
                })?;
                collected_rev.push(rec);
                pos = start;
            }
            if collected_rev.len() >= limit {
                break;
            }
        }
        collected_rev.reverse();
        Ok(collected_rev)
    }

    /// Scans backwards from the newest record and returns the most recent record satisfying
    /// `predicate`, stopping immediately on the first match.
    pub fn find_last<F>(&self, mut predicate: F) -> io::Result<Option<SegmentedRecord>>
    where
        F: FnMut(&SegmentedRecord) -> bool,
    {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        let segments = self.resolve_live_segments_locked()?;

        for (idx_from_start, &(seg_id, ref path)) in segments.iter().enumerate().rev() {
            let is_last = idx_from_start + 1 == segments.len();
            let valid_len = if is_last {
                let (valid, _, _) = self.inspect_active_tail_o1_locked(seg_id, path)?;
                valid
            } else {
                open_private_file_ro(path)?.metadata()?.len()
            };
            let mut f = open_private_file_ro(path)?;
            let _hdr = self.read_and_verify_header(&mut f, seg_id)?;
            let mut pos = valid_len;
            while pos > SEGMENT_HEADER_LEN as u64 {
                if pos < (SEGMENT_HEADER_LEN + SEGMENT_FRAME_OVERHEAD) as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt frame trailer in segmented store",
                    ));
                }
                f.seek(SeekFrom::Start(pos - 4))?;
                let mut len_buf = [0u8; 4];
                f.read_exact(&mut len_buf)?;
                let frame_len = u32::from_le_bytes(len_buf) as u64;
                if frame_len < SEGMENT_FRAME_OVERHEAD as u64
                    || frame_len > (SEGMENT_FRAME_V2_OVERHEAD + self.max_record_bytes()) as u64
                    || pos < (SEGMENT_HEADER_LEN as u64) + frame_len
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid backward frame length in segmented store",
                    ));
                }
                let start = pos - frame_len;
                f.seek(SeekFrom::Start(start))?;
                let mut frame_buf = vec![0u8; frame_len as usize];
                f.read_exact(&mut frame_buf)?;
                let rec = decode_and_verify_frame(
                    &frame_buf,
                    self.aead_key.as_ref(),
                    &self.config.domain,
                    seg_id,
                    self.max_record_bytes(),
                )
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "record authentication failed during reverse lookup",
                    )
                })?;
                if predicate(&rec) {
                    return Ok(Some(rec));
                }
                pos = start;
            }
        }
        Ok(None)
    }

    /// Crash-safe compaction retaining only records for which `keep(&record)` returns `true`.
    ///
    /// Uses a **non-overlapping generation-manifest swap** so a crash at any point leaves either
    /// the complete old generation OR the complete new generation — never overlapping or partially
    /// overwritten segment IDs:
    /// 1. Ensures the active old generation is durably pinned in `.seg.idx` (`XCRSIX01`).
    /// 2. Writes compacted records (preserving original `seq`) into fresh strictly-non-overlapping
    ///    segment IDs (`> max_existing_segment_id`), never overwriting live old segments in-place.
    /// 3. Strictly `fsync`s every new segment file + parent directory.
    /// 4. Atomically commits the new generation manifest `.seg.idx` (`write` + `fsync` + atomic
    ///    write-through rename + parent dir sync, preserving owner-only ACLs).
    /// 5. ONLY AFTER the manifest swap succeeds, unlinks superseded old segment files and syncs
    ///    the parent directory.
    ///
    /// Returns the number of retained records.
    pub fn compact_with_filter<F>(&self, mut keep: F) -> io::Result<u64>
    where
        F: FnMut(&SegmentedRecord) -> bool,
    {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        cleanup_stale_compact_temps(&self.base_path);

        // Validate live generation, truncate any torn tail, sweep any prior orphans, and pin the
        // old generation manifest durably BEFORE allocating new generation segments.
        let _ = self.recover_and_validate_locked()?;
        let old_segments = self.resolve_live_segments_locked()?;
        if old_segments.is_empty() {
            return Ok(0);
        }
        let prev_manifest = match self.load_authoritative_manifest_locked()? {
            Some(m) => m,
            None => self.rebuild_and_write_index_locked()?,
        };

        let prev_next_seq = self
            .resolve_next_seq_o1_locked()?
            .max(prev_manifest.next_seq);

        // Strictly non-overlapping segment IDs above every live segment ID, disk segment ID, and
        // monotonic `index.next_seq` (`AUD-02`).
        let max_live_id = old_segments.iter().map(|(id, _)| *id).max().unwrap_or(0);
        let max_disk_id = discover_segments(&self.base_path)?
            .iter()
            .map(|(id, _)| *id)
            .max()
            .unwrap_or(0);
        let first_new_seg_id = max_live_id
            .max(max_disk_id)
            .max(prev_next_seq)
            .checked_add(1)
            .ok_or_else(|| io::Error::other("segmented store segment_id space exhausted"))?;
        let mut cur_seg_id = first_new_seg_id;

        let max_seg_u64 = self.config.max_segment_bytes as u64;
        let write_frame_overhead = if self.aead_key.is_some() {
            SEGMENT_FRAME_V2_OVERHEAD
        } else {
            SEGMENT_FRAME_OVERHEAD
        };
        let mut new_metas: Vec<SegmentMeta> = Vec::new();
        let mut new_paths: Vec<(u64, PathBuf)> = Vec::new();
        let mut kept_total = 0u64;

        let mut cur_file: Option<File> = None;
        let mut cur_first_seq = 0u64;
        let mut cur_records = 0u64;
        let mut cur_bytes = 0u64;
        let mut max_kept_next_seq = 0u64;

        let write_result: io::Result<()> = (|| {
            for (seg_idx, &(old_seg_id, ref old_path)) in old_segments.iter().enumerate() {
                let is_last = seg_idx + 1 == old_segments.len();
                let mut f = open_private_file_ro(old_path)?;
                let _hdr = self.read_and_verify_header(&mut f, old_seg_id)?;
                let file_len = f.metadata()?.len();
                let mut offset = SEGMENT_HEADER_LEN as u64;

                while offset < file_len {
                    let rec = match self.read_frame_at(&mut f, old_seg_id, offset, file_len)? {
                        FrameRead::Record(rec, next_off) => {
                            offset = next_off;
                            rec
                        }
                        FrameRead::TornOrCorrupt => {
                            if is_last {
                                break;
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "corrupt record in historical segment during compaction",
                            ));
                        }
                    };
                    if !keep(&rec) {
                        continue;
                    }
                    let frame_len = (write_frame_overhead + rec.payload.len()) as u64;
                    let need_new_seg = cur_file.is_none()
                        || (cur_bytes > SEGMENT_HEADER_LEN as u64
                            && cur_bytes.saturating_add(frame_len) > max_seg_u64);
                    if need_new_seg {
                        if let Some(prev_f) = cur_file.take() {
                            xcr_durable_fs::sync_file_strict(&prev_f)?;
                            new_metas.push(SegmentMeta {
                                segment_id: cur_seg_id,
                                first_seq: cur_first_seq,
                                record_count: cur_records,
                                valid_bytes: cur_bytes,
                            });
                            cur_seg_id = cur_seg_id.checked_add(1).ok_or_else(|| {
                                io::Error::other("segmented store segment_id space exhausted")
                            })?;
                        }
                        let new_path = segment_path_for(&self.base_path, cur_seg_id);
                        let header = encode_segment_header(
                            self.aead_key.as_ref(),
                            &self.config.domain,
                            cur_seg_id,
                            rec.seq,
                        );
                        write_owner_only_file(&new_path, &header)?;
                        let mut nf = open_private_file_rw(&new_path)?;
                        nf.seek(SeekFrom::Start(SEGMENT_HEADER_LEN as u64))?;
                        new_paths.push((cur_seg_id, new_path));
                        cur_first_seq = rec.seq;
                        cur_records = 0;
                        cur_bytes = SEGMENT_HEADER_LEN as u64;
                        cur_file = Some(nf);
                    }
                    let frame = encode_frame(
                        self.aead_key.as_ref(),
                        &self.config.domain,
                        cur_seg_id,
                        rec.seq,
                        &rec.payload,
                    )?;
                    let Some(nf) = cur_file.as_mut() else {
                        return Err(io::Error::other(
                            "compaction target segment file not initialized",
                        ));
                    };
                    nf.write_all(&frame)?;
                    cur_bytes = cur_bytes.saturating_add(frame.len() as u64);
                    cur_records += 1;
                    kept_total += 1;
                    max_kept_next_seq = max_kept_next_seq.max(rec.seq.saturating_add(1));
                }
            }

            if let Some(prev_f) = cur_file.take() {
                xcr_durable_fs::sync_file_strict(&prev_f)?;
                new_metas.push(SegmentMeta {
                    segment_id: cur_seg_id,
                    first_seq: cur_first_seq,
                    record_count: cur_records,
                    valid_bytes: cur_bytes,
                });
                // If tail records were filtered out, open an empty active segment anchored at
                // `prev_next_seq` so sequence numbers stay strictly monotonic even without the
                // sidecar index.
                if max_kept_next_seq < prev_next_seq {
                    let tail_seg_id = cur_seg_id.checked_add(1).ok_or_else(|| {
                        io::Error::other("segmented store segment_id space exhausted")
                    })?;
                    let new_path = segment_path_for(&self.base_path, tail_seg_id);
                    let header = encode_segment_header(
                        self.aead_key.as_ref(),
                        &self.config.domain,
                        tail_seg_id,
                        prev_next_seq,
                    );
                    write_owner_only_file(&new_path, &header)?;
                    new_paths.push((tail_seg_id, new_path));
                    new_metas.push(SegmentMeta {
                        segment_id: tail_seg_id,
                        first_seq: prev_next_seq,
                        record_count: 0,
                        valid_bytes: SEGMENT_HEADER_LEN as u64,
                    });
                }
            } else {
                // All records were filtered out: write a single empty segment in the new
                // generation preserving `first_seq = prev_next_seq` so sequence numbers never
                // regress.
                let new_path = segment_path_for(&self.base_path, first_new_seg_id);
                let header = encode_segment_header(
                    self.aead_key.as_ref(),
                    &self.config.domain,
                    first_new_seg_id,
                    prev_next_seq,
                );
                write_owner_only_file(&new_path, &header)?;
                new_paths.push((first_new_seg_id, new_path));
                new_metas.push(SegmentMeta {
                    segment_id: first_new_seg_id,
                    first_seq: prev_next_seq,
                    record_count: 0,
                    valid_bytes: SEGMENT_HEADER_LEN as u64,
                });
            }

            // Strictly sync parent directory so every newly written segment directory entry is
            // durable BEFORE committing the new generation manifest.
            xcr_durable_fs::sync_dir(parent_dir_of(&self.base_path))?;
            Ok(())
        })();

        // Close any open handle before cleaning up on failure (required for Windows unlink).
        drop(cur_file.take());

        if let Err(e) = write_result {
            for (_, p) in &new_paths {
                let _ = fs::remove_file(p);
            }
            let _ = xcr_durable_fs::sync_dir(parent_dir_of(&self.base_path));
            return Err(e);
        }

        // ATOMIC GENERATION-MANIFEST SWAP: durable owner-only write + fsync + atomic write-through
        // rename + parent directory sync. Old segments are untouched until this succeeds.
        let new_idx = ParsedIndex {
            next_seq: prev_next_seq,
            segments: new_metas,
        };
        if let Err(e) = self.write_manifest_durably_locked(&new_idx) {
            for (_, p) in &new_paths {
                let _ = fs::remove_file(p);
            }
            let _ = xcr_durable_fs::sync_dir(parent_dir_of(&self.base_path));
            return Err(e);
        }

        // ONLY AFTER the new generation manifest is durably committed, unlink superseded old
        // segment files and sync the parent directory.
        for (_, old_path) in &old_segments {
            let _ = fs::remove_file(old_path);
        }
        xcr_durable_fs::sync_dir(parent_dir_of(&self.base_path))?;

        Ok(kept_total)
    }

    /// Derives a fresh `segment_id` strictly above `max_live_id.max(max_disk_id).max(index.next_seq)`
    /// (`AUD-02`), guaranteeing that rollovers, compactions, and torn-tail recoveries never reuse
    /// any previously assigned segment ID.
    fn next_fresh_segment_id_locked(
        &self,
        manifest: &ParsedIndex,
        next_seq: u64,
    ) -> io::Result<u64> {
        let max_live_id = manifest
            .segments
            .iter()
            .map(|m| m.segment_id)
            .max()
            .unwrap_or(0);
        let max_disk_id = discover_segments(&self.base_path)?
            .iter()
            .map(|(id, _)| *id)
            .max()
            .unwrap_or(0);
        max_live_id
            .max(max_disk_id)
            .max(manifest.next_seq)
            .max(next_seq)
            .checked_add(1)
            .ok_or_else(|| io::Error::other("segmented store segment_id space exhausted"))
    }

    /// Atomically and durably commits the generation manifest (`.seg.idx`, `XCRSIX01`) via
    /// owner-only exclusive temporary write + `xcr_durable_fs::sync_file_strict` + atomic
    /// write-through replacement + parent directory sync.
    fn write_manifest_durably_locked(&self, idx: &ParsedIndex) -> io::Result<()> {
        let encoded = encode_index(self.aead_key.as_ref(), &self.config.domain, idx)?;
        write_owner_only_file(&index_path_for(&self.base_path), &encoded)
    }

    fn read_and_verify_header(
        &self,
        f: &mut File,
        expected_segment_id: u64,
    ) -> io::Result<SegmentHeaderRecord> {
        f.seek(SeekFrom::Start(0))?;
        let mut buf = [0u8; SEGMENT_HEADER_LEN];
        f.read_exact(&mut buf).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "segment file shorter than 44-byte header",
            )
        })?;
        decode_and_verify_segment_header(
            &buf,
            expected_segment_id,
            self.aead_key.as_ref(),
            &self.config.domain,
        )
    }

    fn read_frame_at(
        &self,
        f: &mut File,
        segment_id: u64,
        offset: u64,
        file_len: u64,
    ) -> io::Result<FrameRead> {
        if offset.saturating_add(SEGMENT_FRAME_OVERHEAD as u64) > file_len {
            return Ok(FrameRead::TornOrCorrupt);
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut prefix = [0u8; 13];
        f.read_exact(&mut prefix)?;
        let payload_len = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
        if payload_len > self.max_record_bytes() {
            return Ok(FrameRead::TornOrCorrupt);
        }
        let overhead = frame_overhead_for_flags(prefix[12]);
        let Some(frame_len) = overhead.checked_add(payload_len) else {
            return Ok(FrameRead::TornOrCorrupt);
        };
        let Some(next_offset) = offset.checked_add(frame_len as u64) else {
            return Ok(FrameRead::TornOrCorrupt);
        };
        if next_offset > file_len {
            return Ok(FrameRead::TornOrCorrupt);
        }
        let mut frame_buf = vec![0u8; frame_len];
        frame_buf[0..13].copy_from_slice(&prefix);
        f.read_exact(&mut frame_buf[13..])?;
        match decode_and_verify_frame(
            &frame_buf,
            self.aead_key.as_ref(),
            &self.config.domain,
            segment_id,
            self.max_record_bytes(),
        ) {
            Some(rec) => Ok(FrameRead::Record(rec, next_offset)),
            None => Ok(FrameRead::TornOrCorrupt),
        }
    }

    /// Scans one segment completely, returning `(SegmentMeta, next_seq_after_segment, torn_bytes)`.
    /// If `allow_truncate_tail` is true and a torn/corrupt tail is found AFTER header verification,
    /// truncates the file back to the last valid record boundary and `sync_all()`s it.
    fn scan_segment_full_locked(
        &self,
        seg_id: u64,
        path: &Path,
        allow_truncate_tail: bool,
    ) -> io::Result<(SegmentMeta, u64, u64)> {
        let mut f = open_private_file_ro(path)?;
        let hdr = self.read_and_verify_header(&mut f, seg_id)?;
        let file_len = f.metadata()?.len();
        let mut offset = SEGMENT_HEADER_LEN as u64;
        let mut record_count = 0u64;
        let mut next_seq = hdr.first_seq;
        let mut last_valid_offset = offset;

        while offset < file_len {
            match self.read_frame_at(&mut f, seg_id, offset, file_len)? {
                FrameRead::Record(rec, next_off) => {
                    if rec.seq < next_seq {
                        if allow_truncate_tail {
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "non-monotonic record sequence in historical segment",
                        ));
                    }
                    next_seq = rec.seq.saturating_add(1);
                    record_count += 1;
                    offset = next_off;
                    last_valid_offset = next_off;
                }
                FrameRead::TornOrCorrupt => {
                    if allow_truncate_tail {
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "corrupt record in historical segment {} at offset {offset}",
                            path.display()
                        ),
                    ));
                }
            }
        }
        drop(f);

        let torn_bytes = file_len.saturating_sub(last_valid_offset);
        if torn_bytes > 0 {
            let rw = open_private_file_rw(path)?;
            rw.set_len(last_valid_offset)?;
            xcr_durable_fs::sync_file_strict(&rw)?;
        }

        Ok((
            SegmentMeta {
                segment_id: seg_id,
                first_seq: hdr.first_seq,
                record_count,
                valid_bytes: last_valid_offset,
            },
            next_seq,
            torn_bytes,
        ))
    }

    /// `O(1)` check of the active segment tail: verifies owner-only + segment header + last frame
    /// via its trailing length, falling back to full active-segment scan + truncation ONLY if the
    /// tail is torn. Returns `(valid_bytes, next_seq, truncated_torn_tail)`.
    fn inspect_active_tail_o1_locked(
        &self,
        seg_id: u64,
        path: &Path,
    ) -> io::Result<(u64, u64, bool)> {
        let mut f = open_private_file_ro(path)?;
        let hdr = self.read_and_verify_header(&mut f, seg_id)?;
        let file_len = f.metadata()?.len();
        if file_len == SEGMENT_HEADER_LEN as u64 {
            return Ok((file_len, hdr.first_seq, false));
        }
        if file_len >= (SEGMENT_HEADER_LEN + SEGMENT_FRAME_OVERHEAD) as u64 {
            f.seek(SeekFrom::Start(file_len - 4))?;
            let mut len_buf = [0u8; 4];
            if f.read_exact(&mut len_buf).is_ok() {
                let frame_len = u32::from_le_bytes(len_buf) as u64;
                if frame_len >= SEGMENT_FRAME_OVERHEAD as u64
                    && frame_len <= (SEGMENT_FRAME_V2_OVERHEAD + self.max_record_bytes()) as u64
                    && file_len >= (SEGMENT_HEADER_LEN as u64) + frame_len
                {
                    let start = file_len - frame_len;
                    f.seek(SeekFrom::Start(start))?;
                    let mut frame_buf = vec![0u8; frame_len as usize];
                    if f.read_exact(&mut frame_buf).is_ok()
                        && let Some(rec) = decode_and_verify_frame(
                            &frame_buf,
                            self.aead_key.as_ref(),
                            &self.config.domain,
                            seg_id,
                            self.max_record_bytes(),
                        )
                        && rec.seq >= hdr.first_seq
                    {
                        return Ok((file_len, rec.seq.saturating_add(1), false));
                    }
                }
            }
        }
        drop(f);
        // Active segment has a torn tail: recover by scanning just this <= 4 MiB segment.
        let (meta, next_seq, torn) = self.scan_segment_full_locked(seg_id, path, true)?;
        Ok((meta.valid_bytes, next_seq, torn > 0))
    }

    fn resolve_next_seq_o1_locked(&self) -> io::Result<u64> {
        let manifest_next_seq = self
            .load_authoritative_manifest_locked()?
            .map_or(0, |m| m.next_seq);
        let segments = self.resolve_live_segments_locked()?;
        let Some((last_id, last_path)) = segments.last() else {
            return Ok(manifest_next_seq);
        };
        let (_, next_seq, _) = self.inspect_active_tail_o1_locked(*last_id, last_path)?;
        Ok(next_seq.max(manifest_next_seq))
    }

    /// Read-only segment sequence-bounds scan (never truncates or mutates disk). Verifies the
    /// segment header and every record up to EOF (or up to the first torn tail record if
    /// `allow_torn_tail` is true), returning `(first_seq, next_seq_after_segment)`.
    fn scan_segment_seq_bounds_readonly_locked(
        &self,
        seg_id: u64,
        path: &Path,
        allow_torn_tail: bool,
    ) -> io::Result<(u64, u64)> {
        let mut f = open_private_file_ro(path)?;
        let hdr = self.read_and_verify_header(&mut f, seg_id)?;
        let file_len = f.metadata()?.len();
        let mut offset = SEGMENT_HEADER_LEN as u64;
        let mut next_seq = hdr.first_seq;

        while offset < file_len {
            match self.read_frame_at(&mut f, seg_id, offset, file_len)? {
                FrameRead::Record(rec, next_off) => {
                    if rec.seq < next_seq {
                        if allow_torn_tail {
                            break;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "non-monotonic record sequence in historical segment",
                        ));
                    }
                    next_seq = rec.seq.saturating_add(1);
                    offset = next_off;
                }
                FrameRead::TornOrCorrupt => {
                    if allow_torn_tail {
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "corrupt record in historical segment {} at offset {offset}",
                            path.display()
                        ),
                    ));
                }
            }
        }
        Ok((hdr.first_seq, next_seq))
    }

    /// Loads and authenticates the generation manifest (`.seg.idx`, `XCRSIX01`) if present.
    ///
    /// - Returns `Ok(None)` if `.seg.idx` does not exist (fresh empty store or legacy pre-manifest
    ///   store).
    /// - Fails closed on loose permissions, symlinks, or oversized `.seg.idx`.
    /// - If `.seg.idx` fails authentication (wrong key/domain OR externally corrupted sidecar),
    ///   verifies disk segments strictly without mutating anything: fails closed with `InvalidData`
    ///   on wrong key or overlapping multi-generation segments (`first_seq < prev_next_seq`,
    ///   `RB1-LOW-04`), and returns `Ok(None)` ONLY if all disk segments authenticate cleanly as a
    ///   single strictly non-overlapping monotonic generation.
    fn load_authoritative_manifest_locked(&self) -> io::Result<Option<ParsedIndex>> {
        let idx_path = index_path_for(&self.base_path);
        let raw = match read_owner_only_file_capped(&idx_path, MAX_INDEX_FILE_BYTES) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if let Some(parsed) = decode_index(&raw, self.aead_key.as_ref(), &self.config.domain) {
            return Ok(Some(parsed));
        }

        // Manifest MAC/format failed: refuse wrong keys or multi-generation ambiguity without
        // touching any file on disk. Enforce `first_seq >= prev_next_seq` across every segment
        // (`RB1-LOW-04`) so overlapping compacted/stale generations with `seg0.first_seq <
        // seg1.first_seq < seg0.next_seq` can never bypass detection.
        let disk_segments = discover_segments(&self.base_path)?;
        if disk_segments.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "segment index authentication failed (wrong key, domain, or corrupted index)",
            ));
        }
        let mut prev_next_seq = 0u64;
        for (i, &(seg_id, ref path)) in disk_segments.iter().enumerate() {
            let is_last = i + 1 == disk_segments.len();
            let (first_seq, seg_next) =
                self.scan_segment_seq_bounds_readonly_locked(seg_id, path, is_last)?;
            if i > 0 && first_seq < prev_next_seq {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "corrupt segment index with overlapping segment generations on disk",
                ));
            }
            prev_next_seq = prev_next_seq.max(seg_next);
        }
        Ok(None)
    }

    /// Resolves the ordered list of committed live `(segment_id, PathBuf)` pairs for the active
    /// generation. Whenever a valid generation manifest exists, only segments committed in that
    /// manifest are visible (ignoring any orphaned new-gen or stale old-gen files).
    fn resolve_live_segments_locked(&self) -> io::Result<Vec<(u64, PathBuf)>> {
        if let Some(manifest) = self.load_authoritative_manifest_locked()? {
            return Ok(manifest
                .segments
                .into_iter()
                .map(|m| {
                    (
                        m.segment_id,
                        segment_path_for(&self.base_path, m.segment_id),
                    )
                })
                .collect());
        }
        discover_segments(&self.base_path)
    }

    /// Validates headers of all committed segments (refusing wrong keys, missing files, and loose
    /// permissions), recovers any torn tail on the final active segment, and sweeps any
    /// unreferenced orphan/stale segment files from crashed compactions or rollovers.
    fn recover_and_validate_locked(&self) -> io::Result<u64> {
        let manifest_opt = self.load_authoritative_manifest_locked()?;
        let disk_segments = discover_segments(&self.base_path)?;

        if let Some(mut manifest) = manifest_opt {
            // Verify EVERY segment committed in the active generation manifest BEFORE sweeping any
            // unreferenced segment files on disk.
            for meta in &manifest.segments {
                let path = segment_path_for(&self.base_path, meta.segment_id);
                let mut f = open_private_file_ro(&path)?;
                let _ = self.read_and_verify_header(&mut f, meta.segment_id)?;
            }
            let torn = if let Some(last_meta) = manifest.segments.last().copied() {
                let last_path = segment_path_for(&self.base_path, last_meta.segment_id);
                let (closed_meta, seg_next, torn) =
                    self.scan_segment_full_locked(last_meta.segment_id, &last_path, true)?;
                if torn > 0 {
                    // AUD-02: whenever a torn tail is truncated, force segment rollover to a fresh
                    // segment ID and durably persist the updated manifest BEFORE any subsequent
                    // write so a truncated segment can never receive a replacement record.
                    let next_seq = manifest.next_seq.max(seg_next);
                    if let Some(last) = manifest.segments.last_mut() {
                        *last = closed_meta;
                    }
                    let new_seg_id = self.next_fresh_segment_id_locked(&manifest, next_seq)?;
                    let new_path = segment_path_for(&self.base_path, new_seg_id);
                    let header = encode_segment_header(
                        self.aead_key.as_ref(),
                        &self.config.domain,
                        new_seg_id,
                        next_seq,
                    );
                    write_owner_only_file(&new_path, &header)?;
                    manifest.segments.push(SegmentMeta {
                        segment_id: new_seg_id,
                        first_seq: next_seq,
                        record_count: 0,
                        valid_bytes: SEGMENT_HEADER_LEN as u64,
                    });
                    manifest.next_seq = next_seq;
                    self.write_manifest_durably_locked(&manifest)?;
                }
                torn
            } else {
                0
            };

            let live_ids: BTreeSet<u64> = manifest.segments.iter().map(|m| m.segment_id).collect();
            let mut removed_any = false;
            for (disk_id, disk_path) in &disk_segments {
                if !live_ids.contains(disk_id) {
                    fs::remove_file(disk_path)?;
                    removed_any = true;
                }
            }
            if removed_any {
                xcr_durable_fs::sync_dir(parent_dir_of(&self.base_path))?;
            }
            return Ok(torn);
        }

        // Legacy pre-manifest store or brand-new empty store.
        if disk_segments.is_empty() {
            return Ok(0);
        }
        for &(seg_id, ref path) in &disk_segments {
            let mut f = open_private_file_ro(path)?;
            let _ = self.read_and_verify_header(&mut f, seg_id)?;
        }
        let mut metas = Vec::with_capacity(disk_segments.len());
        let mut next_seq = 0u64;
        let mut last_torn = 0u64;
        for (i, &(seg_id, ref path)) in disk_segments.iter().enumerate() {
            let is_last = i + 1 == disk_segments.len();
            let (meta, seg_next, torn) = self.scan_segment_full_locked(seg_id, path, is_last)?;
            if i > 0 && meta.first_seq < next_seq {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "overlapping segment sequences without a valid generation manifest",
                ));
            }
            next_seq = next_seq.max(seg_next);
            if is_last {
                last_torn = torn;
            }
            metas.push(meta);
        }
        let mut idx = ParsedIndex {
            next_seq,
            segments: metas,
        };
        if last_torn > 0 {
            // AUD-02: force rollover to a fresh segment after truncating a torn tail.
            let new_seg_id = self.next_fresh_segment_id_locked(&idx, next_seq)?;
            let new_path = segment_path_for(&self.base_path, new_seg_id);
            let header = encode_segment_header(
                self.aead_key.as_ref(),
                &self.config.domain,
                new_seg_id,
                next_seq,
            );
            write_owner_only_file(&new_path, &header)?;
            idx.segments.push(SegmentMeta {
                segment_id: new_seg_id,
                first_seq: next_seq,
                record_count: 0,
                valid_bytes: SEGMENT_HEADER_LEN as u64,
            });
        }
        self.write_manifest_durably_locked(&idx)?;
        Ok(last_torn)
    }

    fn rebuild_and_write_index_locked(&self) -> io::Result<ParsedIndex> {
        let prev_next_seq = self
            .load_authoritative_manifest_locked()?
            .map_or(0, |m| m.next_seq);
        let segments = self.resolve_live_segments_locked()?;
        let mut metas = Vec::with_capacity(segments.len());
        let mut next_seq = prev_next_seq;
        for (i, &(seg_id, ref path)) in segments.iter().enumerate() {
            let is_last = i + 1 == segments.len();
            let (meta, seg_next, _) = self.scan_segment_full_locked(seg_id, path, is_last)?;
            next_seq = next_seq.max(seg_next);
            metas.push(meta);
        }
        let idx = ParsedIndex {
            next_seq,
            segments: metas,
        };
        self.write_manifest_durably_locked(&idx)?;
        Ok(idx)
    }

    fn load_or_rebuild_index_locked(&self) -> io::Result<ParsedIndex> {
        let prev_manifest = self.load_authoritative_manifest_locked()?;
        let segments = self.resolve_live_segments_locked()?;
        if segments.is_empty() {
            return Ok(ParsedIndex {
                next_seq: prev_manifest.map_or(0, |m| m.next_seq),
                segments: Vec::new(),
            });
        }
        if let Some(parsed) = prev_manifest
            && parsed.segments.len() == segments.len()
        {
            let mut exact = true;
            for (meta, &(seg_id, ref path)) in parsed.segments.iter().zip(&segments) {
                if meta.segment_id != seg_id || !is_owner_only(path) {
                    exact = false;
                    break;
                }
                let Ok(md) = fs::symlink_metadata(path) else {
                    exact = false;
                    break;
                };
                if !md.file_type().is_file() || md.len() != meta.valid_bytes {
                    exact = false;
                    break;
                }
            }
            if exact {
                return Ok(parsed);
            }
        }
        self.rebuild_and_write_index_locked()
    }
}

enum FrameRead {
    Record(SegmentedRecord, u64),
    TornOrCorrupt,
}

/// Forward streaming iterator returned by [`SegmentedOwnerOnlyStore::iter_records`].
///
/// Reads one record at a time across rolling segments with `O(1)` memory overhead.
pub struct SegmentedRecordIter {
    segments: Vec<(u64, PathBuf)>,
    seg_cursor: usize,
    current_file: Option<File>,
    current_seg_id: u64,
    current_offset: u64,
    current_len: u64,
    domain: String,
    max_record_bytes: usize,
    aead_key: Option<ZeroizingSeed>,
}

impl Iterator for SegmentedRecordIter {
    type Item = io::Result<SegmentedRecord>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.current_file.is_none() {
                if self.seg_cursor >= self.segments.len() {
                    return None;
                }
                let (seg_id, ref path) = self.segments[self.seg_cursor];
                self.seg_cursor += 1;
                let mut f = match open_private_file_ro(path) {
                    Ok(f) => f,
                    Err(e) => return Some(Err(e)),
                };
                let mut hdr_buf = [0u8; SEGMENT_HEADER_LEN];
                if let Err(e) = f.read_exact(&mut hdr_buf) {
                    return Some(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("truncated segment header: {e}"),
                    )));
                }
                if let Err(e) = decode_and_verify_segment_header(
                    &hdr_buf,
                    seg_id,
                    self.aead_key.as_ref(),
                    &self.domain,
                ) {
                    return Some(Err(e));
                }
                let len = match f.metadata() {
                    Ok(m) => m.len(),
                    Err(e) => return Some(Err(e)),
                };
                self.current_file = Some(f);
                self.current_seg_id = seg_id;
                self.current_offset = SEGMENT_HEADER_LEN as u64;
                self.current_len = len;
            }

            if self.current_offset >= self.current_len {
                self.current_file = None;
                continue;
            }

            let is_last_segment = self.seg_cursor == self.segments.len();
            let f = self.current_file.as_mut()?;
            if self
                .current_offset
                .saturating_add(SEGMENT_FRAME_OVERHEAD as u64)
                > self.current_len
            {
                self.current_file = None;
                if is_last_segment {
                    return None;
                }
                return Some(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated frame in historical segment",
                )));
            }
            if let Err(e) = f.seek(SeekFrom::Start(self.current_offset)) {
                self.current_file = None;
                return Some(Err(e));
            }
            let mut prefix = [0u8; 13];
            if let Err(e) = f.read_exact(&mut prefix) {
                self.current_file = None;
                return Some(Err(e));
            }
            let payload_len =
                u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
            let overhead = frame_overhead_for_flags(prefix[12]);
            let frame_len = match overhead.checked_add(payload_len) {
                Some(n) if payload_len <= self.max_record_bytes => n,
                _ => {
                    self.current_file = None;
                    if is_last_segment {
                        return None;
                    }
                    return Some(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid record length in historical segment",
                    )));
                }
            };
            let next_offset = match self.current_offset.checked_add(frame_len as u64) {
                Some(n) if n <= self.current_len => n,
                _ => {
                    self.current_file = None;
                    if is_last_segment {
                        return None;
                    }
                    return Some(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated record payload in historical segment",
                    )));
                }
            };
            let mut frame_buf = vec![0u8; frame_len];
            frame_buf[0..13].copy_from_slice(&prefix);
            if let Err(e) = f.read_exact(&mut frame_buf[13..]) {
                self.current_file = None;
                return Some(Err(e));
            }
            match decode_and_verify_frame(
                &frame_buf,
                self.aead_key.as_ref(),
                &self.domain,
                self.current_seg_id,
                self.max_record_bytes,
            ) {
                Some(rec) => {
                    self.current_offset = next_offset;
                    return Some(Ok(rec));
                }
                None => {
                    self.current_file = None;
                    if is_last_segment {
                        return None;
                    }
                    return Some(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "record authentication failed in historical segment",
                    )));
                }
            }
        }
    }
}

/// Ergonomic domain-separated ChaCha20-Poly1305 AEAD wrapper over [`SegmentedOwnerOnlyStore`]
/// keyed from a wallet's 32-byte `master_seed`.
///
/// Each record is individually AEAD-sealed with a deterministic domain-separated 96-bit nonce
/// derived from `(key, domain, segment_id, record_seq)` and AAD bound to
/// `(domain, segment_id, record_seq)`, eliminating static-key random nonce collisions while
/// remaining backward-compatible when reading previously written random-nonce frames. No single
/// segment ever exceeds `4 MiB` and appending takes `O(1)` time without rewriting earlier records.
#[derive(Debug)]
pub struct EncryptedSegmentedLog {
    store: SegmentedOwnerOnlyStore,
}

impl EncryptedSegmentedLog {
    /// Derives the 32-byte domain-separated ChaCha20-Poly1305 key for `(master_seed, domain)`.
    pub fn derive_key(master_seed: &[u8; 32], domain: &str) -> ZeroizingSeed {
        let mut raw = domain_hash("XCR.ENC_SEG_LOG.KEY.V1", &[domain.as_bytes(), master_seed]).0;
        let key = ZeroizingSeed::new(raw);
        crate::wipe::wipe_bytes(&mut raw);
        key
    }

    /// Opens (or initializes) an encrypted segmented log at `base_path` with `4 MiB` rolling
    /// segments.
    pub fn open(
        base_path: impl Into<PathBuf>,
        master_seed: &[u8; 32],
        domain: impl Into<String>,
    ) -> io::Result<Self> {
        Self::open_with_segment_cap(base_path, master_seed, domain, DEFAULT_MAX_SEGMENT_BYTES)
    }

    /// Opens (or initializes) an encrypted segmented log with an explicit per-segment byte cap.
    pub fn open_with_segment_cap(
        base_path: impl Into<PathBuf>,
        master_seed: &[u8; 32],
        domain: impl Into<String>,
        max_segment_bytes: usize,
    ) -> io::Result<Self> {
        let domain = domain.into();
        let key = Self::derive_key(master_seed, &domain);
        let store =
            SegmentedOwnerOnlyStore::open_encrypted(base_path, domain, key, max_segment_bytes)?;
        Ok(Self { store })
    }

    /// Opens (or initializes) an encrypted segmented log with an explicit [`SegmentedStoreConfig`].
    pub fn open_with_config(
        base_path: impl Into<PathBuf>,
        master_seed: &[u8; 32],
        config: SegmentedStoreConfig,
    ) -> io::Result<Self> {
        let key = Self::derive_key(master_seed, &config.domain);
        let store = SegmentedOwnerOnlyStore::open_encrypted_with_config(base_path, config, key)?;
        Ok(Self { store })
    }

    /// `O(1)` AEAD-encrypted append of one plaintext record.
    pub fn append(&self, plaintext: &[u8]) -> io::Result<u64> {
        self.store.append_record(plaintext)
    }

    /// `O(k)` AEAD-encrypted batch append.
    pub fn append_batch(&self, records: &[&[u8]]) -> io::Result<Vec<u64>> {
        self.store.append_batch(records)
    }

    /// Forward streaming decrypted iterator across all rolling segments.
    pub fn iter(&self) -> io::Result<SegmentedRecordIter> {
        self.store.iter_records()
    }

    /// Reads up to the `limit` most recent decrypted records in chronological order.
    pub fn read_tail(&self, limit: usize) -> io::Result<Vec<SegmentedRecord>> {
        self.store.read_tail(limit)
    }

    /// Reverse lookup returning the newest decrypted record satisfying `predicate`.
    pub fn find_last<F>(&self, predicate: F) -> io::Result<Option<SegmentedRecord>>
    where
        F: FnMut(&SegmentedRecord) -> bool,
    {
        self.store.find_last(predicate)
    }

    /// Crash-safe compaction keeping only decrypted records satisfying `keep`.
    pub fn compact_with_filter<F>(&self, keep: F) -> io::Result<u64>
    where
        F: FnMut(&SegmentedRecord) -> bool,
    {
        self.store.compact_with_filter(keep)
    }

    pub fn total_records(&self) -> io::Result<u64> {
        self.store.total_records()
    }

    pub fn total_bytes(&self) -> io::Result<u64> {
        self.store.total_bytes()
    }

    pub fn segment_paths(&self) -> io::Result<Vec<PathBuf>> {
        self.store.segment_paths()
    }

    pub fn recover_torn_tail(&self) -> io::Result<u64> {
        self.store.recover_torn_tail()
    }

    #[inline]
    pub fn store(&self) -> &SegmentedOwnerOnlyStore {
        &self.store
    }

    /// Returns `true` if at least one `<base_path>.seg.<digits>` segment file currently exists.
    pub fn has_segments(base_path: &Path) -> bool {
        discover_segments(base_path)
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    }

    /// Convenience helper building the canonical lock path `<base>.seg.lock`.
    pub fn lock_path(base_path: &Path) -> PathBuf {
        let mut s: OsString = base_path.as_os_str().to_owned();
        s.push(".seg.lock");
        PathBuf::from(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_seg_store_{name}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn segmented_store_exceeds_20_mib_across_4_mib_segments_with_owner_only_acls() {
        let dir = scratch("over20mib");
        let base = dir.join("receipts.book");
        let cfg = SegmentedStoreConfig {
            domain: "XCR.TEST.RECEIPTS.V1".to_owned(),
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            sync_on_append: false,
        };
        let key = ZeroizingSeed::new([0xA5; 32]);
        let store = SegmentedOwnerOnlyStore::open_encrypted_with_config(&base, cfg, key).unwrap();

        // Append 22 MiB across 220 records of 100 KiB each (~6 rolling 4 MiB segments),
        // beating the 16 MiB monolithic cap cleanly with zero full-file rewrites!
        const REC_SIZE: usize = 100 * 1024;
        const REC_COUNT: usize = 220;
        const SECRET_MARKER: &[u8; 32] = b"XCR-CONFIDENTIAL-RECEIPT-BODY-00";
        let mut payloads = Vec::with_capacity(REC_COUNT);
        for i in 0..REC_COUNT {
            let mut p = vec![((i + 1) & 0xFF) as u8; REC_SIZE];
            p[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            p[8..40].copy_from_slice(SECRET_MARKER);
            payloads.push(p);
        }
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let seqs = store.append_batch(&refs).unwrap();
        assert_eq!(seqs.len(), REC_COUNT);
        assert_eq!(seqs[0], 0);
        assert_eq!(*seqs.last().unwrap(), (REC_COUNT - 1) as u64);

        let total_bytes = store.total_bytes().unwrap();
        assert!(
            total_bytes > 20 * 1024 * 1024,
            "expected > 20 MiB total store size, got {total_bytes}"
        );

        let seg_paths = store.segment_paths().unwrap();
        assert!(
            seg_paths.len() >= 6,
            "expected >= 6 rolling 4 MiB segments, got {}",
            seg_paths.len()
        );
        for p in &seg_paths {
            let len = fs::metadata(p).unwrap().len() as usize;
            assert!(
                len <= DEFAULT_MAX_SEGMENT_BYTES,
                "segment {} ({len} B) exceeded 4 MiB cap",
                p.display()
            );
            #[cfg(any(unix, windows))]
            assert!(
                is_owner_only(p),
                "segment {} must enforce owner-only permissions",
                p.display()
            );
        }

        // Verify plaintext bytes do NOT appear unencrypted on disk:
        let raw_seg0 = fs::read(&seg_paths[0]).unwrap();
        assert!(
            !raw_seg0
                .windows(SECRET_MARKER.len())
                .any(|w| w == SECRET_MARKER),
            "AEAD segment must not leak plaintext"
        );

        // Stream all 220 records back in order and verify exact integrity:
        let mut seen = 0usize;
        for item in store.iter_records().unwrap() {
            let rec = item.unwrap();
            assert_eq!(rec.seq, seen as u64);
            assert_eq!(rec.payload.len(), REC_SIZE);
            assert_eq!(
                u64::from_le_bytes(rec.payload[0..8].try_into().unwrap()),
                seen as u64
            );
            seen += 1;
        }
        assert_eq!(seen, REC_COUNT);

        // Reverse tail read returns the last 7 records in ascending order without scanning earlier segments:
        let tail = store.read_tail(7).unwrap();
        assert_eq!(tail.len(), 7);
        assert_eq!(tail[0].seq, (REC_COUNT - 7) as u64);
        assert_eq!(tail[6].seq, (REC_COUNT - 1) as u64);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_segmented_log_recovers_torn_tail_and_blocks_wrong_key() {
        let dir = scratch("torn_tail");
        let base = dir.join("wallet.history");
        let seed = [0x42; 32];
        let wrong_seed = [0x99; 32];

        let log = EncryptedSegmentedLog::open_with_segment_cap(
            &base,
            &seed,
            "XCR.TEST.HISTORY.V1",
            8 * 1024,
        )
        .unwrap();
        for i in 0..20u64 {
            let seq = log.append(format!("entry-{i:04}").as_bytes()).unwrap();
            assert_eq!(seq, i);
        }

        // Wrong/duress seed MUST fail with InvalidData and NEVER truncate or corrupt the store!
        let err = EncryptedSegmentedLog::open_with_segment_cap(
            &base,
            &wrong_seed,
            "XCR.TEST.HISTORY.V1",
            8 * 1024,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Simulate a mid-write crash by appending 37 partial garbage bytes to the final segment:
        let segs = log.segment_paths().unwrap();
        let last_seg = segs.last().unwrap().clone();
        let good_len = fs::metadata(&last_seg).unwrap().len();
        {
            let mut f = fs::OpenOptions::new().append(true).open(&last_seg).unwrap();
            f.write_all(&[0xDE; 37]).unwrap();
            f.sync_all().unwrap();
        }
        assert_eq!(fs::metadata(&last_seg).unwrap().len(), good_len + 37);

        // Re-opening under the real seed cleanly recovers and truncates the 37 torn bytes!
        let reopened = EncryptedSegmentedLog::open_with_segment_cap(
            &base,
            &seed,
            "XCR.TEST.HISTORY.V1",
            8 * 1024,
        )
        .unwrap();
        assert_eq!(fs::metadata(&last_seg).unwrap().len(), good_len);
        assert_eq!(reopened.total_records().unwrap(), 20);

        // Subsequent append continues monotonically at seq 20:
        let seq20 = reopened.append(b"entry-0020").unwrap();
        assert_eq!(seq20, 20);
        let tail = reopened.read_tail(2).unwrap();
        assert_eq!(tail[0].payload, b"entry-0019");
        assert_eq!(tail[1].payload, b"entry-0020");

        // Compaction filters out even entries while preserving odd entries and next_seq = 21:
        let kept = reopened.compact_with_filter(|r| r.seq % 2 == 1).unwrap();
        assert_eq!(kept, 10);
        assert_eq!(reopened.total_records().unwrap(), 10);
        let seq21 = reopened.append(b"entry-0021").unwrap();
        assert_eq!(seq21, 21);
        let found = reopened
            .find_last(|r| r.payload == b"entry-0019")
            .unwrap()
            .unwrap();
        assert_eq!(found.seq, 19);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loose_permission_segment_is_refused_with_permission_denied() {
        let dir = scratch("perm_refuse");
        let base = dir.join("perm.log");
        let store = SegmentedOwnerOnlyStore::open(&base).unwrap();
        store.append_record(b"hello").unwrap();
        let seg0 = store.segment_paths().unwrap()[0].clone();

        // Replace segment with a plain (non-owner-only) file:
        let saved = fs::read(&seg0).unwrap();
        fs::remove_file(&seg0).unwrap();
        fs::write(&seg0, &saved).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&seg0, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(any(unix, windows))]
        {
            let err = SegmentedOwnerOnlyStore::open(&base).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_uses_non_overlapping_generations_and_recovers_losslessly_from_mid_compaction_crashes()
     {
        let dir = scratch("compact_crash_sim");
        let base = dir.join("wallet.receipts");
        let seed = [0x37u8; 32];
        let domain = "XCR.TEST.COMPACT.CRASH.V1";
        let seg_cap = MIN_SEGMENT_BYTES; // 4 KiB segments so 40 records span multiple segments.

        let log =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, seg_cap).unwrap();
        for i in 0..40u64 {
            let mut payload = vec![(i as u8).wrapping_add(1); 300];
            payload[0..8].copy_from_slice(&i.to_le_bytes());
            assert_eq!(log.append(&payload).unwrap(), i);
        }

        let old_seg_paths = log.segment_paths().unwrap();
        assert!(
            old_seg_paths.len() >= 3,
            "expected >= 3 rolling segments before compaction, got {}",
            old_seg_paths.len()
        );
        let old_ids: Vec<u64> = log
            .store()
            .segment_metas()
            .unwrap()
            .into_iter()
            .map(|m| m.segment_id)
            .collect();
        let max_old_id = *old_ids.last().unwrap();
        let old_records: Vec<(u64, Vec<u8>)> = log
            .iter()
            .unwrap()
            .map(|r| {
                let r = r.unwrap();
                (r.seq, r.payload)
            })
            .collect();
        assert_eq!(old_records.len(), 40);

        // Snapshot all old segment files AND the old generation manifest BEFORE compaction.
        let saved_old_segs: Vec<(PathBuf, Vec<u8>)> = old_seg_paths
            .iter()
            .map(|p| (p.clone(), fs::read(p).unwrap()))
            .collect();
        let idx_path = index_path_for(&base);
        let saved_old_idx = fs::read(&idx_path).unwrap();

        // Run a real compaction keeping only records with `seq % 3 == 0` (14 records: 0, 3, ..., 39).
        let kept = log.compact_with_filter(|r| r.seq % 3 == 0).unwrap();
        assert_eq!(kept, 14);

        let new_seg_paths = log.segment_paths().unwrap();
        let new_ids: Vec<u64> = log
            .store()
            .segment_metas()
            .unwrap()
            .into_iter()
            .map(|m| m.segment_id)
            .collect();
        // STRICT NON-OVERLAP: every new generation segment ID is strictly greater than every old ID!
        assert!(
            new_ids.iter().all(|&id| id > max_old_id),
            "new generation IDs {new_ids:?} must strictly exceed old max ID {max_old_id}"
        );
        for old_p in &old_seg_paths {
            assert!(
                !old_p.exists(),
                "superseded old segment {} must be unlinked after commit",
                old_p.display()
            );
        }
        let new_records: Vec<(u64, Vec<u8>)> = log
            .iter()
            .unwrap()
            .map(|r| {
                let r = r.unwrap();
                (r.seq, r.payload)
            })
            .collect();
        assert_eq!(new_records.len(), 14);
        assert_eq!(log.store().next_seq().unwrap(), 40);

        // Snapshot the committed new generation files + new manifest for crash simulations.
        let saved_new_segs: Vec<(PathBuf, Vec<u8>)> = new_seg_paths
            .iter()
            .map(|p| (p.clone(), fs::read(p).unwrap()))
            .collect();
        let saved_new_idx = fs::read(&idx_path).unwrap();

        // -------------------------------------------------------------------------------------- //
        // CRASH SIMULATION A: Crash BEFORE manifest swap!                                        //
        // Disk contains: complete OLD generation segments + OLD manifest + orphaned (complete    //
        // AND truncated/torn) NEW-generation segments.                                           //
        // -------------------------------------------------------------------------------------- //
        for (p, bytes) in &saved_old_segs {
            write_owner_only_file(p, bytes).unwrap();
        }
        for (idx_i, (p, bytes)) in saved_new_segs.iter().enumerate() {
            // Simulate a partially written orphan on the final new-gen segment!
            let slice = if idx_i + 1 == saved_new_segs.len() && bytes.len() > SEGMENT_HEADER_LEN + 7
            {
                &bytes[..SEGMENT_HEADER_LEN + 7]
            } else {
                bytes.as_slice()
            };
            write_owner_only_file(p, slice).unwrap();
        }
        write_owner_only_file(&idx_path, &saved_old_idx).unwrap();

        // Wrong key during crashed state MUST fail closed and NEVER delete any file!
        assert_eq!(
            EncryptedSegmentedLog::open_with_segment_cap(&base, &[0xFF; 32], domain, seg_cap)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(saved_old_segs[0].0.exists());
        assert!(saved_new_segs[0].0.exists());

        // Real key recovers 100% lossless COMPLETE OLD GENERATION and sweeps orphaned new segments!
        let recovered_old =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, seg_cap).unwrap();
        let got_old: Vec<(u64, Vec<u8>)> = recovered_old
            .iter()
            .unwrap()
            .map(|r| {
                let r = r.unwrap();
                (r.seq, r.payload)
            })
            .collect();
        assert_eq!(got_old, old_records);
        assert_eq!(recovered_old.total_records().unwrap(), 40);
        assert_eq!(recovered_old.store().next_seq().unwrap(), 40);
        for (new_p, _) in &saved_new_segs {
            assert!(
                !new_p.exists(),
                "orphaned uncommitted new-gen segment {} must be swept on recovery",
                new_p.display()
            );
        }

        // -------------------------------------------------------------------------------------- //
        // CRASH SIMULATION B: Crash AFTER manifest swap, BEFORE unlinking old segments!          //
        // Disk contains: STALE OLD generation segments + complete NEW generation segments +      //
        // NEW manifest.                                                                          //
        // -------------------------------------------------------------------------------------- //
        for (p, bytes) in &saved_old_segs {
            write_owner_only_file(p, bytes).unwrap();
        }
        for (p, bytes) in &saved_new_segs {
            write_owner_only_file(p, bytes).unwrap();
        }
        write_owner_only_file(&idx_path, &saved_new_idx).unwrap();

        // Real key recovers 100% lossless COMPLETE NEW GENERATION and sweeps stale old segments!
        let recovered_new =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, seg_cap).unwrap();
        let got_new: Vec<(u64, Vec<u8>)> = recovered_new
            .iter()
            .unwrap()
            .map(|r| {
                let r = r.unwrap();
                (r.seq, r.payload)
            })
            .collect();
        assert_eq!(got_new, new_records);
        assert_eq!(recovered_new.total_records().unwrap(), 14);
        assert_eq!(recovered_new.store().next_seq().unwrap(), 40);
        for (old_p, _) in &saved_old_segs {
            assert!(
                !old_p.exists(),
                "stale superseded old-gen segment {} must be swept after manifest commit",
                old_p.display()
            );
        }

        // Subsequent append after crash recovery continues strictly monotonically at seq 40!
        assert_eq!(recovered_new.append(b"post-recovery-40").unwrap(), 40);
        assert_eq!(recovered_new.total_records().unwrap(), 15);
        assert_eq!(
            recovered_new.read_tail(1).unwrap()[0].payload,
            b"post-recovery-40"
        );

        // -------------------------------------------------------------------------------------- //
        // LEGACY COMPATIBILITY: Store without `.seg.idx` upgrades cleanly on open & compacts.    //
        // -------------------------------------------------------------------------------------- //
        fs::remove_file(&idx_path).unwrap();
        let upgraded =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, seg_cap).unwrap();
        assert!(idx_path.exists());
        assert_eq!(upgraded.total_records().unwrap(), 15);
        assert_eq!(upgraded.compact_with_filter(|_| false).unwrap(), 0);
        assert_eq!(upgraded.total_records().unwrap(), 0);
        assert_eq!(upgraded.store().next_seq().unwrap(), 41);
        assert_eq!(upgraded.append(b"after-empty-compact").unwrap(), 41);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecars_codec_wire_format_is_bit_identical_on_disk() {
        let dir = scratch("sidecar_compat");
        let base = dir.join("wire.log");
        let key = ZeroizingSeed::new([0x5Cu8; 32]);
        let domain = "XCR.TEST.WIRE.COMPAT.V1";
        let store =
            SegmentedOwnerOnlyStore::open_encrypted(&base, domain, key.clone(), 8 * 1024).unwrap();
        store.append_record(b"record-zero").unwrap();
        let seg0_path = store.segment_paths().unwrap()[0].clone();
        let raw_seg = fs::read(&seg0_path).unwrap();
        let raw_idx = fs::read(index_path_for(&base)).unwrap();

        let hdr: [u8; SEGMENT_HEADER_LEN] = raw_seg[..SEGMENT_HEADER_LEN].try_into().unwrap();
        let decoded_hdr =
            proto_sidecars::decode_segment_header(&hdr, 0, Some(key.as_bytes()), domain).unwrap();
        assert_eq!(decoded_hdr.segment_id, 0);
        assert_eq!(decoded_hdr.first_seq, 0);

        let decoded_frame = proto_sidecars::decode_segment_frame(
            &raw_seg[SEGMENT_HEADER_LEN..],
            Some(key.as_bytes()),
            domain,
            0,
            store.max_record_bytes(),
        )
        .unwrap();
        assert_eq!(decoded_frame.seq, 0);
        assert_eq!(decoded_frame.payload, b"record-zero");

        let decoded_idx =
            proto_sidecars::decode_segment_index(&raw_idx, Some(key.as_bytes()), domain).unwrap();
        assert_eq!(decoded_idx.segments.len(), 1);
        assert_eq!(decoded_idx.segments[0].segment_id, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_manifest_rejects_strictly_higher_but_overlapping_first_seq_rb1_low_04() {
        let dir = scratch("rb1_low_04_overlap");
        let base = dir.join("history.log");
        let seed = [0x6Bu8; 32];
        let domain = "XCR.TEST.RB1.LOW04.V1";
        let seg_cap = 64 * 1024;

        // Generation 1: single segment 0 holding sequences 0..10 (first_seq = 0, next_seq = 10).
        let log =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, seg_cap).unwrap();
        for i in 0u64..10 {
            log.append(format!("rec-{i}").as_bytes()).unwrap();
        }
        let old_seg_paths = log.store().segment_paths().unwrap();
        assert_eq!(old_seg_paths.len(), 1);
        let old_seg_bytes = fs::read(&old_seg_paths[0]).unwrap();

        // Compact dropping seq 0..3 so Generation 2 segment 1 starts at first_seq = 3
        // (0 < 3 < 10 — strictly greater than seg0.first_seq, yet overlapping seg0's [0..10)!).
        assert_eq!(log.compact_with_filter(|r| r.seq >= 3).unwrap(), 7);
        let new_seg_paths = log.store().segment_paths().unwrap();
        assert_eq!(new_seg_paths.len(), 1);
        assert_ne!(new_seg_paths[0], old_seg_paths[0]);
        let new_seg_bytes = fs::read(&new_seg_paths[0]).unwrap();
        drop(log);

        // Simulate a crashed compaction with BOTH seg0 ([0..10)) and seg1 ([3..10)) on disk AND a
        // corrupted `.seg.idx` manifest. `load_authoritative_manifest_locked` MUST reject with
        // `InvalidData` without modifying or deleting any file on disk.
        write_owner_only_file(&old_seg_paths[0], &old_seg_bytes).unwrap();
        write_owner_only_file(&new_seg_paths[0], &new_seg_bytes).unwrap();
        let idx_path = index_path_for(&base);
        write_owner_only_file(&idx_path, b"corrupted-manifest-bytes").unwrap();

        let err = EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, seg_cap)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(old_seg_paths[0].exists());
        assert!(new_seg_paths[0].exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_frames_use_v2_hedged_nonces_and_read_legacy_v1_frames() {
        let key = ZeroizingSeed::new([0x7Au8; 32]);
        let domain = "XCR.TEST.HEDGED_NONCE.V2";
        let f0a = encode_frame(Some(&key), domain, 0, 0, b"payload-a").unwrap();
        let f0b = encode_frame(Some(&key), domain, 0, 0, b"payload-a").unwrap();
        let f1 = encode_frame(Some(&key), domain, 0, 1, b"payload-a").unwrap();
        let f_seg1 = encode_frame(Some(&key), domain, 1, 0, b"payload-a").unwrap();
        assert_eq!(f0a[12], RECORD_FRAME_V2);
        assert_ne!(
            f0a[16..40],
            f0b[16..40],
            "fresh OS entropy must produce distinct 24-byte hedged nonces even for identical tuples"
        );
        assert_ne!(f0a[16..40], f1[16..40]);
        assert_ne!(f0a[16..40], f_seg1[16..40]);
        assert_eq!(
            decode_and_verify_frame(&f0a, Some(&key), domain, 0, 1024)
                .unwrap()
                .payload,
            b"payload-a"
        );
        assert_eq!(
            decode_and_verify_frame(&f0b, Some(&key), domain, 0, 1024)
                .unwrap()
                .payload,
            b"payload-a"
        );

        // Legacy V1 ChaCha20-Poly1305 frames must remain readable for backward compatibility.
        let legacy_nonce = [0x13u8; 12];
        let legacy_frame = proto_sidecars::try_encode_segment_frame(
            Some(key.as_bytes()),
            domain,
            0,
            0,
            b"legacy-payload",
            Some(legacy_nonce),
        )
        .unwrap();
        let decoded = decode_and_verify_frame(&legacy_frame, Some(&key), domain, 0, 1024).unwrap();
        assert_eq!(decoded.seq, 0);
        assert_eq!(decoded.payload, b"legacy-payload");
    }

    #[test]
    fn compact_all_then_append_never_reuses_segment_or_nonce() {
        let dir = scratch("compact_all_no_reuse");
        let base = dir.join("wallet.log");
        let seed = [0x51u8; 32];
        let domain = "XCR.TEST.COMPACT_ALL.V2";

        let log =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, 8 * 1024).unwrap();
        for i in 0u64..10 {
            assert_eq!(log.append(format!("before-{i}").as_bytes()).unwrap(), i);
        }
        let segs_before = log.store().segment_metas().unwrap();
        let max_seg_before = segs_before.iter().map(|m| m.segment_id).max().unwrap();
        let first_seg_bytes = fs::read(segment_path_for(&base, segs_before[0].segment_id)).unwrap();
        let first_nonce =
            first_seg_bytes[SEGMENT_HEADER_LEN + 16..SEGMENT_HEADER_LEN + 40].to_vec();

        // Compact dropping ALL records (`compact_with_filter(|_| false)`):
        assert_eq!(log.compact_with_filter(|_| false).unwrap(), 0);
        assert_eq!(log.total_records().unwrap(), 0);
        assert_eq!(log.store().next_seq().unwrap(), 10);

        let metas_after_compact = log.store().segment_metas().unwrap();
        assert_eq!(metas_after_compact.len(), 1);
        assert!(
            metas_after_compact[0].segment_id > max_seg_before.max(10),
            "new segment_id ({}) must exceed max(max_live, max_disk, next_seq)",
            metas_after_compact[0].segment_id
        );

        // Append after full compaction continues strictly at seq 10 on the fresh segment with a
        // fresh V2 24-byte nonce:
        let seq10 = log.append(b"after-compact-all").unwrap();
        assert_eq!(seq10, 10);
        let new_seg_bytes =
            fs::read(segment_path_for(&base, metas_after_compact[0].segment_id)).unwrap();
        let new_nonce = new_seg_bytes[SEGMENT_HEADER_LEN + 16..SEGMENT_HEADER_LEN + 40].to_vec();
        assert_ne!(first_nonce, new_nonce);

        // Re-open from disk and confirm `next_seq` and the record persist cleanly:
        drop(log);
        let reopened =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, 8 * 1024).unwrap();
        assert_eq!(reopened.store().next_seq().unwrap(), 11);
        let all = reopened.store().read_all().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].seq, 10);
        assert_eq!(all[0].payload, b"after-compact-all");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_tail_truncate_rolls_to_fresh_segment() {
        let dir = scratch("torn_tail_rollover");
        let base = dir.join("torn.log");
        let seed = [0x63u8; 32];
        let domain = "XCR.TEST.TORN_ROLLOVER.V2";

        let log =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, 8 * 1024).unwrap();
        for i in 0u64..5 {
            assert_eq!(log.append(format!("msg-{i}").as_bytes()).unwrap(), i);
        }
        let segs_before = log.store().segment_metas().unwrap();
        assert_eq!(segs_before.len(), 1);
        let old_seg_id = segs_before[0].segment_id;
        let old_seg_path = segment_path_for(&base, old_seg_id);
        let good_len = fs::metadata(&old_seg_path).unwrap().len();
        drop(log);

        // Simulate a crash leaving 29 torn trailing bytes on the active segment:
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&old_seg_path)
                .unwrap();
            f.write_all(&[0xAB; 29]).unwrap();
            f.sync_all().unwrap();
        }
        assert_eq!(fs::metadata(&old_seg_path).unwrap().len(), good_len + 29);

        // Re-open truncates the 29 torn bytes AND forces rollover to a fresh segment_id:
        let reopened =
            EncryptedSegmentedLog::open_with_segment_cap(&base, &seed, domain, 8 * 1024).unwrap();
        assert_eq!(fs::metadata(&old_seg_path).unwrap().len(), good_len);
        let segs_after = reopened.store().segment_metas().unwrap();
        assert_eq!(segs_after.len(), 2);
        let fresh_seg_id = segs_after[1].segment_id;
        assert!(
            fresh_seg_id > old_seg_id.max(5),
            "torn-tail recovery must roll over to fresh segment_id > max(old_seg_id, next_seq)"
        );

        // Next append lands in the fresh segment rather than rewriting the truncated segment:
        let seq5 = reopened.append(b"after-torn-recovery").unwrap();
        assert_eq!(seq5, 5);
        assert_eq!(fs::metadata(&old_seg_path).unwrap().len(), good_len);
        let tail = reopened.read_tail(1).unwrap();
        assert_eq!(tail[0].seq, 5);
        assert_eq!(tail[0].segment_id, fresh_seg_id);
        assert_eq!(tail[0].payload, b"after-torn-recovery");

        let _ = fs::remove_dir_all(&dir);
    }
}
