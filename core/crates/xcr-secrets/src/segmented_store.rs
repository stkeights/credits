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
//!   ([`SegmentedOwnerOnlyStore::find_last`]), and crash-safe compaction
//!   ([`SegmentedOwnerOnlyStore::compact_with_filter`]).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{ct_eq_slice, domain_hash, os_random_fill};

use crate::owner_only::{
    create_owner_only_dir, is_owner_only, open_or_create_lock_file, open_private_file_ro,
    open_private_file_rw, read_owner_only_file_capped, write_owner_only_file,
};
use crate::wipe::wipe_vec;
use crate::zeroizing_seed::ZeroizingSeed;

/// Default per-segment byte cap (`4 MiB`), keeping every individual segment file well below
/// [`crate::DEFAULT_MAX_OWNER_ONLY_FILE_BYTES`] (`16 MiB`).
pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 4 * 1024 * 1024;

/// Minimum configurable per-segment byte cap (`4 KiB`).
pub const MIN_SEGMENT_BYTES: usize = 4 * 1024;

/// Hard per-segment byte cap (`15 MiB`, always strictly under `16 MiB`).
pub const HARD_MAX_SEGMENT_BYTES: usize = 15 * 1024 * 1024;

/// Magic header for each segment file (`XCRSEG01`).
pub const SEGMENT_HEADER_MAGIC: [u8; 8] = *b"XCRSEG01";

/// Magic header for the optional rebuildable segment index sidecar (`XCRSIX01`).
pub const SEGMENT_INDEX_MAGIC: [u8; 8] = *b"XCRSIX01";

/// Default domain separation tag for unconfigured [`SegmentedOwnerOnlyStore`] instances.
pub const DEFAULT_SEGMENTED_STORE_DOMAIN: &str = "XCR.SEGMENTED_STORE.V1";

const SEGMENT_HEADER_LEN: usize = 8 + 8 + 8 + 1 + 3 + 16; // 44 bytes
const FRAME_HEADER_LEN: usize = 4 + 8 + 1 + 3 + 12; // 28 bytes
const FRAME_TRAILER_LEN: usize = 16 + 4; // 20 bytes
const FRAME_OVERHEAD: usize = FRAME_HEADER_LEN + FRAME_TRAILER_LEN; // 48 bytes

const FLAG_PLAIN: u8 = 0x00;
const FLAG_AEAD: u8 = 0x01;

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

fn compact_tmp_segment_path(base_path: &Path, segment_id: u64) -> PathBuf {
    let mut name = base_path.as_os_str().to_owned();
    name.push(format!(".seg.tmp.{segment_id:06}"));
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
            .saturating_sub(SEGMENT_HEADER_LEN + FRAME_OVERHEAD)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedSegmentHeader {
    segment_id: u64,
    first_seq: u64,
    flags: u8,
}

#[derive(Clone, Debug)]
struct ParsedIndex {
    next_seq: u64,
    segments: Vec<SegmentMeta>,
}

fn header_auth_tag(
    key: Option<&ZeroizingSeed>,
    domain: &str,
    segment_id: u64,
    first_seq: u64,
    flags: u8,
) -> [u8; 16] {
    let key_bytes: &[u8] = match key {
        Some(k) => k.as_bytes(),
        None => &[],
    };
    let digest = domain_hash(
        "XCR.SEGSTORE.HDR.V1",
        &[
            key_bytes,
            domain.as_bytes(),
            &segment_id.to_le_bytes(),
            &first_seq.to_le_bytes(),
            &[flags],
        ],
    )
    .0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

fn encode_segment_header(
    key: Option<&ZeroizingSeed>,
    domain: &str,
    segment_id: u64,
    first_seq: u64,
) -> [u8; SEGMENT_HEADER_LEN] {
    let flags = if key.is_some() { FLAG_AEAD } else { FLAG_PLAIN };
    let tag = header_auth_tag(key, domain, segment_id, first_seq, flags);
    let mut out = [0u8; SEGMENT_HEADER_LEN];
    out[0..8].copy_from_slice(&SEGMENT_HEADER_MAGIC);
    out[8..16].copy_from_slice(&segment_id.to_le_bytes());
    out[16..24].copy_from_slice(&first_seq.to_le_bytes());
    out[24] = flags;
    // out[25..28] = [0; 3]
    out[28..44].copy_from_slice(&tag);
    out
}

fn decode_and_verify_segment_header(
    raw: &[u8; SEGMENT_HEADER_LEN],
    expected_segment_id: u64,
    key: Option<&ZeroizingSeed>,
    domain: &str,
) -> io::Result<ParsedSegmentHeader> {
    if raw[0..8] != SEGMENT_HEADER_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "segment header magic mismatch",
        ));
    }
    let segment_id = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
    let first_seq = u64::from_le_bytes(raw[16..24].try_into().expect("8 bytes"));
    let flags = raw[24];
    if raw[25..28] != [0, 0, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "segment header reserved bytes non-zero",
        ));
    }
    let expected_flags = if key.is_some() { FLAG_AEAD } else { FLAG_PLAIN };
    if segment_id != expected_segment_id || flags != expected_flags {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "segment header id or encryption mode mismatch",
        ));
    }
    let expected_tag = header_auth_tag(key, domain, segment_id, first_seq, flags);
    if !ct_eq_slice(&raw[28..44], &expected_tag) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "segment header authentication failed (wrong key, domain, or corrupted header)",
        ));
    }
    Ok(ParsedSegmentHeader {
        segment_id,
        first_seq,
        flags,
    })
}

fn build_frame_aad(
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    flags: u8,
    payload_len: u32,
) -> Vec<u8> {
    let db = domain.as_bytes();
    let mut aad = Vec::with_capacity(19 + 4 + db.len() + 8 + 8 + 1 + 4);
    aad.extend_from_slice(b"XCR.SEGSTORE.REC.V1");
    aad.extend_from_slice(&(db.len() as u32).to_le_bytes());
    aad.extend_from_slice(db);
    aad.extend_from_slice(&segment_id.to_le_bytes());
    aad.extend_from_slice(&record_seq.to_le_bytes());
    aad.push(flags);
    aad.extend_from_slice(&payload_len.to_le_bytes());
    aad
}

fn plain_frame_tag(
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    payload_len: u32,
    payload: &[u8],
) -> [u8; 16] {
    let digest = domain_hash(
        "XCR.SEGSTORE.PLAIN.V1",
        &[
            domain.as_bytes(),
            &segment_id.to_le_bytes(),
            &record_seq.to_le_bytes(),
            &payload_len.to_le_bytes(),
            payload,
        ],
    )
    .0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

fn encode_frame(
    key: Option<&ZeroizingSeed>,
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "record payload exceeds u32 length",
        )
    })?;
    let frame_len = u32::try_from(FRAME_OVERHEAD + payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "record frame exceeds u32 length",
        )
    })?;
    let flags = if key.is_some() { FLAG_AEAD } else { FLAG_PLAIN };
    let mut nonce = [0u8; 12];
    let mut body = payload.to_vec();
    let auth_tag = if let Some(k) = key {
        os_random_fill(&mut nonce);
        let aad = build_frame_aad(domain, segment_id, record_seq, flags, payload_len);
        seal_in_place(k.as_bytes(), &nonce, &aad, &mut body)
    } else {
        plain_frame_tag(domain, segment_id, record_seq, payload_len, &body)
    };

    let mut frame = Vec::with_capacity(frame_len as usize);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&record_seq.to_le_bytes());
    frame.push(flags);
    frame.extend_from_slice(&[0u8; 3]);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&auth_tag);
    frame.extend_from_slice(&frame_len.to_le_bytes());
    if key.is_some() {
        wipe_vec(&mut body);
    }
    Ok(frame)
}

fn decode_and_verify_frame(
    frame_bytes: &[u8],
    key: Option<&ZeroizingSeed>,
    domain: &str,
    segment_id: u64,
    max_record_bytes: usize,
) -> Option<SegmentedRecord> {
    if frame_bytes.len() < FRAME_OVERHEAD {
        return None;
    }
    let payload_len = u32::from_le_bytes(frame_bytes[0..4].try_into().ok()?) as usize;
    if payload_len > max_record_bytes {
        return None;
    }
    let expected_frame_len = FRAME_OVERHEAD.checked_add(payload_len)?;
    if frame_bytes.len() != expected_frame_len {
        return None;
    }
    let record_seq = u64::from_le_bytes(frame_bytes[4..12].try_into().ok()?);
    let flags = frame_bytes[12];
    if frame_bytes[13..16] != [0, 0, 0] {
        return None;
    }
    let expected_flags = if key.is_some() { FLAG_AEAD } else { FLAG_PLAIN };
    if flags != expected_flags {
        return None;
    }
    let nonce: [u8; 12] = frame_bytes[16..28].try_into().ok()?;
    let body_end = FRAME_HEADER_LEN + payload_len;
    let tag_end = body_end + 16;
    let tag: [u8; 16] = frame_bytes[body_end..tag_end].try_into().ok()?;
    let trailer_len =
        u32::from_le_bytes(frame_bytes[tag_end..tag_end + 4].try_into().ok()?) as usize;
    if trailer_len != expected_frame_len {
        return None;
    }

    let mut payload = frame_bytes[FRAME_HEADER_LEN..body_end].to_vec();
    if let Some(k) = key {
        let aad = build_frame_aad(domain, segment_id, record_seq, flags, payload_len as u32);
        if !open_in_place(k.as_bytes(), &nonce, &aad, &mut payload, &tag) {
            wipe_vec(&mut payload);
            return None;
        }
    } else {
        let expected_tag =
            plain_frame_tag(domain, segment_id, record_seq, payload_len as u32, &payload);
        if !ct_eq_slice(&tag, &expected_tag) {
            return None;
        }
    }
    Some(SegmentedRecord {
        seq: record_seq,
        segment_id,
        payload,
    })
}

fn index_auth_tag(key: Option<&ZeroizingSeed>, domain: &str, body: &[u8]) -> [u8; 16] {
    let key_bytes: &[u8] = match key {
        Some(k) => k.as_bytes(),
        None => &[],
    };
    let digest = domain_hash("XCR.SEGSTORE.IDX.V1", &[key_bytes, domain.as_bytes(), body]).0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

fn encode_index(key: Option<&ZeroizingSeed>, domain: &str, idx: &ParsedIndex) -> Vec<u8> {
    let flags = if key.is_some() { FLAG_AEAD } else { FLAG_PLAIN };
    let count = u32::try_from(idx.segments.len()).unwrap_or(u32::MAX);
    let mut body = Vec::with_capacity(24 + idx.segments.len() * 32 + 16);
    body.extend_from_slice(&SEGMENT_INDEX_MAGIC);
    body.push(flags);
    body.extend_from_slice(&[0u8; 3]);
    body.extend_from_slice(&count.to_le_bytes());
    body.extend_from_slice(&idx.next_seq.to_le_bytes());
    for seg in &idx.segments {
        body.extend_from_slice(&seg.segment_id.to_le_bytes());
        body.extend_from_slice(&seg.first_seq.to_le_bytes());
        body.extend_from_slice(&seg.record_count.to_le_bytes());
        body.extend_from_slice(&seg.valid_bytes.to_le_bytes());
    }
    let tag = index_auth_tag(key, domain, &body);
    body.extend_from_slice(&tag);
    body
}

fn decode_index(raw: &[u8], key: Option<&ZeroizingSeed>, domain: &str) -> Option<ParsedIndex> {
    if raw.len() < 24 + 16 || raw[0..8] != SEGMENT_INDEX_MAGIC {
        return None;
    }
    let split = raw.len() - 16;
    let body = &raw[..split];
    let tag = &raw[split..];
    let expected_tag = index_auth_tag(key, domain, body);
    if !ct_eq_slice(tag, &expected_tag) {
        return None;
    }
    let expected_flags = if key.is_some() { FLAG_AEAD } else { FLAG_PLAIN };
    if body[8] != expected_flags || body[9..12] != [0, 0, 0] {
        return None;
    }
    let count = u32::from_le_bytes(body[12..16].try_into().ok()?) as usize;
    let next_seq = u64::from_le_bytes(body[16..24].try_into().ok()?);
    let expected_len = 24usize.checked_add(count.checked_mul(32)?)?;
    if body.len() != expected_len {
        return None;
    }
    let mut segments = Vec::with_capacity(count);
    let mut pos = 24;
    for _ in 0..count {
        let segment_id = u64::from_le_bytes(body[pos..pos + 8].try_into().ok()?);
        let first_seq = u64::from_le_bytes(body[pos + 8..pos + 16].try_into().ok()?);
        let record_count = u64::from_le_bytes(body[pos + 16..pos + 24].try_into().ok()?);
        let valid_bytes = u64::from_le_bytes(body[pos + 24..pos + 32].try_into().ok()?);
        segments.push(SegmentMeta {
            segment_id,
            first_seq,
            record_count,
            valid_bytes,
        });
        pos += 32;
    }
    Some(ParsedIndex { next_seq, segments })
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

    /// Returns all rolling segment file paths currently backing this store, ordered oldest-first.
    pub fn segment_paths(&self) -> io::Result<Vec<PathBuf>> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        Ok(discover_segments(&self.base_path)?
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

    /// Total byte size across all rolling segment files on disk.
    pub fn total_bytes(&self) -> io::Result<u64> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        let mut total = 0u64;
        for (_, path) in discover_segments(&self.base_path)? {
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

        let segments = discover_segments(&self.base_path)?;
        let (mut active_seg_id, mut active_path, mut active_size, mut next_seq, mut active_file) =
            if let Some((last_id, last_path)) = segments.last().cloned() {
                let (size, seq) = self.inspect_active_tail_o1_locked(last_id, &last_path)?;
                let mut f = open_private_file_rw(&last_path)?;
                f.seek(SeekFrom::Start(size))?;
                (last_id, last_path, size, seq, f)
            } else {
                let seg_id = 0u64;
                let path = segment_path_for(&self.base_path, seg_id);
                let header =
                    encode_segment_header(self.aead_key.as_ref(), &self.config.domain, seg_id, 0);
                write_owner_only_file(&path, &header)?;
                let mut f = open_private_file_rw(&path)?;
                f.seek(SeekFrom::Start(SEGMENT_HEADER_LEN as u64))?;
                (seg_id, path, SEGMENT_HEADER_LEN as u64, 0u64, f)
            };

        let mut assigned = Vec::with_capacity(payloads.len());
        let mut rolled = false;
        let max_seg_u64 = self.config.max_segment_bytes as u64;

        for payload in payloads {
            let frame_len = (FRAME_OVERHEAD + payload.len()) as u64;
            if active_size > SEGMENT_HEADER_LEN as u64
                && active_size.saturating_add(frame_len) > max_seg_u64
            {
                if self.config.sync_on_append {
                    active_file.sync_data()?;
                }
                drop(active_file);
                let new_seg_id = active_seg_id.checked_add(1).ok_or_else(|| {
                    io::Error::other("segmented store segment_id space exhausted")
                })?;
                let new_path = segment_path_for(&self.base_path, new_seg_id);
                let header = encode_segment_header(
                    self.aead_key.as_ref(),
                    &self.config.domain,
                    new_seg_id,
                    next_seq,
                );
                write_owner_only_file(&new_path, &header)?;
                let mut f = open_private_file_rw(&new_path)?;
                f.seek(SeekFrom::Start(SEGMENT_HEADER_LEN as u64))?;
                active_seg_id = new_seg_id;
                active_path = new_path;
                active_size = SEGMENT_HEADER_LEN as u64;
                active_file = f;
                rolled = true;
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
            active_file.sync_data()?;
        }
        drop(active_file);
        let _ = &active_path;

        // Refresh the compact index sidecar ONLY on segment rollover so steady-state appends
        // remain pure O(1) single-segment writes with zero sidecar rewrite overhead.
        if rolled {
            let _ = self.rebuild_and_write_index_locked();
        }

        Ok(assigned)
    }

    /// Streams all authenticated records in chronological (`seq`) order with `O(1)` memory per
    /// record (loads one segment at a time rather than the entire store).
    pub fn iter_records(&self) -> io::Result<SegmentedRecordIter> {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        let segments = discover_segments(&self.base_path)?;
        // Validate ownership and headers of discovered segments upfront so wrong keys fail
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
        let segments = discover_segments(&self.base_path)?;
        let mut collected_rev = Vec::with_capacity(limit.min(1024));

        for (idx_from_start, &(seg_id, ref path)) in segments.iter().enumerate().rev() {
            let is_last = idx_from_start + 1 == segments.len();
            let valid_len = if is_last {
                let (valid, _) = self.inspect_active_tail_o1_locked(seg_id, path)?;
                valid
            } else {
                open_private_file_ro(path)?.metadata()?.len()
            };
            let mut f = open_private_file_ro(path)?;
            let _hdr = self.read_and_verify_header(&mut f, seg_id)?;
            let mut pos = valid_len;
            while pos > SEGMENT_HEADER_LEN as u64 && collected_rev.len() < limit {
                if pos < (SEGMENT_HEADER_LEN + FRAME_OVERHEAD) as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt frame trailer in segmented store",
                    ));
                }
                f.seek(SeekFrom::Start(pos - 4))?;
                let mut len_buf = [0u8; 4];
                f.read_exact(&mut len_buf)?;
                let frame_len = u32::from_le_bytes(len_buf) as u64;
                if frame_len < FRAME_OVERHEAD as u64
                    || frame_len > (FRAME_OVERHEAD + self.max_record_bytes()) as u64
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
        let segments = discover_segments(&self.base_path)?;

        for (idx_from_start, &(seg_id, ref path)) in segments.iter().enumerate().rev() {
            let is_last = idx_from_start + 1 == segments.len();
            let valid_len = if is_last {
                let (valid, _) = self.inspect_active_tail_o1_locked(seg_id, path)?;
                valid
            } else {
                open_private_file_ro(path)?.metadata()?.len()
            };
            let mut f = open_private_file_ro(path)?;
            let _hdr = self.read_and_verify_header(&mut f, seg_id)?;
            let mut pos = valid_len;
            while pos > SEGMENT_HEADER_LEN as u64 {
                if pos < (SEGMENT_HEADER_LEN + FRAME_OVERHEAD) as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt frame trailer in segmented store",
                    ));
                }
                f.seek(SeekFrom::Start(pos - 4))?;
                let mut len_buf = [0u8; 4];
                f.read_exact(&mut len_buf)?;
                let frame_len = u32::from_le_bytes(len_buf) as u64;
                if frame_len < FRAME_OVERHEAD as u64
                    || frame_len > (FRAME_OVERHEAD + self.max_record_bytes()) as u64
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
    /// Streams existing segments, writes retained records (preserving their original `seq`) into
    /// freshly packed owner-only segments `000000..`, atomically replaces old segments, removes
    /// obsolete segments, and updates the index sidecar while preserving monotonic `next_seq`.
    /// Returns the number of retained records.
    pub fn compact_with_filter<F>(&self, mut keep: F) -> io::Result<u64>
    where
        F: FnMut(&SegmentedRecord) -> bool,
    {
        let proc_mtx = process_mutex_for(&self.base_path);
        let _lock = self.acquire_lock(&proc_mtx)?;
        cleanup_stale_compact_temps(&self.base_path);

        let old_segments = discover_segments(&self.base_path)?;
        if old_segments.is_empty() {
            return Ok(0);
        }
        let prev_next_seq = self.resolve_next_seq_o1_locked()?;

        let max_seg_u64 = self.config.max_segment_bytes as u64;
        let mut new_metas: Vec<SegmentMeta> = Vec::new();
        let mut tmp_paths: Vec<(u64, PathBuf)> = Vec::new();
        let mut kept_total = 0u64;

        let mut cur_seg_id = 0u64;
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
                    let frame_len = (FRAME_OVERHEAD + rec.payload.len()) as u64;
                    let need_new_seg = cur_file.is_none()
                        || (cur_bytes > SEGMENT_HEADER_LEN as u64
                            && cur_bytes.saturating_add(frame_len) > max_seg_u64);
                    if need_new_seg {
                        if let Some(prev_f) = cur_file.take() {
                            prev_f.sync_all()?;
                            new_metas.push(SegmentMeta {
                                segment_id: cur_seg_id,
                                first_seq: cur_first_seq,
                                record_count: cur_records,
                                valid_bytes: cur_bytes,
                            });
                            cur_seg_id += 1;
                        }
                        let tmp_path = compact_tmp_segment_path(&self.base_path, cur_seg_id);
                        let header = encode_segment_header(
                            self.aead_key.as_ref(),
                            &self.config.domain,
                            cur_seg_id,
                            rec.seq,
                        );
                        write_owner_only_file(&tmp_path, &header)?;
                        let mut nf = open_private_file_rw(&tmp_path)?;
                        nf.seek(SeekFrom::Start(SEGMENT_HEADER_LEN as u64))?;
                        tmp_paths.push((cur_seg_id, tmp_path));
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
                    let nf = cur_file.as_mut().expect("opened above");
                    nf.write_all(&frame)?;
                    cur_bytes = cur_bytes.saturating_add(frame.len() as u64);
                    cur_records += 1;
                    kept_total += 1;
                    max_kept_next_seq = max_kept_next_seq.max(rec.seq.saturating_add(1));
                }
            }

            if let Some(prev_f) = cur_file.take() {
                prev_f.sync_all()?;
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
                    let tail_seg_id = cur_seg_id + 1;
                    let tmp_path = compact_tmp_segment_path(&self.base_path, tail_seg_id);
                    let header = encode_segment_header(
                        self.aead_key.as_ref(),
                        &self.config.domain,
                        tail_seg_id,
                        prev_next_seq,
                    );
                    write_owner_only_file(&tmp_path, &header)?;
                    tmp_paths.push((tail_seg_id, tmp_path));
                    new_metas.push(SegmentMeta {
                        segment_id: tail_seg_id,
                        first_seq: prev_next_seq,
                        record_count: 0,
                        valid_bytes: SEGMENT_HEADER_LEN as u64,
                    });
                }
            } else {
                // All records were filtered out: write a single empty segment preserving
                // `first_seq = prev_next_seq` so sequence numbers never regress.
                let tmp_path = compact_tmp_segment_path(&self.base_path, 0);
                let header = encode_segment_header(
                    self.aead_key.as_ref(),
                    &self.config.domain,
                    0,
                    prev_next_seq,
                );
                write_owner_only_file(&tmp_path, &header)?;
                tmp_paths.push((0, tmp_path));
                new_metas.push(SegmentMeta {
                    segment_id: 0,
                    first_seq: prev_next_seq,
                    record_count: 0,
                    valid_bytes: SEGMENT_HEADER_LEN as u64,
                });
            }
            Ok(())
        })();

        if let Err(e) = write_result {
            for (_, p) in &tmp_paths {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }

        // Atomically rename staged segments into place and delete obsolete old segments.
        let mut kept_ids = std::collections::BTreeSet::new();
        for (new_id, tmp_path) in &tmp_paths {
            let final_path = segment_path_for(&self.base_path, *new_id);
            xcr_durable_fs::rename_durably(tmp_path, &final_path)?;
            kept_ids.insert(*new_id);
        }
        for (old_id, old_path) in &old_segments {
            if !kept_ids.contains(old_id) {
                let _ = fs::remove_file(old_path);
            }
        }
        let dir = parent_dir_of(&self.base_path);
        let _ = xcr_durable_fs::sync_dir(dir);

        let new_next_seq = prev_next_seq;
        let idx = ParsedIndex {
            next_seq: new_next_seq,
            segments: new_metas,
        };
        let encoded_idx = encode_index(self.aead_key.as_ref(), &self.config.domain, &idx);
        write_owner_only_file(&index_path_for(&self.base_path), &encoded_idx)?;

        Ok(kept_total)
    }

    fn read_and_verify_header(
        &self,
        f: &mut File,
        expected_segment_id: u64,
    ) -> io::Result<ParsedSegmentHeader> {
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
        if offset.saturating_add(FRAME_OVERHEAD as u64) > file_len {
            return Ok(FrameRead::TornOrCorrupt);
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut hdr_len = [0u8; 4];
        f.read_exact(&mut hdr_len)?;
        let payload_len = u32::from_le_bytes(hdr_len) as usize;
        if payload_len > self.max_record_bytes() {
            return Ok(FrameRead::TornOrCorrupt);
        }
        let Some(frame_len) = FRAME_OVERHEAD.checked_add(payload_len) else {
            return Ok(FrameRead::TornOrCorrupt);
        };
        let Some(next_offset) = offset.checked_add(frame_len as u64) else {
            return Ok(FrameRead::TornOrCorrupt);
        };
        if next_offset > file_len {
            return Ok(FrameRead::TornOrCorrupt);
        }
        let mut frame_buf = vec![0u8; frame_len];
        frame_buf[0..4].copy_from_slice(&hdr_len);
        f.read_exact(&mut frame_buf[4..])?;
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
            rw.sync_all()?;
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
    /// tail is torn. Returns `(valid_bytes, next_seq)`.
    fn inspect_active_tail_o1_locked(&self, seg_id: u64, path: &Path) -> io::Result<(u64, u64)> {
        let mut f = open_private_file_ro(path)?;
        let hdr = self.read_and_verify_header(&mut f, seg_id)?;
        let file_len = f.metadata()?.len();
        if file_len == SEGMENT_HEADER_LEN as u64 {
            return Ok((file_len, hdr.first_seq));
        }
        if file_len >= (SEGMENT_HEADER_LEN + FRAME_OVERHEAD) as u64 {
            f.seek(SeekFrom::Start(file_len - 4))?;
            let mut len_buf = [0u8; 4];
            if f.read_exact(&mut len_buf).is_ok() {
                let frame_len = u32::from_le_bytes(len_buf) as u64;
                if frame_len >= FRAME_OVERHEAD as u64
                    && frame_len <= (FRAME_OVERHEAD + self.max_record_bytes()) as u64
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
                        return Ok((file_len, rec.seq.saturating_add(1)));
                    }
                }
            }
        }
        drop(f);
        // Active segment has a torn tail: recover by scanning just this <= 4 MiB segment.
        let (meta, next_seq, _) = self.scan_segment_full_locked(seg_id, path, true)?;
        Ok((meta.valid_bytes, next_seq))
    }

    fn resolve_next_seq_o1_locked(&self) -> io::Result<u64> {
        let segments = discover_segments(&self.base_path)?;
        let Some((last_id, last_path)) = segments.last() else {
            return Ok(0);
        };
        let (_, next_seq) = self.inspect_active_tail_o1_locked(*last_id, last_path)?;
        Ok(next_seq)
    }

    /// Validates headers of all segments (refusing wrong keys and loose permissions) and recovers
    /// any torn tail on the final active segment.
    fn recover_and_validate_locked(&self) -> io::Result<u64> {
        let segments = discover_segments(&self.base_path)?;
        if segments.is_empty() {
            return Ok(0);
        }
        // Check ownership + header authentication on every segment first (fast: 44 B/segment).
        for &(seg_id, ref path) in &segments {
            let mut f = open_private_file_ro(path)?;
            let _ = self.read_and_verify_header(&mut f, seg_id)?;
        }
        let (last_id, last_path) = segments.last().expect("non-empty");
        let (_, _, torn) = self.scan_segment_full_locked(*last_id, last_path, true)?;
        Ok(torn)
    }

    fn rebuild_and_write_index_locked(&self) -> io::Result<ParsedIndex> {
        let segments = discover_segments(&self.base_path)?;
        let mut metas = Vec::with_capacity(segments.len());
        let mut next_seq = 0u64;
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
        let encoded = encode_index(self.aead_key.as_ref(), &self.config.domain, &idx);
        write_owner_only_file(&index_path_for(&self.base_path), &encoded)?;
        Ok(idx)
    }

    fn load_or_rebuild_index_locked(&self) -> io::Result<ParsedIndex> {
        let segments = discover_segments(&self.base_path)?;
        if segments.is_empty() {
            return Ok(ParsedIndex {
                next_seq: 0,
                segments: Vec::new(),
            });
        }
        let idx_path = index_path_for(&self.base_path);
        if let Ok(raw) = read_owner_only_file_capped(&idx_path, MAX_INDEX_FILE_BYTES)
            && let Some(parsed) = decode_index(&raw, self.aead_key.as_ref(), &self.config.domain)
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
            let f = self.current_file.as_mut().expect("opened above");
            if self.current_offset.saturating_add(FRAME_OVERHEAD as u64) > self.current_len {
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
            let mut len_buf = [0u8; 4];
            if let Err(e) = f.read_exact(&mut len_buf) {
                self.current_file = None;
                return Some(Err(e));
            }
            let payload_len = u32::from_le_bytes(len_buf) as usize;
            let frame_len = match FRAME_OVERHEAD.checked_add(payload_len) {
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
            frame_buf[0..4].copy_from_slice(&len_buf);
            if let Err(e) = f.read_exact(&mut frame_buf[4..]) {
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
/// Each record is individually AEAD-sealed with a fresh OS-random 96-bit nonce and AAD bound to
/// `(domain, segment_id, record_seq)`, so no single segment ever exceeds `4 MiB` and appending
/// takes `O(1)` time without rewriting earlier records.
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
}
