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

//! Immutable, copy-on-write, disk-backed paged ledger checkpoints (`XCRSNP01`, `[S2-EXIST-4]`).
//!
//! Replaces multi-hundred-GB in-RAM `Vec<SyncItem>` + `OnceLock<SyncPages>` snapshot clones with
//! a streaming disk writer ([`StreamingSnapshotWriter`]) and an `O(1)`-RAM immutable checkpoint
//! handle ([`DiskSnapshotHandle`]) backed by a fixed-stride 44-byte on-disk page index.
//!
//! - Writing a 144 GB snapshot uses strictly `O(page_size)` (~64 KiB) RAM.
//! - Holding a pinned [`DiskSnapshotHandle`] uses `O(1)` (~200 bytes) RAM regardless of ledger
//!   size, allowing `xcr-node` (`CW3`) to keep snapshots pinned for syncing peers for hours
//!   without RAM bloat or eviction livelock.
//! - Serving a `SyncChunkRequest` page via [`DiskSnapshotHandle::read_page`] performs a single
//!   indexed seek + SHA3-256 page verification in `O(page_size)` RAM.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_crypto::{Sha3_256, sha3_256};
use xcr_durable_fs::{open_unique_sibling_tmp, rename_durably};
use xcr_primitives::{Amount, EpochId, Hash32};

/// Magic footer identifying an immutable disk-backed paged snapshot (`XCRSNP01`).
pub const DISK_SNAPSHOT_MAGIC: [u8; 8] = *b"XCRSNP01";

/// Default target snapshot page payload size (`48 KiB`, aligned with `MAX_SYNC_PAGE_BYTES`).
pub const DEFAULT_SNAPSHOT_PAGE_BYTES: usize = 48 * 1024;

/// Fixed byte size of one on-disk page index entry:
/// `offset (8) + len (4) + sha3_256 (32) = 44 bytes`.
const PAGE_INDEX_ENTRY_BYTES: usize = 8 + 4 + 32;

/// Fixed byte size of the EOF snapshot trailer:
/// `header_offset (8) + page_index_offset (8) + page_count (8) + snapshot_digest (32) + magic (8) = 64 bytes`.
const SNAPSHOT_TRAILER_BYTES: usize = 8 * 3 + 32 + 8;

/// Upper bound on encoded `DiskSnapshotHeader` metadata (`1 MiB`).
const MAX_SNAPSHOT_HEADER_BYTES: u64 = 1024 * 1024;
/// Upper bound on a single snapshot page payload (`16 MiB`).
const MAX_SNAPSHOT_PAGE_BYTES: u32 = 16 * 1024 * 1024;

/// Immutable metadata header committed inside an `XCRSNP01` checkpoint file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskSnapshotHeader {
    pub epoch: EpochId,
    pub state_root: Hash32,
    pub state_commitment_bytes: Vec<u8>,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub item_count: u64,
    pub page_count: u64,
    pub total_payload_bytes: u64,
    pub page_size_bytes: u32,
    pub snapshot_digest: Hash32,
}

impl DiskSnapshotHeader {
    fn encode_body(&self) -> io::Result<Vec<u8>> {
        let comm_len = u32::try_from(self.state_commitment_bytes.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "state_commitment_bytes exceeds u32",
            )
        })?;
        let mut out = Vec::with_capacity(128 + self.state_commitment_bytes.len());
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(self.state_root.as_bytes());
        out.extend_from_slice(&comm_len.to_le_bytes());
        out.extend_from_slice(&self.state_commitment_bytes);
        out.extend_from_slice(&self.circulating_supply.bits().to_le_bytes());
        out.extend_from_slice(&self.total_burned.bits().to_le_bytes());
        out.extend_from_slice(&self.item_count.to_le_bytes());
        out.extend_from_slice(&self.page_count.to_le_bytes());
        out.extend_from_slice(&self.total_payload_bytes.to_le_bytes());
        out.extend_from_slice(&self.page_size_bytes.to_le_bytes());
        Ok(out)
    }

    fn decode_body(bytes: &[u8], snapshot_digest: Hash32) -> io::Result<Self> {
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> io::Result<&[u8]> {
            let end = pos
                .checked_add(n)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header overflow"))?;
            let s = bytes
                .get(*pos..end)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated header"))?;
            *pos = end;
            Ok(s)
        };
        let epoch = EpochId(u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap()));
        let state_root = Hash32::from_bytes(take(&mut pos, 32)?.try_into().unwrap());
        let comm_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        if comm_len > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "state_commitment_bytes exceeds 4 KiB bound",
            ));
        }
        let state_commitment_bytes = take(&mut pos, comm_len)?.to_vec();
        let circulating_supply =
            Amount::from_bits(u128::from_le_bytes(take(&mut pos, 16)?.try_into().unwrap()));
        let total_burned =
            Amount::from_bits(u128::from_le_bytes(take(&mut pos, 16)?.try_into().unwrap()));
        let item_count = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let page_count = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let total_payload_bytes = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let page_size_bytes = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap());
        if pos != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in snapshot header",
            ));
        }
        Ok(Self {
            epoch,
            state_root,
            state_commitment_bytes,
            circulating_supply,
            total_burned,
            item_count,
            page_count,
            total_payload_bytes,
            page_size_bytes,
            snapshot_digest,
        })
    }
}

/// Streaming, bounded-RAM builder for an immutable `XCRSNP01` paged snapshot file.
///
/// Buffers at most one page (`page_size_bytes`) in RAM and streams page index entries to a
/// sibling temporary index file so even multi-hundred-GB checkpoints use `O(64 KiB)` RAM.
pub struct StreamingSnapshotWriter {
    dest_path: PathBuf,
    data_tmp_path: PathBuf,
    index_tmp_path: PathBuf,
    data_writer: BufWriter<File>,
    index_writer: BufWriter<File>,
    page_buf: Vec<u8>,
    page_size_bytes: usize,
    bytes_written: u64,
    total_payload_bytes: u64,
    item_count: u64,
    page_count: u64,
    digest_hasher: Sha3_256,
    epoch: EpochId,
    state_root: Hash32,
    state_commitment_bytes: Vec<u8>,
    circulating_supply: Amount,
    total_burned: Amount,
    finished: bool,
}

impl StreamingSnapshotWriter {
    /// Creates a new streaming snapshot writer that will atomically publish `dest_path` on
    /// [`Self::finish`].
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        dest_path: impl AsRef<Path>,
        epoch: EpochId,
        state_root: Hash32,
        state_commitment_bytes: Vec<u8>,
        circulating_supply: Amount,
        total_burned: Amount,
        page_size_bytes: usize,
    ) -> io::Result<Self> {
        let dest_path = dest_path.as_ref().to_path_buf();
        if let Some(parent) = dest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let page_size_bytes = page_size_bytes.clamp(1024, MAX_SNAPSHOT_PAGE_BYTES as usize);
        let (data_file, data_tmp_path) = open_unique_sibling_tmp(&dest_path)?;
        let idx_base = {
            let mut s = dest_path.as_os_str().to_owned();
            s.push(".idx");
            PathBuf::from(s)
        };
        let (idx_file, index_tmp_path) = match open_unique_sibling_tmp(&idx_base) {
            Ok(pair) => pair,
            Err(e) => {
                drop(data_file);
                let _ = fs::remove_file(&data_tmp_path);
                return Err(e);
            }
        };
        let mut digest_hasher = Sha3_256::new();
        digest_hasher.update(b"XCR.DISK_SNAPSHOT.V1");
        Ok(Self {
            dest_path,
            data_tmp_path,
            index_tmp_path,
            data_writer: BufWriter::with_capacity(64 * 1024, data_file),
            index_writer: BufWriter::with_capacity(64 * 1024, idx_file),
            page_buf: Vec::with_capacity(page_size_bytes),
            page_size_bytes,
            bytes_written: 0,
            total_payload_bytes: 0,
            item_count: 0,
            page_count: 0,
            digest_hasher,
            epoch,
            state_root,
            state_commitment_bytes,
            circulating_supply,
            total_burned,
            finished: false,
        })
    }

    /// Appends one length-prefixed item (`u32 LE len || bytes`) into the current page, flushing
    /// the page to disk whenever adding `item_bytes` would exceed `page_size_bytes`.
    pub fn push_item(&mut self, item_bytes: &[u8]) -> io::Result<()> {
        let framed_len = 4usize.checked_add(item_bytes.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "snapshot item length overflow")
        })?;
        if framed_len > MAX_SNAPSHOT_PAGE_BYTES as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot item exceeds maximum page bound",
            ));
        }
        if !self.page_buf.is_empty()
            && self.page_buf.len().saturating_add(framed_len) > self.page_size_bytes
        {
            self.flush_current_page()?;
        }
        let len_u32 = u32::try_from(item_bytes.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "snapshot item exceeds u32")
        })?;
        self.page_buf.extend_from_slice(&len_u32.to_le_bytes());
        self.page_buf.extend_from_slice(item_bytes);
        self.item_count = self.item_count.saturating_add(1);
        if self.page_buf.len() >= self.page_size_bytes {
            self.flush_current_page()?;
        }
        Ok(())
    }

    /// Appends a pre-formatted raw page directly without re-framing (useful when `CW3` builds
    /// exact wire-encoded `SyncPages` chunks directly).
    pub fn push_raw_page(&mut self, page_bytes: &[u8], items_in_page: u64) -> io::Result<()> {
        if !self.page_buf.is_empty() {
            self.flush_current_page()?;
        }
        if page_bytes.len() > MAX_SNAPSHOT_PAGE_BYTES as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw snapshot page exceeds maximum bound",
            ));
        }
        self.write_page_slice(page_bytes)?;
        self.item_count = self.item_count.saturating_add(items_in_page);
        Ok(())
    }

    fn flush_current_page(&mut self) -> io::Result<()> {
        if self.page_buf.is_empty() {
            return Ok(());
        }
        let page = std::mem::take(&mut self.page_buf);
        let res = self.write_page_slice(&page);
        self.page_buf = page;
        self.page_buf.clear();
        res
    }

    fn write_page_slice(&mut self, page: &[u8]) -> io::Result<()> {
        let offset = self.bytes_written;
        let len = u32::try_from(page.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "page exceeds u32"))?;
        let page_hash = sha3_256(page);

        self.data_writer.write_all(page)?;
        self.bytes_written = self.bytes_written.saturating_add(page.len() as u64);
        self.total_payload_bytes = self.total_payload_bytes.saturating_add(page.len() as u64);

        let mut idx_entry = [0u8; PAGE_INDEX_ENTRY_BYTES];
        idx_entry[0..8].copy_from_slice(&offset.to_le_bytes());
        idx_entry[8..12].copy_from_slice(&len.to_le_bytes());
        idx_entry[12..44].copy_from_slice(&page_hash);
        self.index_writer.write_all(&idx_entry)?;

        self.digest_hasher.update(&offset.to_le_bytes());
        self.digest_hasher.update(&len.to_le_bytes());
        self.digest_hasher.update(&page_hash);
        self.page_count = self.page_count.saturating_add(1);
        Ok(())
    }

    /// Flushes any final buffered page, appends the fixed-stride page index, header, and trailer,
    /// `fsync`s the file, atomically publishes `dest_path`, and returns an immutable
    /// [`DiskSnapshotHandle`].
    pub fn finish(mut self) -> io::Result<DiskSnapshotHandle> {
        self.flush_current_page()?;
        self.index_writer.flush()?;

        // Stream-copy the fixed-stride page index onto the end of the snapshot file.
        let page_index_offset = self.bytes_written;
        let mut idx_file = File::open(&self.index_tmp_path)?;
        let mut copy_buf = [0u8; 64 * 1024];
        loop {
            let n = idx_file.read(&mut copy_buf)?;
            if n == 0 {
                break;
            }
            self.data_writer.write_all(&copy_buf[..n])?;
            self.bytes_written = self.bytes_written.saturating_add(n as u64);
        }
        drop(idx_file);

        let header_offset = self.bytes_written;
        let header_placeholder = DiskSnapshotHeader {
            epoch: self.epoch,
            state_root: self.state_root,
            state_commitment_bytes: self.state_commitment_bytes.clone(),
            circulating_supply: self.circulating_supply,
            total_burned: self.total_burned,
            item_count: self.item_count,
            page_count: self.page_count,
            total_payload_bytes: self.total_payload_bytes,
            page_size_bytes: self.page_size_bytes as u32,
            snapshot_digest: Hash32::ZERO,
        };
        let header_bytes = header_placeholder.encode_body()?;
        self.digest_hasher.update(&header_bytes);
        let snapshot_digest = Hash32::from_bytes(self.digest_hasher.clone().finalize());

        self.data_writer.write_all(&header_bytes)?;
        self.bytes_written = self.bytes_written.saturating_add(header_bytes.len() as u64);

        // Write fixed 64-byte trailer.
        self.data_writer.write_all(&header_offset.to_le_bytes())?;
        self.data_writer
            .write_all(&page_index_offset.to_le_bytes())?;
        self.data_writer.write_all(&self.page_count.to_le_bytes())?;
        self.data_writer.write_all(snapshot_digest.as_bytes())?;
        self.data_writer.write_all(&DISK_SNAPSHOT_MAGIC)?;
        self.data_writer.flush()?;

        // Close handles before rename/cleanup (required on Windows).
        let dummy_data_path = self.data_tmp_path.clone();
        let dummy_idx_path = self.index_tmp_path.clone();
        let dest_path = self.dest_path.clone();
        self.data_writer.get_ref().sync_all()?;
        self.finished = true;

        // Drop `self` handles explicitly via inner scoping.
        drop(self);
        let _ = fs::remove_file(&dummy_idx_path);
        if let Err(e) = rename_durably(&dummy_data_path, &dest_path) {
            let _ = fs::remove_file(&dummy_data_path);
            return Err(e);
        }
        DiskSnapshotHandle::open(dest_path)
    }
}

impl Drop for StreamingSnapshotWriter {
    fn drop(&mut self) {
        if !self.finished {
            let _ = fs::remove_file(&self.data_tmp_path);
            let _ = fs::remove_file(&self.index_tmp_path);
        }
    }
}

struct DiskSnapshotInner {
    path: PathBuf,
    file: Mutex<File>,
    file_bytes: u64,
    page_index_offset: u64,
    header: DiskSnapshotHeader,
}

/// Immutable, `O(1)`-RAM handle to a verified on-disk paged checkpoint (`XCRSNP01`, `[S2-EXIST-4]`).
///
/// Cloning a `DiskSnapshotHandle` is an `O(1)` `Arc` clone (`0` bytes of ledger state copied).
#[derive(Clone)]
pub struct DiskSnapshotHandle {
    inner: Arc<DiskSnapshotInner>,
}

impl DiskSnapshotHandle {
    /// Opens an existing `XCRSNP01` checkpoint file, validating its trailer, header, and
    /// fixed-stride page-index table bounds in `O(1)` RAM.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = File::open(&path)?;
        let file_bytes = file.metadata()?.len();
        if file_bytes < SNAPSHOT_TRAILER_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot file shorter than XCRSNP01 trailer",
            ));
        }

        let trailer_start = file_bytes - SNAPSHOT_TRAILER_BYTES as u64;
        file.seek(SeekFrom::Start(trailer_start))?;
        let mut tbuf = [0u8; SNAPSHOT_TRAILER_BYTES];
        file.read_exact(&mut tbuf)?;

        if tbuf[56..64] != DISK_SNAPSHOT_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XCRSNP01 snapshot magic",
            ));
        }
        let header_offset = u64::from_le_bytes(tbuf[0..8].try_into().unwrap());
        let page_index_offset = u64::from_le_bytes(tbuf[8..16].try_into().unwrap());
        let page_count = u64::from_le_bytes(tbuf[16..24].try_into().unwrap());
        let snapshot_digest = Hash32::from_bytes(tbuf[24..56].try_into().unwrap());

        let expected_index_bytes = page_count
            .checked_mul(PAGE_INDEX_ENTRY_BYTES as u64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "page index size overflow")
            })?;
        let expected_header_offset = page_index_offset
            .checked_add(expected_index_bytes)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "page index offset overflow")
            })?;
        if expected_header_offset != header_offset || header_offset > trailer_start {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XCRSNP01 section offsets are inconsistent",
            ));
        }

        let header_len = trailer_start - header_offset;
        if header_len > MAX_SNAPSHOT_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XCRSNP01 header exceeds maximum bound",
            ));
        }
        let mut header_bytes = vec![0u8; header_len as usize];
        file.seek(SeekFrom::Start(header_offset))?;
        file.read_exact(&mut header_bytes)?;
        let header = DiskSnapshotHeader::decode_body(&header_bytes, snapshot_digest)?;
        if header.page_count != page_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XCRSNP01 header page_count does not match trailer",
            ));
        }

        // Verify the snapshot digest over the page index + header in streaming 64 KiB chunks (`O(1)` RAM).
        let mut hasher = Sha3_256::new();
        hasher.update(b"XCR.DISK_SNAPSHOT.V1");
        file.seek(SeekFrom::Start(page_index_offset))?;
        let mut remaining = expected_index_bytes;
        let mut reader = BufReader::with_capacity(64 * 1024, &mut file);
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            reader.read_exact(&mut buf[..want])?;
            hasher.update(&buf[..want]);
            remaining -= want as u64;
        }
        drop(reader);
        hasher.update(&header_bytes);
        if Hash32::from_bytes(hasher.finalize()) != snapshot_digest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XCRSNP01 snapshot index/header digest mismatch",
            ));
        }

        Ok(Self {
            inner: Arc::new(DiskSnapshotInner {
                path,
                file: Mutex::new(file),
                file_bytes,
                page_index_offset,
                header,
            }),
        })
    }

    /// Returns the snapshot's path on disk.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Returns the immutable metadata header.
    #[inline]
    pub fn header(&self) -> &DiskSnapshotHeader {
        &self.inner.header
    }

    /// Total number of pre-chunked pages available for `SyncChunkRequest` serving.
    #[inline]
    pub fn page_count(&self) -> u64 {
        self.inner.header.page_count
    }

    /// Total file size in bytes on disk.
    #[inline]
    pub fn file_bytes(&self) -> u64 {
        self.inner.file_bytes
    }

    /// Reads and SHA3-256-verifies a single page `page_index` directly from disk in `O(page_size)` RAM.
    pub fn read_page(&self, page_index: u64) -> io::Result<Vec<u8>> {
        if page_index >= self.inner.header.page_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot page index out of bounds",
            ));
        }
        let idx_pos = self
            .inner
            .page_index_offset
            .checked_add(page_index.saturating_mul(PAGE_INDEX_ENTRY_BYTES as u64))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "page index seek overflow")
            })?;
        let mut idx_entry = [0u8; PAGE_INDEX_ENTRY_BYTES];
        let mut page = {
            let mut f = self
                .inner
                .file
                .lock()
                .map_err(|_| io::Error::other("DiskSnapshotHandle lock poisoned"))?;
            f.seek(SeekFrom::Start(idx_pos))?;
            f.read_exact(&mut idx_entry)?;
            let offset = u64::from_le_bytes(idx_entry[0..8].try_into().unwrap());
            let len = u32::from_le_bytes(idx_entry[8..12].try_into().unwrap());
            if len > MAX_SNAPSHOT_PAGE_BYTES
                || offset.saturating_add(u64::from(len)) > self.inner.page_index_offset
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XCRSNP01 page entry points outside data section",
                ));
            }
            let mut buf = vec![0u8; len as usize];
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut buf)?;
            buf
        };
        let expected_hash: [u8; 32] = idx_entry[12..44].try_into().unwrap();
        if sha3_256(&page) != expected_hash {
            page.clear();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("XCRSNP01 page {page_index} checksum mismatch"),
            ));
        }
        Ok(page)
    }

    /// Opens a sequential streaming reader over every page of this snapshot in `O(page_size)` RAM.
    pub fn open_streaming_reader(&self) -> io::Result<StreamingSnapshotReader> {
        Ok(StreamingSnapshotReader {
            handle: self.clone(),
            next_page: 0,
        })
    }

    /// Unpacks all length-prefixed items inside a page previously written via
    /// [`StreamingSnapshotWriter::push_item`].
    pub fn decode_framed_page_items(page_bytes: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let mut pos = 0usize;
        let mut out = Vec::new();
        while pos < page_bytes.len() {
            let len_end = pos
                .checked_add(4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "page item overflow"))?;
            let len_slice = page_bytes
                .get(pos..len_end)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated item len"))?;
            let item_len = u32::from_le_bytes(len_slice.try_into().unwrap()) as usize;
            pos = len_end;
            let item_end = pos
                .checked_add(item_len)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "page item overflow"))?;
            let item = page_bytes
                .get(pos..item_end)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated item body"))?;
            out.push(item.to_vec());
            pos = item_end;
        }
        Ok(out)
    }

    /// Unpacks a page previously written by [`crate::PersistentLedger::create_disk_snapshot`]
    /// where each framed item is `tag (1 byte) || WalRecord payload`.
    pub fn decode_wal_record_page(
        page_bytes: &[u8],
    ) -> io::Result<Vec<crate::wal_record::WalRecord>> {
        let items = Self::decode_framed_page_items(page_bytes)?;
        let mut records = Vec::with_capacity(items.len());
        for item in items {
            let (&tag, payload) = item.split_first().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty WAL record item in snapshot page",
                )
            })?;
            let rec = crate::wal_record::WalRecord::decode(tag, payload).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("undecodable WalRecord (tag {tag}) inside XCRSNP01 snapshot page"),
                )
            })?;
            records.push(rec);
        }
        Ok(records)
    }
}

/// Sequential `O(page_size)`-RAM streaming reader over an immutable [`DiskSnapshotHandle`].
pub struct StreamingSnapshotReader {
    handle: DiskSnapshotHandle,
    next_page: u64,
}

impl StreamingSnapshotReader {
    /// Reads and verifies the next page, returning `Ok(None)` at EOF.
    pub fn next_page(&mut self) -> io::Result<Option<(u64, Vec<u8>)>> {
        if self.next_page >= self.handle.page_count() {
            return Ok(None);
        }
        let idx = self.next_page;
        let page = self.handle.read_page(idx)?;
        self.next_page = self.next_page.saturating_add(1);
        Ok(Some((idx, page)))
    }

    /// Number of pages remaining to stream.
    #[inline]
    pub fn remaining_pages(&self) -> u64 {
        self.handle.page_count().saturating_sub(self.next_page)
    }
}

/// Convenience entry point matching `open_streaming_snapshot_reader(path)` (`[S2-EXIST-4]`).
pub fn open_streaming_snapshot_reader(
    path: impl AsRef<Path>,
) -> io::Result<StreamingSnapshotReader> {
    DiskSnapshotHandle::open(path)?.open_streaming_reader()
}
