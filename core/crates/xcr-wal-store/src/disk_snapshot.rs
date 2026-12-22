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
use xcr_state::disk_formats::{
    DISK_SNAPSHOT_DIGEST_DOMAIN, DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES, DISK_SNAPSHOT_TRAILER_BYTES,
    DiskFormatError, DiskSnapshotPageIndexEntry, DiskSnapshotTrailer, MAX_DISK_SNAPSHOT_PAGE_BYTES,
};

pub use xcr_state::disk_formats::{DISK_SNAPSHOT_MAGIC, DiskSnapshotHeader};

/// Default target snapshot page payload size (`48 KiB`, aligned with `MAX_SYNC_PAGE_BYTES`).
pub const DEFAULT_SNAPSHOT_PAGE_BYTES: usize = 48 * 1024;

#[inline]
fn disk_format_err(err: DiskFormatError) -> io::Error {
    match err {
        DiskFormatError::InvalidInput(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
        DiskFormatError::InvalidData(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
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
        let page_size_bytes = page_size_bytes.clamp(1024, MAX_DISK_SNAPSHOT_PAGE_BYTES as usize);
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
        if framed_len > MAX_DISK_SNAPSHOT_PAGE_BYTES as usize {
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
        if page_bytes.len() > MAX_DISK_SNAPSHOT_PAGE_BYTES as usize {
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

        let idx_entry = DiskSnapshotPageIndexEntry {
            offset,
            len,
            sha3_256: page_hash,
        }
        .encode();
        self.index_writer.write_all(&idx_entry)?;

        self.page_count = self.page_count.saturating_add(1);
        Ok(())
    }

    /// Flushes any final buffered page, appends the fixed-stride page index, header, and trailer,
    /// `fsync`s the file, atomically publishes `dest_path`, and returns an immutable
    /// [`DiskSnapshotHandle`].
    pub fn finish(mut self) -> io::Result<DiskSnapshotHandle> {
        self.flush_current_page()?;
        self.index_writer.flush()?;

        // Compute length-prefixed snapshot transcript digest in `O(1)` RAM while streaming the
        // fixed-stride page index onto the end of the snapshot file.
        let page_index_bytes_len = self
            .page_count
            .checked_mul(DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES as u64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "page index size overflow")
            })?;
        let mut digest_hasher = Sha3_256::new();
        digest_hasher.update(DISK_SNAPSHOT_DIGEST_DOMAIN);
        digest_hasher.update(&page_index_bytes_len.to_le_bytes());

        let page_index_offset = self.bytes_written;
        let mut idx_file = File::open(&self.index_tmp_path)?;
        let mut copied_index_bytes = 0u64;
        let mut copy_buf = [0u8; 64 * 1024];
        loop {
            let n = idx_file.read(&mut copy_buf)?;
            if n == 0 {
                break;
            }
            self.data_writer.write_all(&copy_buf[..n])?;
            digest_hasher.update(&copy_buf[..n]);
            self.bytes_written = self.bytes_written.saturating_add(n as u64);
            copied_index_bytes = copied_index_bytes.saturating_add(n as u64);
        }
        drop(idx_file);
        if copied_index_bytes != page_index_bytes_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot temporary page index length mismatch",
            ));
        }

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
        let header_bytes = header_placeholder.encode_body().map_err(disk_format_err)?;
        digest_hasher.update(&(header_bytes.len() as u64).to_le_bytes());
        digest_hasher.update(&header_bytes);
        let snapshot_digest = Hash32::from_bytes(digest_hasher.finalize());

        self.data_writer.write_all(&header_bytes)?;
        self.bytes_written = self.bytes_written.saturating_add(header_bytes.len() as u64);

        // Write fixed 64-byte trailer via canonical `xcr_state::disk_formats::DiskSnapshotTrailer`.
        let trailer_bytes = DiskSnapshotTrailer {
            header_offset,
            page_index_offset,
            page_count: self.page_count,
            snapshot_digest,
        }
        .encode();
        self.data_writer.write_all(&trailer_bytes)?;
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
        if file_bytes < DISK_SNAPSHOT_TRAILER_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot file shorter than XCRSNP01 trailer",
            ));
        }

        let trailer_start = file_bytes - DISK_SNAPSHOT_TRAILER_BYTES as u64;
        file.seek(SeekFrom::Start(trailer_start))?;
        let mut tbuf = [0u8; DISK_SNAPSHOT_TRAILER_BYTES];
        file.read_exact(&mut tbuf)?;

        let trailer = DiskSnapshotTrailer::decode(&tbuf, file_bytes).map_err(disk_format_err)?;
        let expected_index_bytes = trailer
            .page_count
            .checked_mul(DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES as u64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "page index size overflow")
            })?;

        let header_len = trailer_start - trailer.header_offset;
        let mut header_bytes = vec![0u8; header_len as usize];
        file.seek(SeekFrom::Start(trailer.header_offset))?;
        file.read_exact(&mut header_bytes)?;
        let header = DiskSnapshotHeader::decode_body(&header_bytes, trailer.snapshot_digest)
            .map_err(disk_format_err)?;
        if header.page_count != trailer.page_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XCRSNP01 header page_count does not match trailer",
            ));
        }

        // Verify the length-prefixed snapshot digest over the page index + header in streaming
        // 64 KiB chunks (`O(1)` RAM).
        let mut hasher = Sha3_256::new();
        hasher.update(DISK_SNAPSHOT_DIGEST_DOMAIN);
        hasher.update(&expected_index_bytes.to_le_bytes());
        file.seek(SeekFrom::Start(trailer.page_index_offset))?;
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
        hasher.update(&(header_bytes.len() as u64).to_le_bytes());
        hasher.update(&header_bytes);
        if Hash32::from_bytes(hasher.finalize()) != trailer.snapshot_digest {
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
                page_index_offset: trailer.page_index_offset,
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
            .checked_add(page_index.saturating_mul(DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES as u64))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "page index seek overflow")
            })?;
        let mut idx_entry_raw = [0u8; DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES];
        let (entry, mut page) = {
            let mut f = self
                .inner
                .file
                .lock()
                .map_err(|_| io::Error::other("DiskSnapshotHandle lock poisoned"))?;
            f.seek(SeekFrom::Start(idx_pos))?;
            f.read_exact(&mut idx_entry_raw)?;
            let entry =
                DiskSnapshotPageIndexEntry::decode(&idx_entry_raw).map_err(disk_format_err)?;
            let page_end = entry
                .offset
                .checked_add(u64::from(entry.len))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "XCRSNP01 page entry offset overflow",
                    )
                })?;
            if page_end > self.inner.page_index_offset {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XCRSNP01 page entry points outside data section",
                ));
            }
            let mut buf = vec![0u8; entry.len as usize];
            f.seek(SeekFrom::Start(entry.offset))?;
            f.read_exact(&mut buf)?;
            (entry, buf)
        };
        if sha3_256(&page) != entry.sha3_256 {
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
            let item_len =
                u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                    as usize;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_digest_is_strictly_length_prefixed() {
        let dir =
            std::env::temp_dir().join(format!("xcr_disk_snap_lenprefix_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("snap.xcrsnp");

        let mut writer = StreamingSnapshotWriter::create(
            &snap_path,
            EpochId(7),
            Hash32::from_bytes([0x22; 32]),
            vec![0x33; 32],
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(5).unwrap(),
            1024,
        )
        .unwrap();
        writer.push_item(b"snapshot-item-alpha").unwrap();
        writer.push_item(b"snapshot-item-beta").unwrap();
        let handle = writer.finish().unwrap();

        let raw = fs::read(&snap_path).unwrap();
        let file_bytes = raw.len() as u64;
        let trailer_start = raw.len() - DISK_SNAPSHOT_TRAILER_BYTES;
        let trailer = DiskSnapshotTrailer::decode(&raw[trailer_start..], file_bytes).unwrap();
        let index_bytes = &raw[trailer.page_index_offset as usize..trailer.header_offset as usize];
        let header_bytes = &raw[trailer.header_offset as usize..trailer_start];

        let mut expected = Sha3_256::new();
        expected.update(DISK_SNAPSHOT_DIGEST_DOMAIN);
        expected.update(&(index_bytes.len() as u64).to_le_bytes());
        expected.update(index_bytes);
        expected.update(&(header_bytes.len() as u64).to_le_bytes());
        expected.update(header_bytes);
        assert_eq!(
            handle.header().snapshot_digest,
            Hash32::from_bytes(expected.finalize())
        );

        let mut unprefixed = Sha3_256::new();
        unprefixed.update(DISK_SNAPSHOT_DIGEST_DOMAIN);
        unprefixed.update(index_bytes);
        unprefixed.update(header_bytes);
        assert_ne!(
            handle.header().snapshot_digest,
            Hash32::from_bytes(unprefixed.finalize())
        );

        drop(handle);
        let _ = fs::remove_dir_all(&dir);
    }
}
