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

//! Pure, zero-I/O, `#![no_std]`-compatible on-disk binary framing, checksum, Bloom/SSTable/WAL/
//! MANIFEST wire math, RAID-6 `GF(2^8)` parity math, and node persistence envelope codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Every binary magic, frame layout, trailer offset, `GF(2^8)`
//!   (`0x11D`) parity polynomial, and domain-separated MAC tag in this module is frozen for
//!   backwards-readable crash recovery across node upgrades. Changing an existing layout in place
//!   strands persisted node state, validator anti-equivocation journals, or key custody files.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use xcr_crypto::{
    Keypair, MAX_SEALED_STEALTH_MEMO_BYTES, MAX_STEALTH_OUT_CIPHERTEXT_BYTES, PublicKey,
    STEALTH_META_ADDRESS_BYTES, Sha3_256, SignatureScheme, StealthMetaAddress, domain_hash,
    sha3_256, sha256, stealth_address_id,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32, StateCommitment};

use crate::store::BatchOp;
use crate::wal_header::{
    MAX_WAL_PAYLOAD_LEN, is_known_wal_tag, is_retired_wal_tag, record_checksum_16,
};
use crate::wal_record::{WAL_MAGIC, WalRecord};

// ============================================================================================== //
// Shared errors & pure slice cursor
// ============================================================================================== //

/// Error returned by pure on-disk binary format encoders and decoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskFormatError {
    /// Caller supplied an out-of-range or unrepresentable input.
    InvalidInput(&'static str),
    /// Encoded bytes failed magic, bounds, structural, or cryptographic verification.
    InvalidData(&'static str),
}

impl DiskFormatError {
    /// Short human-readable diagnostic message.
    #[inline]
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidInput(msg) | Self::InvalidData(msg) => msg,
        }
    }
}

impl fmt::Display for DiskFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for DiskFormatError {}

struct SliceCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    #[inline]
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[inline]
    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], DiskFormatError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DiskFormatError::InvalidData(
                "length overflow while decoding",
            ))?;
        if end > self.data.len() {
            return Err(DiskFormatError::InvalidData(
                "unexpected end of encoded buffer",
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8, DiskFormatError> {
        Ok(self.read_bytes(1)?[0])
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32, DiskFormatError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn read_u64(&mut self) -> Result<u64, DiskFormatError> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

#[inline]
fn to_u32(len: usize, msg: &'static str) -> Result<u32, DiskFormatError> {
    u32::try_from(len).map_err(|_| DiskFormatError::InvalidInput(msg))
}

// ============================================================================================== //
// 1. WAL Frame Codec (`XCRWAL02`: `seq[8] || len[4] || tag[1] || payload || checksum[16]`)
// ============================================================================================== //

/// Fixed header length of one `XCRWAL02` record frame (`seq[8] || payload_len[4] || tag[1]`).
pub const WAL_FRAME_HEADER_LEN: usize = 13;
/// Trailing truncated domain-hash checksum length of one `XCRWAL02` record frame.
pub const WAL_FRAME_CHECKSUM_LEN: usize = 16;
/// Fixed per-frame framing overhead (`13B header + 16B checksum = 29B`).
pub const WAL_FRAME_OVERHEAD: usize = WAL_FRAME_HEADER_LEN + WAL_FRAME_CHECKSUM_LEN;

/// Borrowed raw `XCRWAL02` frame verified by [`decode_raw_wal_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedRawWalFrame<'a> {
    pub seq: u64,
    pub tag: u8,
    pub payload: &'a [u8],
    pub checksum: [u8; WAL_FRAME_CHECKSUM_LEN],
}

/// Reason a single `XCRWAL02` frame failed decoding or verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalFrameError {
    /// Fewer bytes remain than required for the frame header, payload, and checksum (torn tail).
    Truncated,
    /// Declared payload length exceeds [`MAX_WAL_PAYLOAD_LEN`].
    PayloadTooLarge {
        seq: u64,
        tag: u8,
        payload_len: usize,
    },
    /// Frame header and body were present, but the 16-byte MAC did not verify.
    ChecksumMismatch { seq: u64, tag: u8 },
    /// Frame checksum verified, but the tag is a retired pre-genesis record kind.
    RetiredTag { seq: u64, tag: u8 },
    /// Frame checksum verified, but this build has no decoder for the tag (newer release).
    UnknownTag { seq: u64, tag: u8 },
    /// Frame checksum verified for a known tag, but the payload did not decode cleanly.
    UndecodablePayload { seq: u64, tag: u8 },
}

impl fmt::Display for WalFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated => f.write_str("truncated WAL frame"),
            Self::PayloadTooLarge {
                seq,
                tag,
                payload_len,
            } => write!(
                f,
                "WAL frame seq {seq} (tag {tag}) payload length {payload_len} exceeds maximum"
            ),
            Self::ChecksumMismatch { seq, tag } => {
                write!(f, "WAL frame seq {seq} (tag {tag}) checksum mismatch")
            }
            Self::RetiredTag { seq, tag } => {
                write!(f, "WAL frame seq {seq} carries retired tag {tag}")
            }
            Self::UnknownTag { seq, tag } => {
                write!(f, "WAL frame seq {seq} carries unknown tag {tag}")
            }
            Self::UndecodablePayload { seq, tag } => {
                write!(
                    f,
                    "WAL frame seq {seq} (tag {tag}) verified MAC but payload failed to decode"
                )
            }
        }
    }
}

impl core::error::Error for WalFrameError {}

/// Appends one raw `XCRWAL02` frame (`seq[8] || len[4] || tag[1] || payload || checksum[16]`) to
/// `buf`, rejecting payloads larger than [`MAX_WAL_PAYLOAD_LEN`].
pub fn encode_raw_wal_frame_into(
    seq: u64,
    tag: u8,
    payload: &[u8],
    buf: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if payload.len() > MAX_WAL_PAYLOAD_LEN {
        return Err(DiskFormatError::InvalidInput(
            "WAL frame payload exceeds MAX_WAL_PAYLOAD_LEN",
        ));
    }
    buf.reserve(WAL_FRAME_OVERHEAD + payload.len());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.push(tag);
    buf.extend_from_slice(payload);
    let checksum = record_checksum_16(seq, tag, payload);
    buf.extend_from_slice(&checksum);
    Ok(())
}

/// Appends one [`WalRecord`] as a self-checked `XCRWAL02` frame to `buf`.
///
/// Mirrors the fail-closed invariant of `xcr-wal-store`: nothing is appended (and `buf` is
/// restored to its prior length) unless the payload fits within [`MAX_WAL_PAYLOAD_LEN`] and
/// round-trips back to an equal [`WalRecord`].
pub fn encode_wal_record_frame_into(
    rec: &WalRecord,
    seq: u64,
    buf: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    let frame_start = buf.len();
    buf.reserve(WAL_FRAME_OVERHEAD + rec.payload_size_hint());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&[0u8; 5]); // placeholder: 4B payload_len + 1B tag
    let payload_start = buf.len();
    let tag = rec.encode_payload_into(buf);
    let payload = &buf[payload_start..];
    let refusal = if payload.len() > MAX_WAL_PAYLOAD_LEN {
        Some("its payload is larger than a WAL record may be")
    } else if WalRecord::decode(tag, payload).as_ref() != Some(rec) {
        Some("it holds a value its stored form has no room for, so it could not be read back")
    } else {
        None
    };
    if let Some(why) = refusal {
        buf.truncate(frame_start);
        return Err(DiskFormatError::InvalidInput(why));
    }
    let payload_len = (buf.len() - payload_start) as u32;
    buf[frame_start + 8..frame_start + 12].copy_from_slice(&payload_len.to_le_bytes());
    buf[frame_start + 12] = tag;
    let checksum = record_checksum_16(seq, tag, &buf[payload_start..]);
    buf.extend_from_slice(&checksum);
    Ok(())
}

/// Decodes and MAC-verifies one raw `XCRWAL02` frame starting at `*pos`, advancing `*pos` only on
/// success.
pub fn decode_raw_wal_frame<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
) -> Result<DecodedRawWalFrame<'a>, WalFrameError> {
    let start = *pos;
    if bytes.len().saturating_sub(start) < WAL_FRAME_OVERHEAD {
        return Err(WalFrameError::Truncated);
    }
    let seq = u64::from_le_bytes([
        bytes[start],
        bytes[start + 1],
        bytes[start + 2],
        bytes[start + 3],
        bytes[start + 4],
        bytes[start + 5],
        bytes[start + 6],
        bytes[start + 7],
    ]);
    let payload_len = u32::from_le_bytes([
        bytes[start + 8],
        bytes[start + 9],
        bytes[start + 10],
        bytes[start + 11],
    ]) as usize;
    let tag = bytes[start + 12];
    if payload_len > MAX_WAL_PAYLOAD_LEN {
        return Err(WalFrameError::PayloadTooLarge {
            seq,
            tag,
            payload_len,
        });
    }
    let Some(frame_len) = WAL_FRAME_OVERHEAD.checked_add(payload_len) else {
        return Err(WalFrameError::Truncated);
    };
    let Some(end) = start.checked_add(frame_len) else {
        return Err(WalFrameError::Truncated);
    };
    if end > bytes.len() {
        return Err(WalFrameError::Truncated);
    }
    let payload_start = start + WAL_FRAME_HEADER_LEN;
    let payload_end = payload_start + payload_len;
    let payload = &bytes[payload_start..payload_end];
    let mut checksum = [0u8; WAL_FRAME_CHECKSUM_LEN];
    checksum.copy_from_slice(&bytes[payload_end..end]);
    if checksum != record_checksum_16(seq, tag, payload) {
        return Err(WalFrameError::ChecksumMismatch { seq, tag });
    }
    *pos = end;
    Ok(DecodedRawWalFrame {
        seq,
        tag,
        payload,
        checksum,
    })
}

/// Decodes and verifies one `XCRWAL02` [`WalRecord`] frame at `*pos`, advancing `*pos` only on
/// success.
pub fn decode_wal_record_frame(
    bytes: &[u8],
    pos: &mut usize,
) -> Result<(u64, WalRecord), WalFrameError> {
    let saved = *pos;
    let raw = decode_raw_wal_frame(bytes, pos)?;
    match WalRecord::decode(raw.tag, raw.payload) {
        Some(record) => Ok((raw.seq, record)),
        None => {
            *pos = saved;
            if is_retired_wal_tag(raw.tag) {
                Err(WalFrameError::RetiredTag {
                    seq: raw.seq,
                    tag: raw.tag,
                })
            } else if is_known_wal_tag(raw.tag) {
                Err(WalFrameError::UndecodablePayload {
                    seq: raw.seq,
                    tag: raw.tag,
                })
            } else {
                Err(WalFrameError::UnknownTag {
                    seq: raw.seq,
                    tag: raw.tag,
                })
            }
        }
    }
}

/// Returns `true` if `raw` is a complete, undamaged `XCRWAL02` log whose sequential frames
/// (`seq = 1, 2, ...`) verify and decode cleanly from byte 0 to `raw.len()`.
///
/// Used by RAID-6 WAL healing (`NODE-05`) so a stale `.parity` sidecar from an earlier WAL of the
/// same byte length can never overwrite a valid WAL.
pub fn wal_is_intact_xcrwal(raw: &[u8]) -> bool {
    if raw.len() < WAL_MAGIC.len() || raw[..WAL_MAGIC.len()] != WAL_MAGIC {
        return false;
    }
    let mut off = WAL_MAGIC.len();
    let mut expected_seq = 1u64;
    while off < raw.len() {
        let Ok((seq, _)) = decode_wal_record_frame(raw, &mut off) else {
            return false;
        };
        if seq != expected_seq {
            return false;
        }
        expected_seq = expected_seq.saturating_add(1);
    }
    true
}

// ============================================================================================== //
// 2. `DiskStateStore` Pure Byte Codecs (`XCRKWL01`, `XCRSST01`, `XCRMNF01`)
// ============================================================================================== //

/// Active KV WAL file magic header (`wal-<seq>.log`).
pub const KV_WAL_MAGIC: [u8; 8] = *b"XCRKWL01";
/// Immutable SSTable trailer magic (`sst-<id>.dat`).
pub const KV_SST_MAGIC: [u8; 8] = *b"XCRSST01";
/// Atomic manifest file magic (`MANIFEST`).
pub const KV_MANIFEST_MAGIC: [u8; 8] = *b"XCRMNF01";

/// Domain prefix hashed directly into `Sha3_256` for `XCRKWL01` batch frame checksums.
pub const KV_WAL_CHECKSUM_DOMAIN: &str = "XCR.KV.WAL.V1";
/// Fixed KV WAL frame header length (`payload_len[4] || sha3_256[32]`).
pub const KV_WAL_FRAME_HEADER_BYTES: usize = 4 + 32;
/// Maximum trailing bytes scanned when distinguishing mid-file length corruption from torn tails.
pub const KV_MAX_TAIL_SCAN_BYTES: u64 = 1024 * 1024;

/// Encoded KV record tag for `Put(key, val)`.
pub const KV_KIND_PUT: u8 = 1;
/// Encoded KV record tag for `Delete(key)` tombstone.
pub const KV_KIND_DELETE: u8 = 2;

/// Number of sorted records per sparse binary-search index entry in an `XCRSST01` file.
pub const KV_SPARSE_INDEX_STRIDE: usize = 16;
/// Target Bloom filter bits allocated per SSTable key.
pub const KV_BLOOM_BITS_PER_KEY: usize = 10;
/// Number of double-hashed SHA3-256 Bloom probes per SSTable key.
pub const KV_BLOOM_PROBES: u8 = 7;

/// Fixed 72-byte SSTable trailer:
/// `index_offset (8) + bloom_offset (8) + footer_offset (8) + entry_count (8) + checksum (32) + magic (8)`.
pub const KV_SST_TRAILER_BYTES: usize = 8 * 4 + 32 + 8;
/// Trailing 40-byte SSTable checksum + magic suffix excluded from the full-file SHA3-256 digest.
pub const KV_SST_CHECKSUM_AND_MAGIC_BYTES: usize = 32 + 8;

/// Fixed 60-byte minimum MANIFEST size:
/// `magic (8) + wal_seq (8) + next_sst_id (8) + count (4) + checksum (32)`.
pub const KV_MANIFEST_MIN_BYTES: usize = 8 + 8 + 8 + 4 + 32;
/// Canonical manifest filename inside a `DiskStateStore` directory.
pub const KV_MANIFEST_FILE_NAME: &str = "MANIFEST";

/// Default memtable flush threshold (4 MiB).
pub const KV_DEFAULT_MEMTABLE_FLUSH_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum number of live SSTables before automatic full compaction.
pub const KV_DEFAULT_MAX_SSTABLES: usize = 8;
/// Per-entry overhead added to memtable byte accounting (covers keys, option tag, and tombstones).
pub const KV_MEMTABLE_ENTRY_OVERHEAD: usize = 16;

/// Decoded KV record (`None` represents a delete tombstone).
pub type KvEntry = (Vec<u8>, Option<Vec<u8>>);

/// Atomic `XCRMNF01` manifest recording the active WAL sequence, next SSTable ID, and live
/// SSTable IDs (newest-first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvManifest {
    pub wal_seq: u64,
    pub next_sst_id: u64,
    /// Live SSTable IDs ordered newest-first.
    pub sst_ids: Vec<u64>,
}

impl KvManifest {
    /// Encodes the manifest into its canonical SHA3-256-checksummed `XCRMNF01` binary layout.
    pub fn encode(&self) -> Result<Vec<u8>, DiskFormatError> {
        let count = to_u32(self.sst_ids.len(), "manifest sstable count exceeds u32")?;
        let mut buf = Vec::with_capacity(KV_MANIFEST_MIN_BYTES + self.sst_ids.len() * 8);
        buf.extend_from_slice(&KV_MANIFEST_MAGIC);
        buf.extend_from_slice(&self.wal_seq.to_le_bytes());
        buf.extend_from_slice(&self.next_sst_id.to_le_bytes());
        buf.extend_from_slice(&count.to_le_bytes());
        for &id in &self.sst_ids {
            buf.extend_from_slice(&id.to_le_bytes());
        }
        let checksum = sha3_256(&buf);
        buf.extend_from_slice(&checksum);
        Ok(buf)
    }

    /// Decodes and SHA3-256-verifies a canonical `XCRMNF01` manifest buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, DiskFormatError> {
        if bytes.len() < KV_MANIFEST_MIN_BYTES {
            return Err(DiskFormatError::InvalidData("MANIFEST file is truncated"));
        }
        let body_len = bytes.len() - 32;
        let expected = sha3_256(&bytes[..body_len]);
        if bytes[body_len..] != expected {
            return Err(DiskFormatError::InvalidData("MANIFEST checksum mismatch"));
        }
        let mut cursor = SliceCursor::new(&bytes[..body_len]);
        let magic = cursor.read_bytes(8)?;
        if magic != KV_MANIFEST_MAGIC {
            return Err(DiskFormatError::InvalidData(
                "invalid MANIFEST header magic",
            ));
        }
        let wal_seq = cursor.read_u64()?;
        let next_sst_id = cursor.read_u64()?;
        let count = cursor.read_u32()? as usize;
        if cursor.remaining() != count.saturating_mul(8) {
            return Err(DiskFormatError::InvalidData(
                "MANIFEST length does not match SSTable count",
            ));
        }
        let mut sst_ids = Vec::with_capacity(count);
        for _ in 0..count {
            let id = cursor.read_u64()?;
            if id >= next_sst_id {
                return Err(DiskFormatError::InvalidData(
                    "MANIFEST SSTable ID is >= next_sst_id",
                ));
            }
            sst_ids.push(id);
        }
        Ok(Self {
            wal_seq,
            next_sst_id,
            sst_ids,
        })
    }
}

/// One sparse binary-search index anchor pointing to the byte offset of every 16th key in an
/// `XCRSST01` data section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvSparseIndexEntry {
    pub key: Vec<u8>,
    pub offset: u64,
}

/// Compact double-hashed SHA3-256 Bloom filter embedded in every `XCRSST01` SSTable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvBloomFilter {
    pub num_bits: u32,
    pub num_probes: u8,
    pub bits: Vec<u8>,
}

impl KvBloomFilter {
    /// Allocates an empty Bloom filter sized for `entry_count` keys (`10` bits/key, minimum `64`
    /// bits, `7` probes).
    pub fn new(entry_count: usize) -> Self {
        let raw_bits = entry_count.saturating_mul(KV_BLOOM_BITS_PER_KEY).max(64);
        let num_bytes = raw_bits.div_ceil(8).min((u32::MAX / 8) as usize);
        let num_bits = (num_bytes * 8) as u32;
        Self {
            num_bits,
            num_probes: KV_BLOOM_PROBES,
            bits: vec![0u8; num_bytes],
        }
    }

    #[inline]
    fn hashes(key: &[u8]) -> (u64, u64) {
        let digest = sha3_256(key);
        let h1 = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        let h2 = u64::from_le_bytes([
            digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
            digest[15],
        ]) | 1;
        (h1, h2)
    }

    /// Inserts `key` into the filter.
    pub fn insert(&mut self, key: &[u8]) {
        if self.num_bits == 0 {
            return;
        }
        let (h1, h2) = Self::hashes(key);
        let m = u64::from(self.num_bits);
        for i in 0..u64::from(self.num_probes) {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
            self.bits[bit / 8] |= 1u8 << (bit % 8);
        }
    }

    /// Returns `false` if `key` is definitely absent, or `true` if it may be present.
    pub fn may_contain(&self, key: &[u8]) -> bool {
        if self.num_bits == 0 {
            return true;
        }
        let (h1, h2) = Self::hashes(key);
        let m = u64::from(self.num_bits);
        for i in 0..u64::from(self.num_probes) {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
            if (self.bits[bit / 8] & (1u8 << (bit % 8))) == 0 {
                return false;
            }
        }
        true
    }

    /// Appends the canonical `XCRSST01` Bloom filter encoding to `buf`.
    pub fn encode_into(&self, buf: &mut Vec<u8>) -> Result<(), DiskFormatError> {
        buf.extend_from_slice(&self.num_bits.to_le_bytes());
        buf.push(self.num_probes);
        let bits_len = to_u32(self.bits.len(), "bloom filter size exceeds u32")?;
        buf.extend_from_slice(&bits_len.to_le_bytes());
        buf.extend_from_slice(&self.bits);
        Ok(())
    }

    /// Decodes a canonical `XCRSST01` Bloom filter section.
    pub fn decode(bytes: &[u8]) -> Result<Self, DiskFormatError> {
        let mut cursor = SliceCursor::new(bytes);
        let num_bits = cursor.read_u32()?;
        let num_probes = cursor.read_u8()?;
        let bits_len = cursor.read_u32()? as usize;
        let expected_bytes = (num_bits as usize).div_ceil(8);
        if bits_len != expected_bytes {
            return Err(DiskFormatError::InvalidData(
                "SSTable bloom filter byte length mismatch",
            ));
        }
        let bits = cursor.read_bytes(bits_len)?.to_vec();
        if cursor.remaining() != 0 {
            return Err(DiskFormatError::InvalidData(
                "trailing bytes in SSTable bloom filter",
            ));
        }
        Ok(Self {
            num_bits,
            num_probes,
            bits,
        })
    }
}

/// Decoded fixed 72-byte trailer at the end of an `XCRSST01` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvSstTrailer {
    pub index_offset: u64,
    pub bloom_offset: u64,
    pub footer_offset: u64,
    pub entry_count: u64,
    pub checksum: [u8; 32],
}

impl KvSstTrailer {
    /// Decodes and validates a 72-byte `XCRSST01` trailer against the total `file_bytes` length.
    pub fn decode(trailer_bytes: &[u8], file_bytes: u64) -> Result<Self, DiskFormatError> {
        if trailer_bytes.len() != KV_SST_TRAILER_BYTES || file_bytes < KV_SST_TRAILER_BYTES as u64 {
            return Err(DiskFormatError::InvalidData(
                "SSTable is shorter than trailer",
            ));
        }
        let trailer_start = file_bytes - KV_SST_TRAILER_BYTES as u64;
        let mut tc = SliceCursor::new(trailer_bytes);
        let index_offset = tc.read_u64()?;
        let bloom_offset = tc.read_u64()?;
        let footer_offset = tc.read_u64()?;
        let entry_count = tc.read_u64()?;
        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(tc.read_bytes(32)?);
        let magic = tc.read_bytes(8)?;
        if magic != KV_SST_MAGIC {
            return Err(DiskFormatError::InvalidData("SSTable has invalid magic"));
        }
        if entry_count == 0
            || index_offset > bloom_offset
            || bloom_offset > footer_offset
            || footer_offset > trailer_start
        {
            return Err(DiskFormatError::InvalidData(
                "SSTable has invalid section offsets",
            ));
        }
        Ok(Self {
            index_offset,
            bloom_offset,
            footer_offset,
            entry_count,
            checksum,
        })
    }
}

/// Parsed in-memory metadata of a verified `XCRSST01` SSTable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvSstMeta {
    pub file_bytes: u64,
    pub trailer: KvSstTrailer,
    pub index: Vec<KvSparseIndexEntry>,
    pub bloom: KvBloomFilter,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
}

/// Outcome of a point lookup inside an `XCRSST01` SSTable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvSstLookup {
    /// Key was present in the table (`None` means a Delete tombstone).
    Found(Option<Vec<u8>>),
    /// Key was not present in the table.
    NotFound,
}

/// Computes the SHA3-256 batch-frame checksum (`"XCR.KV.WAL.V1" || payload_len_le || payload`).
pub fn kv_wal_frame_checksum(payload_len: u32, payload: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(KV_WAL_CHECKSUM_DOMAIN.as_bytes());
    h.update(&payload_len.to_le_bytes());
    h.update(payload);
    h.finalize()
}

/// Encodes one KV `Put` or `Delete` record into `buf` (shared by `XCRKWL01` and `XCRSST01`).
pub fn encode_kv_record(
    key: &[u8],
    val: Option<&[u8]>,
    buf: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    let key_len = to_u32(key.len(), "key length exceeds u32")?;
    match val {
        Some(v) => {
            let val_len = to_u32(v.len(), "value length exceeds u32")?;
            buf.push(KV_KIND_PUT);
            buf.extend_from_slice(&key_len.to_le_bytes());
            buf.extend_from_slice(key);
            buf.extend_from_slice(&val_len.to_le_bytes());
            buf.extend_from_slice(v);
        }
        None => {
            buf.push(KV_KIND_DELETE);
            buf.extend_from_slice(&key_len.to_le_bytes());
            buf.extend_from_slice(key);
        }
    }
    Ok(())
}

fn decode_kv_record_cursor(cursor: &mut SliceCursor<'_>) -> Result<KvEntry, DiskFormatError> {
    let kind = cursor.read_u8()?;
    let key_len = cursor.read_u32()? as usize;
    let key = cursor.read_bytes(key_len)?.to_vec();
    match kind {
        KV_KIND_PUT => {
            let val_len = cursor.read_u32()? as usize;
            let val = cursor.read_bytes(val_len)?.to_vec();
            Ok((key, Some(val)))
        }
        KV_KIND_DELETE => Ok((key, None)),
        _ => Err(DiskFormatError::InvalidData("unknown KV record kind")),
    }
}

/// Decodes one KV `Put`/`Delete` record starting at `*pos`, advancing `*pos` on success.
pub fn decode_kv_record(bytes: &[u8], pos: &mut usize) -> Result<KvEntry, DiskFormatError> {
    if *pos > bytes.len() {
        return Err(DiskFormatError::InvalidData(
            "unexpected end of encoded buffer",
        ));
    }
    let mut cursor = SliceCursor::new(&bytes[*pos..]);
    let entry = decode_kv_record_cursor(&mut cursor)?;
    *pos += cursor.pos;
    Ok(entry)
}

/// Encodes a batch of [`BatchOp`]s into one `XCRKWL01` checksummed WAL frame.
pub fn encode_kv_wal_frame(ops: &[BatchOp]) -> Result<Vec<u8>, DiskFormatError> {
    let op_count = to_u32(ops.len(), "batch operation count exceeds u32")?;
    let mut payload = Vec::with_capacity(4 + ops.len() * 16);
    payload.extend_from_slice(&op_count.to_le_bytes());
    for op in ops {
        match op {
            BatchOp::Put(k, v) => encode_kv_record(k, Some(v), &mut payload)?,
            BatchOp::Delete(k) => encode_kv_record(k, None, &mut payload)?,
        }
    }
    let payload_len = to_u32(payload.len(), "WAL batch payload exceeds u32")?;
    let checksum = kv_wal_frame_checksum(payload_len, &payload);
    let mut frame = Vec::with_capacity(KV_WAL_FRAME_HEADER_BYTES + payload.len());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&checksum);
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes the inner payload of one verified `XCRKWL01` batch frame.
pub fn decode_kv_wal_payload(payload: &[u8]) -> Result<Vec<KvEntry>, DiskFormatError> {
    let mut cursor = SliceCursor::new(payload);
    let op_count = cursor.read_u32()? as usize;
    let mut ops = Vec::with_capacity(op_count.min(1024));
    for _ in 0..op_count {
        ops.push(decode_kv_record_cursor(&mut cursor)?);
    }
    if cursor.remaining() != 0 {
        return Err(DiskFormatError::InvalidData(
            "trailing bytes in WAL batch payload",
        ));
    }
    Ok(ops)
}

/// Scans `tail_after_first_byte` to detect whether any complete SHA3-256-valid `XCRKWL01` batch
/// frame begins inside the slice, distinguishing mid-file `payload_len` corruption from a genuine
/// truncated tail.
pub fn kv_wal_has_valid_frame_in_tail(tail_after_first_byte: &[u8]) -> bool {
    if tail_after_first_byte.len() < KV_WAL_FRAME_HEADER_BYTES {
        return false;
    }
    let last_start = tail_after_first_byte.len() - KV_WAL_FRAME_HEADER_BYTES;
    for i in 0..=last_start {
        let payload_len = u32::from_le_bytes([
            tail_after_first_byte[i],
            tail_after_first_byte[i + 1],
            tail_after_first_byte[i + 2],
            tail_after_first_byte[i + 3],
        ]);
        let Some(end) = i
            .checked_add(KV_WAL_FRAME_HEADER_BYTES)
            .and_then(|v| v.checked_add(payload_len as usize))
        else {
            continue;
        };
        if end > tail_after_first_byte.len() {
            continue;
        }
        let stored_checksum = &tail_after_first_byte[i + 4..i + KV_WAL_FRAME_HEADER_BYTES];
        let payload = &tail_after_first_byte[i + KV_WAL_FRAME_HEADER_BYTES..end];
        if stored_checksum == kv_wal_frame_checksum(payload_len, payload) {
            return true;
        }
    }
    false
}

/// Pure in-memory replay of a complete `XCRKWL01` WAL byte slice.
///
/// Returns `(decoded_batches, clean_offset, had_torn_tail)`:
/// - Rejects missing/invalid header magic, mid-file length corruption, mid-file checksum
///   corruption, or malformed payloads inside checksum-verified frames.
/// - Tolerates a torn final frame (truncated header/payload or corrupt final-frame checksum),
///   reporting `had_torn_tail = true` and `clean_offset` at the end of the last intact frame.
pub fn replay_kv_wal_bytes(
    raw: &[u8],
) -> Result<(Vec<Vec<KvEntry>>, usize, bool), DiskFormatError> {
    if raw.len() < KV_WAL_MAGIC.len() {
        return Err(DiskFormatError::InvalidData(
            "WAL file shorter than header magic",
        ));
    }
    if raw[..KV_WAL_MAGIC.len()] != KV_WAL_MAGIC {
        return Err(DiskFormatError::InvalidData("invalid KV WAL header magic"));
    }
    let mut batches = Vec::new();
    let mut offset = KV_WAL_MAGIC.len();
    let mut truncated = false;
    while offset < raw.len() {
        if raw.len() - offset < KV_WAL_FRAME_HEADER_BYTES {
            truncated = true;
            break;
        }
        let hdr = &raw[offset..offset + KV_WAL_FRAME_HEADER_BYTES];
        let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let frame_end = offset
            .checked_add(KV_WAL_FRAME_HEADER_BYTES)
            .and_then(|v| v.checked_add(payload_len as usize));
        let Some(frame_end) = frame_end.filter(|&end| end <= raw.len()) else {
            let remaining = (raw.len() - offset) as u64;
            if remaining > 1
                && remaining <= KV_MAX_TAIL_SCAN_BYTES
                && kv_wal_has_valid_frame_in_tail(&raw[offset + 1..])
            {
                return Err(DiskFormatError::InvalidData(
                    "corrupt mid-file WAL frame length",
                ));
            }
            truncated = true;
            break;
        };
        let payload = &raw[offset + KV_WAL_FRAME_HEADER_BYTES..frame_end];
        let expected = kv_wal_frame_checksum(payload_len, payload);
        if hdr[4..KV_WAL_FRAME_HEADER_BYTES] != expected {
            if frame_end < raw.len() {
                return Err(DiskFormatError::InvalidData(
                    "corrupt mid-file WAL frame checksum",
                ));
            }
            truncated = true;
            break;
        }
        batches.push(decode_kv_wal_payload(payload)?);
        offset = frame_end;
    }
    Ok((batches, offset, truncated))
}

/// Encodes sorted `(key, Option<val>)` entries into a complete immutable `XCRSST01` SSTable image
/// (data section, stride-16 sparse index, Bloom filter, min/max footer, and 72-byte SHA3-256
/// trailer).
pub fn encode_kv_sst_bytes<'a>(
    entries: impl IntoIterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    entry_count: usize,
) -> Result<Vec<u8>, DiskFormatError> {
    if entry_count == 0 {
        return Err(DiskFormatError::InvalidInput("SSTable cannot be empty"));
    }
    let mut buf = Vec::new();
    let mut index = Vec::with_capacity(entry_count.div_ceil(KV_SPARSE_INDEX_STRIDE));
    let mut bloom = KvBloomFilter::new(entry_count);
    let mut min_key: Option<Vec<u8>> = None;
    let mut max_key: Option<Vec<u8>> = None;
    let mut actual_count = 0usize;

    for (i, (key, val)) in entries.into_iter().enumerate() {
        if i.is_multiple_of(KV_SPARSE_INDEX_STRIDE) {
            index.push(KvSparseIndexEntry {
                key: key.to_vec(),
                offset: buf.len() as u64,
            });
        }
        if min_key.is_none() {
            min_key = Some(key.to_vec());
        }
        max_key = Some(key.to_vec());
        bloom.insert(key);
        encode_kv_record(key, val, &mut buf)?;
        actual_count += 1;
    }

    if actual_count != entry_count {
        return Err(DiskFormatError::InvalidInput(
            "SSTable entry_count does not match iterator length",
        ));
    }

    let min_key = min_key.unwrap_or_default();
    let max_key = max_key.unwrap_or_default();
    let index_offset = buf.len() as u64;

    let index_count = to_u32(index.len(), "SSTable sparse index count exceeds u32")?;
    buf.extend_from_slice(&index_count.to_le_bytes());
    for entry in &index {
        buf.extend_from_slice(&entry.offset.to_le_bytes());
        let klen = to_u32(entry.key.len(), "SSTable index key exceeds u32")?;
        buf.extend_from_slice(&klen.to_le_bytes());
        buf.extend_from_slice(&entry.key);
    }

    let bloom_offset = buf.len() as u64;
    bloom.encode_into(&mut buf)?;

    let footer_offset = buf.len() as u64;
    let min_len = to_u32(min_key.len(), "SSTable min_key exceeds u32")?;
    buf.extend_from_slice(&min_len.to_le_bytes());
    buf.extend_from_slice(&min_key);
    let max_len = to_u32(max_key.len(), "SSTable max_key exceeds u32")?;
    buf.extend_from_slice(&max_len.to_le_bytes());
    buf.extend_from_slice(&max_key);

    buf.extend_from_slice(&index_offset.to_le_bytes());
    buf.extend_from_slice(&bloom_offset.to_le_bytes());
    buf.extend_from_slice(&footer_offset.to_le_bytes());
    buf.extend_from_slice(&(entry_count as u64).to_le_bytes());

    let checksum = sha3_256(&buf);
    buf.extend_from_slice(&checksum);
    buf.extend_from_slice(&KV_SST_MAGIC);
    Ok(buf)
}

/// Decodes the `min_key` / `max_key` footer section of an `XCRSST01` file.
pub fn decode_kv_sst_footer(footer_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), DiskFormatError> {
    let mut fc = SliceCursor::new(footer_bytes);
    let min_len = fc.read_u32()? as usize;
    let min_key = fc.read_bytes(min_len)?.to_vec();
    let max_len = fc.read_u32()? as usize;
    let max_key = fc.read_bytes(max_len)?.to_vec();
    if fc.remaining() != 0 {
        return Err(DiskFormatError::InvalidData(
            "SSTable has trailing footer bytes",
        ));
    }
    Ok((min_key, max_key))
}

/// Decodes the sparse binary-search index section of an `XCRSST01` file, validating every anchor
/// offset against `index_offset`.
pub fn decode_kv_sst_sparse_index(
    index_bytes: &[u8],
    index_offset: u64,
) -> Result<Vec<KvSparseIndexEntry>, DiskFormatError> {
    let mut ic = SliceCursor::new(index_bytes);
    let index_count = ic.read_u32()? as usize;
    let mut index = Vec::with_capacity(index_count.min(4096));
    for _ in 0..index_count {
        let offset = ic.read_u64()?;
        if offset >= index_offset {
            return Err(DiskFormatError::InvalidData(
                "SSTable sparse index offset out of range",
            ));
        }
        let klen = ic.read_u32()? as usize;
        let key = ic.read_bytes(klen)?.to_vec();
        index.push(KvSparseIndexEntry { key, offset });
    }
    if ic.remaining() != 0 || index.is_empty() {
        return Err(DiskFormatError::InvalidData(
            "SSTable has malformed sparse index",
        ));
    }
    Ok(index)
}

/// Verifies the full-file SHA3-256 checksum and decodes trailer, footer, Bloom filter, and sparse
/// index from an in-memory `XCRSST01` SSTable image.
pub fn decode_kv_sst_meta(sst_bytes: &[u8]) -> Result<KvSstMeta, DiskFormatError> {
    let file_bytes = sst_bytes.len() as u64;
    if sst_bytes.len() < KV_SST_TRAILER_BYTES {
        return Err(DiskFormatError::InvalidData(
            "SSTable is shorter than trailer",
        ));
    }
    let trailer_start = sst_bytes.len() - KV_SST_TRAILER_BYTES;
    let trailer = KvSstTrailer::decode(&sst_bytes[trailer_start..], file_bytes)?;
    let hashed_len = sst_bytes.len() - KV_SST_CHECKSUM_AND_MAGIC_BYTES;
    if sha3_256(&sst_bytes[..hashed_len]) != trailer.checksum {
        return Err(DiskFormatError::InvalidData("SSTable checksum mismatch"));
    }
    let footer_start = trailer.footer_offset as usize;
    let bloom_start = trailer.bloom_offset as usize;
    let index_start = trailer.index_offset as usize;
    let (min_key, max_key) = decode_kv_sst_footer(&sst_bytes[footer_start..trailer_start])?;
    let bloom = KvBloomFilter::decode(&sst_bytes[bloom_start..footer_start])?;
    let index =
        decode_kv_sst_sparse_index(&sst_bytes[index_start..bloom_start], trailer.index_offset)?;
    Ok(KvSstMeta {
        file_bytes,
        trailer,
        index,
        bloom,
        min_key,
        max_key,
    })
}

/// Computes the `(start_offset, end_offset)` byte slice of the sparse-index block that may
/// contain `key` inside an `XCRSST01` data section.
pub fn kv_sst_block_range(
    index: &[KvSparseIndexEntry],
    index_offset: u64,
    key: &[u8],
) -> (u64, u64) {
    let pos = index.partition_point(|e| e.key.as_slice() <= key);
    let slot = pos.saturating_sub(1);
    let start = index[slot].offset;
    let end = index.get(slot + 1).map_or(index_offset, |e| e.offset);
    (start, end)
}

/// Scans one sorted data block extracted from an `XCRSST01` file for exact key `key`.
pub fn kv_sst_lookup_in_block(block: &[u8], key: &[u8]) -> Result<KvSstLookup, DiskFormatError> {
    let mut cursor = SliceCursor::new(block);
    while cursor.remaining() > 0 {
        let (rec_key, rec_val) = decode_kv_record_cursor(&mut cursor)?;
        match rec_key.as_slice().cmp(key) {
            Ordering::Equal => return Ok(KvSstLookup::Found(rec_val)),
            Ordering::Greater => break,
            Ordering::Less => {}
        }
    }
    Ok(KvSstLookup::NotFound)
}

/// Performs a complete point lookup against an in-memory `XCRSST01` image using `meta`'s min/max
/// bounds, Bloom filter, and sparse index.
///
/// Returns `(lookup_result, bloom_skipped)`.
pub fn kv_sst_lookup_bytes(
    sst_bytes: &[u8],
    meta: &KvSstMeta,
    key: &[u8],
) -> Result<(KvSstLookup, bool), DiskFormatError> {
    if key < meta.min_key.as_slice() || key > meta.max_key.as_slice() {
        return Ok((KvSstLookup::NotFound, false));
    }
    if !meta.bloom.may_contain(key) {
        return Ok((KvSstLookup::NotFound, true));
    }
    let (start, end) = kv_sst_block_range(&meta.index, meta.trailer.index_offset, key);
    let block = sst_bytes
        .get(start as usize..end as usize)
        .ok_or(DiskFormatError::InvalidData(
            "SSTable block range out of bounds",
        ))?;
    Ok((kv_sst_lookup_in_block(block, key)?, false))
}

/// Decodes every sorted record from an `XCRSST01` data section (`&sst_bytes[..index_offset]`).
pub fn kv_sst_decode_all_records(data_section: &[u8]) -> Result<Vec<KvEntry>, DiskFormatError> {
    let mut cursor = SliceCursor::new(data_section);
    let mut out = Vec::new();
    while cursor.remaining() > 0 {
        out.push(decode_kv_record_cursor(&mut cursor)?);
    }
    Ok(out)
}

/// Computes the smallest byte string strictly greater than every key starting with `prefix`, or
/// `None` if `prefix` is empty or all `0xFF`.
pub fn kv_prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last < u8::MAX {
            upper.push(last + 1);
            return Some(upper);
        }
    }
    None
}

/// Parses a numbered `DiskStateStore` filename such as `"sst-42.dat"` or `"wal-7.log"`.
pub fn kv_parse_numbered_file(name: &str, prefix: &str, suffix: &str) -> Option<u64> {
    name.strip_prefix(prefix)?
        .strip_suffix(suffix)?
        .parse::<u64>()
        .ok()
}

/// Memtable byte accounting helper matching `DiskStateStore` (`key + val + 16B`).
#[inline]
pub fn kv_entry_mem_bytes(key: &[u8], val: &Option<Vec<u8>>) -> usize {
    key.len()
        .saturating_add(val.as_ref().map_or(0, Vec::len))
        .saturating_add(KV_MEMTABLE_ENTRY_OVERHEAD)
}

// ============================================================================================== //
// 3. RAID-6 `GF(2^8)` ECC Math & Parity Sidecar Codec (`XCRSCRB1` / `XCRSCRB2`)
// ============================================================================================== //

/// V1 WAL RAID-6 parity sidecar magic (20-byte header without full-file WAL digest).
pub const SCRUB_MAGIC: [u8; 8] = *b"XCRSCRB1";
/// V2 WAL RAID-6 parity sidecar magic (52-byte header with 32-byte full-file SHA-256 WAL digest).
pub const SCRUB_MAGIC_V2: [u8; 8] = *b"XCRSCRB2";
/// Fixed sector size (`4 KiB`) protected by RAID-6 `P + Q` parity.
pub const SCRUB_SECTOR_BYTES: usize = 4_096;
/// Maximum number of `4 KiB` data sectors per RAID-6 stripe group (`64 KiB` per stripe).
pub const SCRUB_STRIPE_SECTORS: usize = 16;
/// Domain-separation tag authenticating `.parity` sidecars.
pub const WAL_SCRUB_MAC_DOMAIN: &str = "XCR.STORAGE.WAL_SCRUB_MAC.V1";
/// Reduction byte of the RAID-6 `GF(2^8)` primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
pub const RAID6_GF_POLY: u8 = 0x1d;

/// Constant-time multiplication in `GF(2^8)` modulo `0x11D` (`x^8 + x^4 + x^3 + x^2 + 1`).
#[inline]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = (b & 1).wrapping_neg();
        p ^= a & mask;
        let hi = a & 0x80;
        a <<= 1;
        let red = (hi >> 7).wrapping_neg();
        a ^= RAID6_GF_POLY & red;
        b >>= 1;
        i += 1;
    }
    p
}

/// Computes `2^exp` in `GF(2^8)` modulo `0x11D` (the RAID-6 `Q`-syndrome weight for sector `exp`).
#[inline]
pub const fn gf256_pow2(exp: usize) -> u8 {
    let mut acc = 1u8;
    let mut i = 0;
    while i < exp {
        acc = gf256_mul(acc, 2);
        i += 1;
    }
    acc
}

/// Multiplicative inverse in `GF(2^8)` modulo `0x11D` via `base^254` (`0` maps to `0`).
#[inline]
pub const fn gf256_inv(mut base: u8) -> u8 {
    let mut exp = 254u8;
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf256_mul(acc, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    acc
}

/// Computes RAID-6 `P` (XOR) and `Q` (`2^i`-weighted `GF(2^8)`) `4 KiB` parity blocks for a
/// stripe of up to [`SCRUB_STRIPE_SECTORS`] data sectors.
pub fn compute_raid6_stripe_pq(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
) -> ([u8; SCRUB_SECTOR_BYTES], [u8; SCRUB_SECTOR_BYTES]) {
    let mut p = [0u8; SCRUB_SECTOR_BYTES];
    let mut q = [0u8; SCRUB_SECTOR_BYTES];
    for (idx, sec) in sectors.iter().enumerate() {
        let coeff = gf256_pow2(idx);
        for b in 0..SCRUB_SECTOR_BYTES {
            p[b] ^= sec[b];
            q[b] ^= gf256_mul(coeff, sec[b]);
        }
    }
    (p, q)
}

/// Recovers a single erased sector `bad_idx` from the remaining stripe sectors and `P` parity.
pub fn heal_raid6_stripe_single_p(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
    p_blk: &[u8; SCRUB_SECTOR_BYTES],
    bad_idx: usize,
) -> [u8; SCRUB_SECTOR_BYTES] {
    let mut rec = *p_blk;
    for (idx, sec) in sectors.iter().enumerate() {
        if idx != bad_idx {
            for b in 0..SCRUB_SECTOR_BYTES {
                rec[b] ^= sec[b];
            }
        }
    }
    rec
}

/// Recovers a single erased sector `bad_idx` from the remaining stripe sectors and `Q` parity
/// (used when `P` itself suffered bit-rot).
pub fn heal_raid6_stripe_single_q(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
    q_blk: &[u8; SCRUB_SECTOR_BYTES],
    bad_idx: usize,
) -> [u8; SCRUB_SECTOR_BYTES] {
    let inv_gi = gf256_inv(gf256_pow2(bad_idx));
    let mut rec = [0u8; SCRUB_SECTOR_BYTES];
    for b in 0..SCRUB_SECTOR_BYTES {
        let mut q_rem = q_blk[b];
        for (idx, sec) in sectors.iter().enumerate() {
            if idx != bad_idx {
                q_rem ^= gf256_mul(gf256_pow2(idx), sec[b]);
            }
        }
        rec[b] = gf256_mul(q_rem, inv_gi);
    }
    rec
}

/// Recovers two simultaneously erased sectors `(bad_i, bad_j)` (`bad_i != bad_j`) by solving the
/// `2x2` linear system over `GF(2^8)`:
/// `D_i ^ D_j = S_p` and `g^i * D_i ^ g^j * D_j = S_q` => `(g^i ^ g^j) * D_i = S_q ^ (g^j * S_p)`.
pub fn heal_raid6_stripe_dual(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
    p_blk: &[u8; SCRUB_SECTOR_BYTES],
    q_blk: &[u8; SCRUB_SECTOR_BYTES],
    bad_i: usize,
    bad_j: usize,
) -> ([u8; SCRUB_SECTOR_BYTES], [u8; SCRUB_SECTOR_BYTES]) {
    let gi = gf256_pow2(bad_i);
    let gj = gf256_pow2(bad_j);
    let inv_denom = gf256_inv(gi ^ gj);
    let mut rec_i = [0u8; SCRUB_SECTOR_BYTES];
    let mut rec_j = [0u8; SCRUB_SECTOR_BYTES];
    for b in 0..SCRUB_SECTOR_BYTES {
        let mut sp = p_blk[b];
        let mut sq = q_blk[b];
        for (idx, sec) in sectors.iter().enumerate() {
            if idx != bad_i && idx != bad_j {
                sp ^= sec[b];
                sq ^= gf256_mul(gf256_pow2(idx), sec[b]);
            }
        }
        let di = gf256_mul(sq ^ gf256_mul(gj, sp), inv_denom);
        let dj = sp ^ di;
        rec_i[b] = di;
        rec_j[b] = dj;
    }
    (rec_i, rec_j)
}

/// Parsed header of a verified `XCRSCRB1` or `XCRSCRB2` parity sidecar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalParityHeader {
    pub is_v2: bool,
    pub wal_len: u64,
    pub stripe_groups: u32,
    pub wal_digest: Option<[u8; 32]>,
    pub stripes_offset: usize,
    pub body_end: usize,
}

/// Verifies the trailing `XCR.STORAGE.WAL_SCRUB_MAC.V1` authenticator and parses the header of a
/// V1 (`XCRSCRB1`) or V2 (`XCRSCRB2`) WAL parity sidecar.
pub fn parse_wal_parity_header(parity_bytes: &[u8]) -> Result<WalParityHeader, DiskFormatError> {
    let is_v2 = parity_bytes.len() >= 52 + 32 && parity_bytes[..8] == SCRUB_MAGIC_V2;
    let is_v1 = parity_bytes.len() >= 20 + 32 && parity_bytes[..8] == SCRUB_MAGIC;
    if !is_v2 && !is_v1 {
        return Err(DiskFormatError::InvalidData(
            "corrupt WAL parity sidecar header",
        ));
    }
    let body_end = parity_bytes.len() - 32;
    let expected_checksum = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[&parity_bytes[..body_end]]);
    if expected_checksum.as_bytes() != &parity_bytes[body_end..] {
        return Err(DiskFormatError::InvalidData(
            "WAL parity sidecar failed SHA-256 authentication",
        ));
    }
    let wal_len = u64::from_le_bytes([
        parity_bytes[8],
        parity_bytes[9],
        parity_bytes[10],
        parity_bytes[11],
        parity_bytes[12],
        parity_bytes[13],
        parity_bytes[14],
        parity_bytes[15],
    ]);
    let stripe_groups = u32::from_le_bytes([
        parity_bytes[16],
        parity_bytes[17],
        parity_bytes[18],
        parity_bytes[19],
    ]);
    let wal_digest = is_v2.then(|| {
        let mut d = [0u8; 32];
        d.copy_from_slice(&parity_bytes[20..52]);
        d
    });
    let stripes_offset = if is_v2 { 52 } else { 20 };
    Ok(WalParityHeader {
        is_v2,
        wal_len,
        stripe_groups,
        wal_digest,
        stripes_offset,
        body_end,
    })
}

/// Encodes a complete authenticated `XCRSCRB2` RAID-6 parity sidecar covering all bytes of
/// `wal_raw`.
pub fn encode_wal_parity_sidecar(wal_raw: &[u8]) -> Vec<u8> {
    let total_len = wal_raw.len() as u64;
    let wal_digest = sha256(wal_raw);
    let total_sectors = wal_raw.len().div_ceil(SCRUB_SECTOR_BYTES);
    let stripe_groups = total_sectors.div_ceil(SCRUB_STRIPE_SECTORS);

    let mut out = Vec::with_capacity(
        64 + stripe_groups * (1 + SCRUB_STRIPE_SECTORS * 32 + 2 * SCRUB_SECTOR_BYTES + 64),
    );
    out.extend_from_slice(&SCRUB_MAGIC_V2);
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&(stripe_groups as u32).to_le_bytes());
    out.extend_from_slice(&wal_digest);

    for g in 0..stripe_groups {
        let start_sec = g * SCRUB_STRIPE_SECTORS;
        let count = (total_sectors - start_sec).min(SCRUB_STRIPE_SECTORS);
        let mut secs = Vec::with_capacity(count);
        out.push(count as u8);
        for s in 0..count {
            let byte_off = (start_sec + s) * SCRUB_SECTOR_BYTES;
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(wal_raw.len());
            let mut block = [0u8; SCRUB_SECTOR_BYTES];
            block[..end_off - byte_off].copy_from_slice(&wal_raw[byte_off..end_off]);
            out.extend_from_slice(&sha256(&block));
            secs.push(block);
        }
        let (p, q) = compute_raid6_stripe_pq(&secs);
        out.extend_from_slice(&sha256(&p));
        out.extend_from_slice(&sha256(&q));
        out.extend_from_slice(&p);
        out.extend_from_slice(&q);
    }

    let tag = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[&out]);
    out.extend_from_slice(tag.as_bytes());
    out
}

/// Pure in-memory RAID-6 WAL scrub and heal (`XCRSCRB1` / `XCRSCRB2`).
///
/// Verifies `parity_bytes`, heals up to 2 corrupted `4 KiB` sectors per 16-sector (`64 KiB`)
/// stripe group, verifies every healed sector digest and the full-file V2 digest, and commits the
/// healed bytes back into `wal_raw` atomically only if the entire scrub succeeds.
///
/// Returns the number of healed `4 KiB` sectors (`0` if `wal_raw` is already healthy, longer/
/// shorter than the parity snapshot, or already a 100% intact `XCRWAL02` log per `NODE-05`).
pub fn verify_and_heal_wal_bytes(
    wal_raw: &mut [u8],
    parity_bytes: &[u8],
) -> Result<usize, DiskFormatError> {
    let header = parse_wal_parity_header(parity_bytes)?;
    let Ok(expected_wal_len) = usize::try_from(header.wal_len) else {
        return Ok(0);
    };
    if wal_raw.len() != expected_wal_len {
        return Ok(0);
    }

    let expected_groups = wal_raw
        .len()
        .div_ceil(SCRUB_SECTOR_BYTES)
        .div_ceil(SCRUB_STRIPE_SECTORS);
    if header.stripe_groups as usize != expected_groups {
        return Err(DiskFormatError::InvalidData(
            "WAL parity sidecar stripe group count mismatch",
        ));
    }

    if let Some(expected_digest) = header.wal_digest {
        if sha256(wal_raw) == expected_digest {
            return Ok(0);
        }
        if wal_is_intact_xcrwal(wal_raw) {
            return Ok(0);
        }
    } else if wal_is_intact_xcrwal(wal_raw) {
        return Ok(0);
    }

    let mut pos = header.stripes_offset;
    let body_end = header.body_end;
    let mut healed_total = 0usize;
    let mut staged: Option<Vec<u8>> = None;

    for g in 0..expected_groups {
        if pos >= body_end {
            return Err(DiskFormatError::InvalidData("truncated parity sidecar"));
        }
        let count = parity_bytes[pos] as usize;
        pos += 1;
        if count == 0 || count > SCRUB_STRIPE_SECTORS {
            return Err(DiskFormatError::InvalidData("invalid stripe sector count"));
        }
        let needed = count * 32 + 64 + 2 * SCRUB_SECTOR_BYTES;
        if pos + needed > body_end {
            return Err(DiskFormatError::InvalidData(
                "truncated stripe parity entry",
            ));
        }

        let mut sec_hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let mut h = [0u8; 32];
            h.copy_from_slice(&parity_bytes[pos..pos + 32]);
            pos += 32;
            sec_hashes.push(h);
        }
        let mut p_hash = [0u8; 32];
        p_hash.copy_from_slice(&parity_bytes[pos..pos + 32]);
        pos += 32;
        let mut q_hash = [0u8; 32];
        q_hash.copy_from_slice(&parity_bytes[pos..pos + 32]);
        pos += 32;

        let mut p_blk = [0u8; SCRUB_SECTOR_BYTES];
        p_blk.copy_from_slice(&parity_bytes[pos..pos + SCRUB_SECTOR_BYTES]);
        pos += SCRUB_SECTOR_BYTES;
        let mut q_blk = [0u8; SCRUB_SECTOR_BYTES];
        q_blk.copy_from_slice(&parity_bytes[pos..pos + SCRUB_SECTOR_BYTES]);
        pos += SCRUB_SECTOR_BYTES;

        let p_ok = sha256(&p_blk) == p_hash;
        let q_ok = sha256(&q_blk) == q_hash;

        let start_sec = g * SCRUB_STRIPE_SECTORS;
        let expected_count =
            (wal_raw.len().div_ceil(SCRUB_SECTOR_BYTES) - start_sec).min(SCRUB_STRIPE_SECTORS);
        if count != expected_count {
            return Err(DiskFormatError::InvalidData(
                "stripe sector count disagrees with WAL length",
            ));
        }

        let source: &[u8] = staged.as_deref().unwrap_or(wal_raw);
        let mut secs = Vec::with_capacity(count);
        let mut bad_indices = Vec::new();
        for (s, expected_h) in sec_hashes.iter().enumerate() {
            let byte_off = (start_sec + s) * SCRUB_SECTOR_BYTES;
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(source.len());
            let mut blk = [0u8; SCRUB_SECTOR_BYTES];
            blk[..end_off - byte_off].copy_from_slice(&source[byte_off..end_off]);
            if &sha256(&blk) != expected_h {
                bad_indices.push(s);
            }
            secs.push(blk);
        }

        if bad_indices.is_empty() {
            continue;
        }
        if bad_indices.len() == 1 && p_ok {
            let i = bad_indices[0];
            let rec = heal_raid6_stripe_single_p(&secs, &p_blk, i);
            if sha256(&rec) != sec_hashes[i] {
                return Err(DiskFormatError::InvalidData("RAID-6 P heal failed SHA-256"));
            }
            secs[i] = rec;
            healed_total += 1;
        } else if bad_indices.len() == 1 && q_ok {
            let i = bad_indices[0];
            let rec = heal_raid6_stripe_single_q(&secs, &q_blk, i);
            if sha256(&rec) != sec_hashes[i] {
                return Err(DiskFormatError::InvalidData("RAID-6 Q heal failed SHA-256"));
            }
            secs[i] = rec;
            healed_total += 1;
        } else if bad_indices.len() == 2 && p_ok && q_ok {
            let (i, j) = (bad_indices[0], bad_indices[1]);
            let (rec_i, rec_j) = heal_raid6_stripe_dual(&secs, &p_blk, &q_blk, i, j);
            if sha256(&rec_i) != sec_hashes[i] || sha256(&rec_j) != sec_hashes[j] {
                return Err(DiskFormatError::InvalidData(
                    "RAID-6 dual-sector heal failed SHA-256",
                ));
            }
            secs[i] = rec_i;
            secs[j] = rec_j;
            healed_total += 2;
        } else {
            return Err(DiskFormatError::InvalidData(
                "WAL bit-rot exceeds 2 sectors per 64 KiB stripe group",
            ));
        }

        let buf = staged.get_or_insert_with(|| wal_raw.to_vec());
        for &s in &bad_indices {
            let byte_off = (start_sec + s) * SCRUB_SECTOR_BYTES;
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(buf.len());
            buf[byte_off..end_off].copy_from_slice(&secs[s][..end_off - byte_off]);
        }
    }

    if healed_total > 0
        && let Some(healed_buf) = staged
    {
        if let Some(expected_digest) = header.wal_digest
            && sha256(&healed_buf) != expected_digest
        {
            return Err(DiskFormatError::InvalidData(
                "healed WAL failed full-file digest check",
            ));
        }
        wal_raw.copy_from_slice(&healed_buf);
    }
    Ok(healed_total)
}

// ============================================================================================== //
// 4. Node Persistent Envelope Magics & Pure Codecs (`xcr-node/src/mesh_node/*`)
// ============================================================================================== //

// ---------------------------------------------------------------------------------------------- //
// 4.1 `seal_chain.bin` (`XCRSCH01`) & `seal_chain_root.bin` (40B / 57B / 73B)
// ---------------------------------------------------------------------------------------------- //

/// Filename holding the persisted chain of applied seals.
pub const SEAL_CHAIN_FILE: &str = "seal_chain.bin";
/// 8-byte header magic of `seal_chain.bin`.
pub const SEAL_CHAIN_MAGIC: [u8; 8] = *b"XCRSCH01";
/// Domain-separation tag authenticating each record in `seal_chain.bin`.
pub const SEAL_CHAIN_DOMAIN: &str = "XCR.NODE.SEAL_CHAIN.V1";
/// Longest accepted record body inside `seal_chain.bin`.
pub const SEAL_CHAIN_MAX_RECORD_BYTES: usize = 512 * 1024;
/// Entry kind byte for bundle-only records in `seal_chain.bin`.
pub const SEAL_CHAIN_ENTRY_NONE: u8 = 0;
/// Entry kind byte for seal-link records in `seal_chain.bin`.
pub const SEAL_CHAIN_ENTRY_LINK: u8 = 1;
/// Entry kind byte for checkpoint handover records in `seal_chain.bin`.
pub const SEAL_CHAIN_ENTRY_HANDOVER: u8 = 2;
/// Filename holding the last attested `(EpochId, StateCommitment)` root.
pub const SEAL_CHAIN_ROOT_FILE: &str = "seal_chain_root.bin";

/// Appends one length-prefixed, domain-MAC'd `XCRSCH01` record (`len[4] || body || check[32]`)
/// into `out`.
pub fn encode_seal_chain_record_into(
    body: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if body.len() > SEAL_CHAIN_MAX_RECORD_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "seal chain record exceeds SEAL_CHAIN_MAX_RECORD_BYTES",
        ));
    }
    let check = domain_hash(SEAL_CHAIN_DOMAIN, &[body]);
    out.reserve(4 + body.len() + 32);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(check.as_bytes());
    Ok(())
}

/// Encodes one length-prefixed, domain-MAC'd `XCRSCH01` record (`len[4] || body || check[32]`).
pub fn encode_seal_chain_record(body: &[u8]) -> Result<Vec<u8>, DiskFormatError> {
    let mut out = Vec::with_capacity(4 + body.len() + 32);
    encode_seal_chain_record_into(body, &mut out)?;
    Ok(out)
}

/// Reads and verifies one `XCRSCH01` record at `*pos`, returning its body slice and advancing
/// `*pos` on success. Returns `None` at EOF or on any torn/corrupt record.
pub fn decode_seal_chain_record<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start = *pos;
    let len_bytes = bytes.get(start..start.checked_add(4)?)?;
    let len = u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    if len > SEAL_CHAIN_MAX_RECORD_BYTES {
        return None;
    }
    let body_start = start.checked_add(4)?;
    let body_end = body_start.checked_add(len)?;
    let check_end = body_end.checked_add(32)?;
    let body = bytes.get(body_start..body_end)?;
    let check = bytes.get(body_end..check_end)?;
    if domain_hash(SEAL_CHAIN_DOMAIN, &[body]).as_bytes() != check {
        return None;
    }
    *pos = check_end;
    Some(body)
}

/// Decodes every intact record from a `seal_chain.bin` byte buffer, stopping at EOF or the first
/// torn/corrupt record. Returns `None` if the `XCRSCH01` header magic is missing, otherwise
/// `Some((bodies, clean_byte_len))`.
pub fn decode_seal_chain_file(bytes: &[u8]) -> Option<(Vec<&[u8]>, usize)> {
    if bytes.get(..SEAL_CHAIN_MAGIC.len()) != Some(&SEAL_CHAIN_MAGIC[..]) {
        return None;
    }
    let mut pos = SEAL_CHAIN_MAGIC.len();
    let mut records = Vec::new();
    while let Some(body) = decode_seal_chain_record(bytes, &mut pos) {
        records.push(body);
    }
    Some((records, pos))
}

/// Encodes `seal_chain_root.bin`:
/// - `V1_256(h)`: 40-byte layout `epoch[8] || hash32[32]`;
/// - `V2_384`: 57-byte layout `epoch[8] || tag=2[1] || digest[48]`;
/// - `V3_512`: 73-byte layout `epoch[8] || tag=3[1] || digest[64]`.
pub fn encode_seal_chain_root(epoch: EpochId, commitment: StateCommitment) -> Vec<u8> {
    match commitment {
        StateCommitment::V1_256(root) => {
            let mut buf = Vec::with_capacity(40);
            buf.extend_from_slice(&epoch.0.to_le_bytes());
            buf.extend_from_slice(root.as_bytes());
            buf
        }
        wide => {
            let sc = wide.to_bytes();
            let mut buf = Vec::with_capacity(8 + sc.len());
            buf.extend_from_slice(&epoch.0.to_le_bytes());
            buf.extend_from_slice(&sc);
            buf
        }
    }
}

/// Decodes a `seal_chain_root.bin` payload (`40B`, `57B`, or `73B`).
pub fn decode_seal_chain_root(bytes: &[u8]) -> Option<(EpochId, StateCommitment)> {
    let epoch = EpochId(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?));
    match bytes.len() {
        40 => Some((
            epoch,
            StateCommitment::v1(Hash32::from_bytes(bytes[8..].try_into().ok()?)),
        )),
        57 | 73 => {
            let sc = StateCommitment::from_bytes(&bytes[8..])?;
            (!matches!(sc, StateCommitment::V1_256(_))).then_some((epoch, sc))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------- //
// 4.2 `seal_snapshots/<epoch>.bin` (`XCRSSN01` / `XCRSSN02` / `XCRSSN03`)
// ---------------------------------------------------------------------------------------------- //

/// Directory name holding persisted seal snapshots.
pub const SEAL_SNAPSHOT_DIR: &str = "seal_snapshots";
/// V1 seal snapshot magic (`V1_256` commitment, `u32` item count).
pub const SEAL_SNAPSHOT_MAGIC: [u8; 8] = *b"XCRSSN01";
/// V2 seal snapshot magic (self-identifying wide commitment `V2_384`/`V3_512`, `u32` item count).
pub const SEAL_SNAPSHOT_MAGIC_V2: [u8; 8] = *b"XCRSSN02";
/// V3 seal snapshot magic (self-identifying `V1_256`/`V2_384`/`V3_512` commitment, `u64` item
/// count; eliminates `u32` truncation above `4,294,967,295` items, `WAL Audit H-6`).
pub const SEAL_SNAPSHOT_MAGIC_V3: [u8; 8] = *b"XCRSSN03";
/// Alias for [`SEAL_SNAPSHOT_MAGIC_V3`].
pub const SNAPSHOT_MAGIC_V3: [u8; 8] = SEAL_SNAPSHOT_MAGIC_V3;
/// Trailing domain-hash authenticator tag for `seal_snapshots/<epoch>.bin`.
pub const SEAL_SNAPSHOT_CHECK_DOMAIN: &str = "XCR.NODE.SEAL_SNAPSHOT_FILE.V1";

/// Verified header and borrowed framed-items body of a persisted seal snapshot file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealSnapshotEnvelope<'a> {
    pub epoch: EpochId,
    pub commitment: StateCommitment,
    pub item_count: u64,
    pub framed_items: &'a [u8],
}

/// Writes an `XCRSSN03` header (`u64` item count, self-identifying `StateCommitment` of any width)
/// into `out` before streaming framed sync items. Finish the file by calling
/// [`finalize_seal_snapshot_envelope`].
pub fn encode_seal_snapshot_header_v3_into(
    epoch: EpochId,
    commitment: StateCommitment,
    item_count: u64,
    out: &mut Vec<u8>,
) {
    let sc_bytes = commitment.to_bytes();
    out.extend_from_slice(&SEAL_SNAPSHOT_MAGIC_V3);
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.push(sc_bytes.len() as u8);
    out.extend_from_slice(&sc_bytes);
    out.extend_from_slice(&item_count.to_le_bytes());
}

/// Writes the `XCRSSN01`/`XCRSSN02` header (when `item_count <= u32::MAX`) or automatically
/// upgrades to `XCRSSN03` (when `item_count > u32::MAX`) into `out` before streaming framed sync
/// items. Finish the file by calling [`finalize_seal_snapshot_envelope`].
pub fn encode_seal_snapshot_header_into(
    epoch: EpochId,
    commitment: StateCommitment,
    item_count: u64,
    out: &mut Vec<u8>,
) {
    let Ok(count_u32) = u32::try_from(item_count) else {
        encode_seal_snapshot_header_v3_into(epoch, commitment, item_count, out);
        return;
    };
    match commitment {
        StateCommitment::V1_256(root) => {
            out.extend_from_slice(&SEAL_SNAPSHOT_MAGIC);
            out.extend_from_slice(&epoch.0.to_le_bytes());
            out.extend_from_slice(root.as_bytes());
        }
        wide => {
            let sc_bytes = wide.to_bytes();
            out.extend_from_slice(&SEAL_SNAPSHOT_MAGIC_V2);
            out.extend_from_slice(&epoch.0.to_le_bytes());
            out.push(sc_bytes.len() as u8);
            out.extend_from_slice(&sc_bytes);
        }
    }
    out.extend_from_slice(&count_u32.to_le_bytes());
}

/// Appends the trailing 32-byte `XCR.NODE.SEAL_SNAPSHOT_FILE.V1` authenticator over `out`.
pub fn finalize_seal_snapshot_envelope(out: &mut Vec<u8>) {
    let check = domain_hash(SEAL_SNAPSHOT_CHECK_DOMAIN, &[out.as_slice()]);
    out.extend_from_slice(check.as_bytes());
}

/// Encodes a complete `XCRSSN03` snapshot file with a `u64` item count and self-identifying
/// commitment (`V1_256`, `V2_384`, or `V3_512`).
pub fn encode_seal_snapshot_envelope_v3(
    epoch: EpochId,
    commitment: StateCommitment,
    item_count: u64,
    framed_items: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 8 + 66 + 8 + framed_items.len() + 32);
    encode_seal_snapshot_header_v3_into(epoch, commitment, item_count, &mut out);
    out.extend_from_slice(framed_items);
    finalize_seal_snapshot_envelope(&mut out);
    out
}

/// Encodes a complete `XCRSSN01` (`V1_256`), `XCRSSN02` (`V2_384`/`V3_512`), or `XCRSSN03`
/// (`item_count > u32::MAX`) snapshot file.
pub fn encode_seal_snapshot_envelope(
    epoch: EpochId,
    commitment: StateCommitment,
    item_count: u64,
    framed_items: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 8 + 66 + 8 + framed_items.len() + 32);
    encode_seal_snapshot_header_into(epoch, commitment, item_count, &mut out);
    out.extend_from_slice(framed_items);
    finalize_seal_snapshot_envelope(&mut out);
    out
}

/// Verifies the trailing MAC and decodes the envelope of an `XCRSSN01`, `XCRSSN02`, or `XCRSSN03`
/// snapshot.
pub fn decode_seal_snapshot_envelope(bytes: &[u8]) -> Option<SealSnapshotEnvelope<'_>> {
    let body_len = bytes.len().checked_sub(32)?;
    let (body, check) = bytes.split_at(body_len);
    let magic = body.get(..8)?;
    if (magic != SEAL_SNAPSHOT_MAGIC
        && magic != SEAL_SNAPSHOT_MAGIC_V2
        && magic != SEAL_SNAPSHOT_MAGIC_V3)
        || domain_hash(SEAL_SNAPSHOT_CHECK_DOMAIN, &[body]).as_bytes() != check
    {
        return None;
    }
    let epoch = EpochId(u64::from_le_bytes(body.get(8..16)?.try_into().ok()?));
    let (commitment, pos) = if magic == SEAL_SNAPSHOT_MAGIC {
        let root = Hash32::from_bytes(body.get(16..48)?.try_into().ok()?);
        (StateCommitment::v1(root), 48usize)
    } else {
        let sc_len = usize::from(*body.get(16)?);
        let sc_end = 17usize.checked_add(sc_len)?;
        let sc = StateCommitment::from_bytes(body.get(17..sc_end)?)?;
        (sc, sc_end)
    };
    let (item_count, count_end) = if magic == SEAL_SNAPSHOT_MAGIC_V3 {
        let end = pos.checked_add(8)?;
        let count = u64::from_le_bytes(body.get(pos..end)?.try_into().ok()?);
        (count, end)
    } else {
        let end = pos.checked_add(4)?;
        let count = u64::from(u32::from_le_bytes(body.get(pos..end)?.try_into().ok()?));
        (count, end)
    };
    Some(SealSnapshotEnvelope {
        epoch,
        commitment,
        item_count,
        framed_items: &body[count_end..],
    })
}

// ---------------------------------------------------------------------------------------------- //
// 4.3 `epoch_state.bin` (`XCREPST2` — widened `i128` unsettled fees; legacy `XCREPST1` readable)
// ---------------------------------------------------------------------------------------------- //

/// Filename holding the persisted active-epoch snapshot.
pub const EPOCH_STATE_FILE: &str = "epoch_state.bin";
/// Legacy v1 8-byte header magic of `epoch_state.bin` (`i64` unsettled_fee_bits, `72B`).
pub const EPOCH_STATE_MAGIC_V1: [u8; 8] = *b"XCREPST1";
/// Current v2 8-byte header magic of `epoch_state.bin` (`i128` unsettled_fee_bits, `80B`, `[C-04]`).
pub const EPOCH_STATE_MAGIC_V2: [u8; 8] = *b"XCREPST2";
/// Active 8-byte header magic written by [`encode_epoch_state_header_into`].
pub const EPOCH_STATE_MAGIC: [u8; 8] = EPOCH_STATE_MAGIC_V2;
/// Domain-separation tag authenticating `epoch_state.bin`.
pub const EPOCH_STATE_DOMAIN: &str = "XCR.NODE.EPOCH_STATE.V1";
/// Fixed byte length of the legacy `XCREPST1` header prefix (`72B`).
pub const EPOCH_STATE_HEADER_LEN_V1: usize = 8 + 8 + 32 + 16 + 8;
/// Fixed byte length of the `XCREPST2` header prefix before member/bundle payloads (`80B`).
pub const EPOCH_STATE_HEADER_LEN: usize = 8 + 8 + 32 + 16 + 16;

/// Fixed scalar header fields of `epoch_state.bin` (`XCREPST2`, `[C-04]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochStateHeader {
    pub active_epoch: EpochId,
    pub active_epoch_seed: Hash32,
    pub endurance_balance: Amount,
    /// Signed unsettled fee balance in 12-decimal bits (`i128`, eliminating the 9.22M XCR `i64`
    /// truncation cliff `[C-04]`).
    pub unsettled_fee_bits: i128,
}

/// Appends the `XCREPST2` magic and fixed scalar header fields into `out`.
pub fn encode_epoch_state_header_into(header: &EpochStateHeader, out: &mut Vec<u8>) {
    out.extend_from_slice(&EPOCH_STATE_MAGIC_V2);
    out.extend_from_slice(&header.active_epoch.0.to_le_bytes());
    out.extend_from_slice(header.active_epoch_seed.as_bytes());
    out.extend_from_slice(&header.endurance_balance.bits().to_le_bytes());
    out.extend_from_slice(&header.unsettled_fee_bits.to_le_bytes());
}

/// Appends the trailing 32-byte `XCR.NODE.EPOCH_STATE.V1` authenticator over `out`.
pub fn finalize_epoch_state_envelope(out: &mut Vec<u8>) {
    let check = domain_hash(EPOCH_STATE_DOMAIN, &[out.as_slice()]);
    out.extend_from_slice(check.as_bytes());
}

/// Encodes a complete authenticated `XCREPST2` envelope with `tail_payload` (encoded committee
/// members and validator key bundles).
pub fn encode_epoch_state_envelope(header: &EpochStateHeader, tail_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(EPOCH_STATE_HEADER_LEN + tail_payload.len() + 32);
    encode_epoch_state_header_into(header, &mut out);
    out.extend_from_slice(tail_payload);
    finalize_epoch_state_envelope(&mut out);
    out
}

/// Verifies the trailing MAC and decodes either a current `XCREPST2` (`i128`, `80B`) or legacy
/// `XCREPST1` (`i64` widened to `i128`, `72B`) header plus borrowed tail payload (`[C-04]`).
pub fn decode_epoch_state_envelope(bytes: &[u8]) -> Option<(EpochStateHeader, &[u8])> {
    let (body, check) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
    if domain_hash(EPOCH_STATE_DOMAIN, &[body]).as_bytes() != check {
        return None;
    }
    let magic = body.get(..8)?;
    if magic == EPOCH_STATE_MAGIC_V2 {
        if body.len() < EPOCH_STATE_HEADER_LEN {
            return None;
        }
        let active_epoch = EpochId(u64::from_le_bytes(body[8..16].try_into().ok()?));
        let active_epoch_seed = Hash32::from_bytes(body[16..48].try_into().ok()?);
        let endurance_balance =
            Amount::from_bits(u128::from_le_bytes(body[48..64].try_into().ok()?));
        let unsettled_fee_bits = i128::from_le_bytes(body[64..80].try_into().ok()?);
        return Some((
            EpochStateHeader {
                active_epoch,
                active_epoch_seed,
                endurance_balance,
                unsettled_fee_bits,
            },
            &body[EPOCH_STATE_HEADER_LEN..],
        ));
    }
    if magic == EPOCH_STATE_MAGIC_V1 {
        if body.len() < EPOCH_STATE_HEADER_LEN_V1 {
            return None;
        }
        let active_epoch = EpochId(u64::from_le_bytes(body[8..16].try_into().ok()?));
        let active_epoch_seed = Hash32::from_bytes(body[16..48].try_into().ok()?);
        let endurance_balance =
            Amount::from_bits(u128::from_le_bytes(body[48..64].try_into().ok()?));
        let unsettled_fee_bits = i128::from(i64::from_le_bytes(body[64..72].try_into().ok()?));
        return Some((
            EpochStateHeader {
                active_epoch,
                active_epoch_seed,
                endurance_balance,
                unsettled_fee_bits,
            },
            &body[EPOCH_STATE_HEADER_LEN_V1..],
        ));
    }
    None
}

// ---------------------------------------------------------------------------------------------- //
// 4.4 `last_seal_shares.bin` (`XCRLSS02`)
// ---------------------------------------------------------------------------------------------- //

/// Filename holding the last applied seal's timestamp and shares.
pub const LAST_SEAL_SHARES_FILE: &str = "last_seal_shares.bin";
/// 8-byte header magic of `last_seal_shares.bin`.
pub const LAST_SEAL_SHARES_MAGIC: [u8; 8] = *b"XCRLSS02";

/// Encodes a `last_seal_shares.bin` envelope (`b"XCRLSS02" || epoch[8] || contents`).
pub fn encode_last_seal_shares_envelope(epoch: EpochId, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + contents.len());
    out.extend_from_slice(&LAST_SEAL_SHARES_MAGIC);
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.extend_from_slice(contents);
    out
}

/// Decodes a `last_seal_shares.bin` envelope, returning `(epoch, contents)`.
pub fn decode_last_seal_shares_envelope(bytes: &[u8]) -> Option<(EpochId, &[u8])> {
    let rest = bytes.strip_prefix(&LAST_SEAL_SHARES_MAGIC)?;
    let epoch = EpochId(u64::from_le_bytes(rest.get(..8)?.try_into().ok()?));
    Some((epoch, &rest[8..]))
}

// ---------------------------------------------------------------------------------------------- //
// 4.5 Stealth Persistence (`stealth_v3_meta.bin`, `stealth_memos.bin`, `stealth_directory.bin`)
// ---------------------------------------------------------------------------------------------- //

/// Maximum distinct candidate announcements retained per funded `one_time_address` (`NODE-03`).
pub const MAX_STEALTH_CANDIDATES_PER_UTXO: usize = 4;
/// Maximum published stealth addresses retained in `stealth_directory.bin`.
pub const MAX_STEALTH_DIRECTORY: usize = 100_000;
/// Filename of the persisted stealth meta-address directory.
pub const STEALTH_DIRECTORY_FILE: &str = "stealth_directory.bin";
/// Filename of the persisted encrypted stealth memos log.
pub const STEALTH_MEMOS_FILE: &str = "stealth_memos.bin";
/// Filename of the persisted V3 stealth metadata log (`janus_tag`, `out_ciphertext`).
pub const STEALTH_V3_META_FILE: &str = "stealth_v3_meta.bin";
/// Domain-separation tag deriving deterministic V3 stealth metadata lookup keys.
pub const STEALTH_V3_META_DOMAIN: &str = "XCR.NODE.STEALTH_V3_META.V1";
/// Fixed record header length in `stealth_memos.bin` (`32B addr || 1B len`).
pub const STEALTH_MEMO_HEADER_BYTES: usize = 33;
/// Fixed record header length in `stealth_v3_meta.bin` (`32B addr || 32B key || 16B janus || 2B len`).
pub const STEALTH_V3_META_HEADER_BYTES: usize = 82;

/// V3 stealth metadata (`janus_tag`, `out_ciphertext`) keyed by `(one_time_address, announcement_key)`.
pub type StealthV3MetaMap = BTreeMap<(Address, Hash32), ([u8; 16], Vec<u8>)>;

/// Deterministic lookup key pairing a V3 `(janus_tag, out_ciphertext)` entry with a specific
/// `(ephemeral_pub, view_tag, kem_ciphertext)` announcement candidate.
pub fn stealth_v3_meta_key(eph: &[u8; 32], view_tag: u8, kem_ct: &[u8]) -> Hash32 {
    domain_hash(STEALTH_V3_META_DOMAIN, &[eph, &[view_tag], kem_ct])
}

/// Appends one `stealth_v3_meta.bin` record (`32B addr || 32B key || 16B janus_tag || 2B len || out_ct`).
pub fn encode_stealth_v3_meta_record_into(
    one_time_address: &Address,
    key: &Hash32,
    janus_tag: &[u8; 16],
    out_ciphertext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if out_ciphertext.len() > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "stealth V3 out_ciphertext exceeds MAX_STEALTH_OUT_CIPHERTEXT_BYTES",
        ));
    }
    out.reserve(STEALTH_V3_META_HEADER_BYTES + out_ciphertext.len());
    out.extend_from_slice(one_time_address.as_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(janus_tag);
    out.extend_from_slice(&(out_ciphertext.len() as u16).to_le_bytes());
    out.extend_from_slice(out_ciphertext);
    Ok(())
}

/// Compacts a [`StealthV3MetaMap`] into its canonical `stealth_v3_meta.bin` byte layout.
pub fn encode_stealth_v3_meta_map(meta: &StealthV3MetaMap) -> Vec<u8> {
    let total: usize = meta
        .values()
        .map(|(_, ct)| STEALTH_V3_META_HEADER_BYTES + ct.len())
        .sum();
    let mut out = Vec::with_capacity(total);
    for ((addr, key), (janus, ct)) in meta {
        if ct.len() <= MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            let _ = encode_stealth_v3_meta_record_into(addr, key, janus, ct, &mut out);
        }
    }
    out
}

/// Decodes a `stealth_v3_meta.bin` buffer, stopping cleanly at any torn or out-of-bounds tail.
pub fn decode_stealth_v3_meta_bytes(raw: &[u8]) -> StealthV3MetaMap {
    let mut map = StealthV3MetaMap::new();
    let mut pos = 0usize;
    while pos + STEALTH_V3_META_HEADER_BYTES <= raw.len() {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&raw[pos..pos + 32]);
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw[pos + 32..pos + 64]);
        let mut janus = [0u8; 16];
        janus.copy_from_slice(&raw[pos + 64..pos + 80]);
        let out_len = u16::from_le_bytes([raw[pos + 80], raw[pos + 81]]) as usize;
        pos += STEALTH_V3_META_HEADER_BYTES;
        if out_len > MAX_STEALTH_OUT_CIPHERTEXT_BYTES || pos + out_len > raw.len() {
            break;
        }
        let out_ct = raw[pos..pos + out_len].to_vec();
        pos += out_len;
        map.insert((Address::from_bytes(addr), Hash32(key)), (janus, out_ct));
    }
    map
}

/// Appends one `stealth_memos.bin` record (`32B addr || 1B len || memo`).
pub fn encode_stealth_memo_record_into(
    one_time_address: &Address,
    encrypted_memo: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if encrypted_memo.is_empty() || encrypted_memo.len() > MAX_SEALED_STEALTH_MEMO_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "stealth memo must be 1..=MAX_SEALED_STEALTH_MEMO_BYTES bytes",
        ));
    }
    out.reserve(STEALTH_MEMO_HEADER_BYTES + encrypted_memo.len());
    out.extend_from_slice(one_time_address.as_bytes());
    out.push(encrypted_memo.len() as u8);
    out.extend_from_slice(encrypted_memo);
    Ok(())
}

/// Compacts a stealth memo map into its canonical `stealth_memos.bin` byte layout.
pub fn encode_stealth_memos_map(memos: &BTreeMap<Address, Vec<u8>>) -> Vec<u8> {
    let total: usize = memos
        .values()
        .map(|v| STEALTH_MEMO_HEADER_BYTES + v.len())
        .sum();
    let mut out = Vec::with_capacity(total);
    for (addr, memo) in memos {
        if !memo.is_empty() && memo.len() <= MAX_SEALED_STEALTH_MEMO_BYTES {
            let _ = encode_stealth_memo_record_into(addr, memo, &mut out);
        }
    }
    out
}

/// Decodes a `stealth_memos.bin` buffer, stopping cleanly at any torn or out-of-bounds tail.
pub fn decode_stealth_memos_bytes(raw: &[u8]) -> BTreeMap<Address, Vec<u8>> {
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    while pos + STEALTH_MEMO_HEADER_BYTES <= raw.len() {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&raw[pos..pos + 32]);
        let len = raw[pos + 32] as usize;
        pos += STEALTH_MEMO_HEADER_BYTES;
        if len > MAX_SEALED_STEALTH_MEMO_BYTES || pos + len > raw.len() {
            break;
        }
        map.insert(Address::from_bytes(addr), raw[pos..pos + len].to_vec());
        pos += len;
    }
    map
}

/// Compacts a stealth address directory into its canonical `stealth_directory.bin` byte layout.
pub fn encode_stealth_directory(directory: &BTreeMap<Hash32, Vec<u8>>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(directory.len().saturating_mul(STEALTH_META_ADDRESS_BYTES));
    for meta in directory.values() {
        if meta.len() == STEALTH_META_ADDRESS_BYTES {
            buf.extend_from_slice(meta);
        }
    }
    buf
}

/// Decodes a `stealth_directory.bin` buffer, validating each [`StealthMetaAddress`] record and
/// returning `(directory_map, clean_len_multiple_of_record_size)`.
pub fn decode_stealth_directory(raw: &[u8]) -> (BTreeMap<Hash32, Vec<u8>>, usize) {
    let mut map = BTreeMap::new();
    let clean_len = (raw.len() / STEALTH_META_ADDRESS_BYTES) * STEALTH_META_ADDRESS_BYTES;
    for rec in raw[..clean_len].as_chunks::<STEALTH_META_ADDRESS_BYTES>().0 {
        if StealthMetaAddress::from_bytes(rec).is_some() {
            let id = stealth_address_id(rec);
            if !map.contains_key(&id)
                && map.len() >= MAX_STEALTH_DIRECTORY
                && let Some(evict) = map.keys().next().copied()
            {
                map.remove(&evict);
            }
            map.insert(id, rec.to_vec());
        }
    }
    (map, clean_len)
}

// ---------------------------------------------------------------------------------------------- //
// 4.6 `payment_guards.bin` (`XCRPGRD1`)
// ---------------------------------------------------------------------------------------------- //

/// Filename of the validator mutual-exclusion payment/seal guard journal.
pub const PAYMENT_GUARDS_FILE: &str = "payment_guards.bin";
/// 8-byte header magic of `payment_guards.bin`.
pub const PAYMENT_GUARDS_MAGIC: [u8; 8] = *b"XCRPGRD1";
/// Journal entry tag: active frozen epoch (`1 || epoch[8]`).
pub const PAYMENT_GUARD_ENTRY_FROZEN_EPOCH: u8 = 1;
/// Journal entry tag: frozen account (`2 || addr[32]`).
pub const PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT: u8 = 2;
/// Journal entry tag: locked payment (`3 || len[4] || encoded_vote_request[len]`).
pub const PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT: u8 = 3;
/// Journal entry tag: frozen stealth output (`4 || addr[32]`).
pub const PAYMENT_GUARD_ENTRY_FROZEN_STEALTH: u8 = 4;

/// One borrowed entry inside an `XCRPGRD1` payment-guards journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentGuardEntry<'a> {
    FrozenEpoch(EpochId),
    FrozenAccount(Address),
    LockedPayment(&'a [u8]),
    FrozenStealth(Address),
}

/// Appends one `XCRPGRD1` journal entry into `out`.
pub fn encode_payment_guard_entry_into(
    entry: &PaymentGuardEntry<'_>,
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    match entry {
        PaymentGuardEntry::FrozenEpoch(epoch) => {
            out.push(PAYMENT_GUARD_ENTRY_FROZEN_EPOCH);
            out.extend_from_slice(&epoch.0.to_le_bytes());
        }
        PaymentGuardEntry::FrozenAccount(account) => {
            out.push(PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT);
            out.extend_from_slice(account.as_bytes());
        }
        PaymentGuardEntry::FrozenStealth(output) => {
            out.push(PAYMENT_GUARD_ENTRY_FROZEN_STEALTH);
            out.extend_from_slice(output.as_bytes());
        }
        PaymentGuardEntry::LockedPayment(encoded_msg) => {
            let len = to_u32(encoded_msg.len(), "locked payment entry exceeds u32")?;
            out.push(PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(encoded_msg);
        }
    }
    Ok(())
}

/// Encodes a complete `XCRPGRD1` payment-guards journal snapshot.
pub fn encode_payment_guards_journal<'a>(
    frozen_epoch: EpochId,
    frozen_accounts: &BTreeSet<Address>,
    frozen_stealth: &BTreeSet<Address>,
    locked_payment_messages: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, DiskFormatError> {
    let mut out = PAYMENT_GUARDS_MAGIC.to_vec();
    encode_payment_guard_entry_into(&PaymentGuardEntry::FrozenEpoch(frozen_epoch), &mut out)?;
    for &account in frozen_accounts {
        encode_payment_guard_entry_into(&PaymentGuardEntry::FrozenAccount(account), &mut out)?;
    }
    for &output in frozen_stealth {
        encode_payment_guard_entry_into(&PaymentGuardEntry::FrozenStealth(output), &mut out)?;
    }
    for msg in locked_payment_messages {
        encode_payment_guard_entry_into(&PaymentGuardEntry::LockedPayment(msg), &mut out)?;
    }
    Ok(out)
}

/// Decodes one `XCRPGRD1` journal entry from `*rest`, advancing `*rest` only on success.
/// Returns `None` on EOF, unknown tag, or torn entry.
pub fn decode_payment_guard_entry<'a>(rest: &mut &'a [u8]) -> Option<PaymentGuardEntry<'a>> {
    fn take<'a>(slice: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, tail) = slice.split_at_checked(n)?;
        *slice = tail;
        Some(head)
    }
    let mut cur = *rest;
    let entry = match take(&mut cur, 1)?[0] {
        PAYMENT_GUARD_ENTRY_FROZEN_EPOCH => PaymentGuardEntry::FrozenEpoch(EpochId(
            u64::from_le_bytes(take(&mut cur, 8)?.try_into().ok()?),
        )),
        PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT => PaymentGuardEntry::FrozenAccount(
            Address::from_bytes(take(&mut cur, 32)?.try_into().ok()?),
        ),
        PAYMENT_GUARD_ENTRY_FROZEN_STEALTH => PaymentGuardEntry::FrozenStealth(
            Address::from_bytes(take(&mut cur, 32)?.try_into().ok()?),
        ),
        PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT => {
            let len = u32::from_le_bytes(take(&mut cur, 4)?.try_into().ok()?) as usize;
            PaymentGuardEntry::LockedPayment(take(&mut cur, len)?)
        }
        _ => return None,
    };
    *rest = cur;
    Some(entry)
}

/// Decodes an `XCRPGRD1` payment-guards journal. Returns `None` if the magic header is missing;
/// stops cleanly at the first torn or unknown trailing entry.
pub fn decode_payment_guards_journal(bytes: &[u8]) -> Option<Vec<PaymentGuardEntry<'_>>> {
    let mut rest = bytes.strip_prefix(&PAYMENT_GUARDS_MAGIC)?;
    let mut entries = Vec::new();
    while !rest.is_empty() {
        let Some(entry) = decode_payment_guard_entry(&mut rest) else {
            break;
        };
        entries.push(entry);
    }
    Some(entries)
}

// ---------------------------------------------------------------------------------------------- //
// 4.7 `pool_spend_votes.bin` (`XCRPSV01`)
// ---------------------------------------------------------------------------------------------- //

/// Filename of the validator shielded-pool anti-equivocation vote log.
pub const POOL_SPEND_VOTES_FILE: &str = "pool_spend_votes.bin";
/// 8-byte header magic of `pool_spend_votes.bin`.
pub const POOL_SPEND_VOTES_MAGIC: [u8; 8] = *b"XCRPSV01";
/// Domain-separation tag authenticating `pool_spend_votes.bin`.
pub const POOL_SPEND_VOTES_DOMAIN: &str = "XCR.NODE.POOL_SPEND_VOTES.V1";

/// Decoded contents of `pool_spend_votes.bin`: `(votes_epoch, seal_began, my_votes)`.
pub type RecordedPoolSpendVotes = (EpochId, bool, BTreeMap<Hash32, Vec<Hash32>>);

/// Encodes `pool_spend_votes.bin` (`XCRPSV01` + epoch + seal_began + votes + 32-byte domain MAC).
pub fn encode_pool_spend_votes(
    epoch: EpochId,
    began: bool,
    votes: &BTreeMap<Hash32, Vec<Hash32>>,
) -> Vec<u8> {
    let mut out = POOL_SPEND_VOTES_MAGIC.to_vec();
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.push(u8::from(began));
    out.extend_from_slice(&(votes.len() as u32).to_le_bytes());
    for (id, nullifiers) in votes {
        out.extend_from_slice(id.as_bytes());
        out.push(nullifiers.len() as u8);
        for nf in nullifiers {
            out.extend_from_slice(nf.as_bytes());
        }
    }
    let check = domain_hash(POOL_SPEND_VOTES_DOMAIN, &[&out]);
    out.extend_from_slice(check.as_bytes());
    out
}

/// Verifies the trailing MAC and decodes `pool_spend_votes.bin` (`XCRPSV01`).
pub fn decode_pool_spend_votes(bytes: &[u8]) -> Option<RecordedPoolSpendVotes> {
    let (body, check) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
    if domain_hash(POOL_SPEND_VOTES_DOMAIN, &[body]).as_bytes() != check {
        return None;
    }
    let rest = body.strip_prefix(&POOL_SPEND_VOTES_MAGIC)?;
    let take32 = |b: &[u8], at: usize| -> Option<Hash32> {
        Some(Hash32::from_bytes(
            b.get(at..at.checked_add(32)?)?.try_into().ok()?,
        ))
    };
    let epoch = EpochId(u64::from_le_bytes(rest.get(0..8)?.try_into().ok()?));
    let began = *rest.get(8)? != 0;
    let count = u32::from_le_bytes(rest.get(9..13)?.try_into().ok()?) as usize;
    let mut at = 13usize;
    let mut votes = BTreeMap::new();
    for _ in 0..count {
        let id = take32(rest, at)?;
        let n = *rest.get(at.checked_add(32)?)? as usize;
        at = at.checked_add(33)?;
        let mut nullifiers = Vec::with_capacity(n);
        for _ in 0..n {
            nullifiers.push(take32(rest, at)?);
            at = at.checked_add(32)?;
        }
        votes.insert(id, nullifiers);
    }
    (at == rest.len()).then_some((epoch, began, votes))
}

// ---------------------------------------------------------------------------------------------- //
// 4.8 & 4.9 SideLog Framing (`XCRCMT01` `certified_commits.bin` & `XCRRCP01` `contract_receipts.bin`)
// ---------------------------------------------------------------------------------------------- //

/// Longest record body accepted by `SideLog`-backed persistence files.
pub const SIDE_LOG_MAX_RECORD_BYTES: usize = 1024 * 1024;

/// Filename holding persisted certified fast-path payment commits.
pub const COMMITS_FILE: &str = "certified_commits.bin";
/// 8-byte header magic of `certified_commits.bin`.
pub const COMMITS_MAGIC: [u8; 8] = *b"XCRCMT01";
/// Domain-separation tag authenticating records in `certified_commits.bin`.
pub const COMMITS_DOMAIN: &str = "XCR.NODE.CERTIFIED_COMMITS.V1";
/// SideLog body tag for keeping a certified commit (`1 || encoded_finality_commit`).
pub const COMMIT_KEEP: u8 = 1;
/// SideLog body tag for dropping a certified commit (`0 || tx_id[32]`).
pub const COMMIT_DROP: u8 = 0;

/// Filename holding persisted contract-operation receipts.
pub const RECEIPTS_FILE: &str = "contract_receipts.bin";
/// 8-byte header magic of `contract_receipts.bin`.
pub const RECEIPTS_MAGIC: [u8; 8] = *b"XCRRCP01";
/// Domain-separation tag authenticating records in `contract_receipts.bin`.
pub const RECEIPTS_DOMAIN: &str = "XCR.NODE.CONTRACT_RECEIPTS.V1";
/// SideLog body tag for keeping a receipt (`1 || op_id[32] || encoded_response`).
pub const RECEIPT_KEEP: u8 = 1;
/// SideLog body tag for dropping a receipt (`0 || op_id[32]`).
pub const RECEIPT_DROP: u8 = 0;

/// Computes the 16-byte truncated domain-hash authenticator for one `SideLog` record body.
pub fn side_log_checksum_16(domain: &str, body: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&domain_hash(domain, &[body]).as_bytes()[..16]);
    out
}

/// Appends one `SideLog` framed record (`len[4] || body || check[16]`) to `out`.
pub fn encode_side_log_frame_into(
    domain: &str,
    body: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if body.len() > SIDE_LOG_MAX_RECORD_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "SideLog record exceeds SIDE_LOG_MAX_RECORD_BYTES",
        ));
    }
    out.reserve(4 + body.len() + 16);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&side_log_checksum_16(domain, body));
    Ok(())
}

/// Encodes a complete `SideLog` file (`magic[8] || framed_records...`), skipping any record larger
/// than [`SIDE_LOG_MAX_RECORD_BYTES`].
pub fn encode_side_log_file<'a>(
    magic: [u8; 8],
    domain: &str,
    bodies: impl IntoIterator<Item = &'a [u8]>,
) -> Vec<u8> {
    let mut out = magic.to_vec();
    for body in bodies
        .into_iter()
        .filter(|b| b.len() <= SIDE_LOG_MAX_RECORD_BYTES)
    {
        let _ = encode_side_log_frame_into(domain, body, &mut out);
    }
    out
}

/// Decodes all intact framed records from a `SideLog` byte buffer (`XCRCMT01` or `XCRRCP01`),
/// stopping at EOF or the first torn/corrupt record.
///
/// Returns `(bodies, clean_byte_len)`. When the magic header does not match, returns `(empty, 0)`.
pub fn decode_side_log_bytes<'a>(
    bytes: &'a [u8],
    magic: [u8; 8],
    domain: &str,
) -> (Vec<&'a [u8]>, usize) {
    let mut bodies = Vec::new();
    let mut kept = 0usize;
    if bytes.get(..magic.len()) == Some(&magic[..]) {
        let mut pos = magic.len();
        kept = pos;
        while let Some(len) = bytes
            .get(pos..pos + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
            .filter(|len| *len <= SIDE_LOG_MAX_RECORD_BYTES)
        {
            let Some(body_start) = pos.checked_add(4) else {
                break;
            };
            let Some(body_end) = body_start.checked_add(len) else {
                break;
            };
            let Some(check_end) = body_end.checked_add(16) else {
                break;
            };
            let (Some(body), Some(check)) = (
                bytes.get(body_start..body_end),
                bytes.get(body_end..check_end),
            ) else {
                break;
            };
            if check != side_log_checksum_16(domain, body) {
                break;
            }
            bodies.push(body);
            pos = check_end;
            kept = pos;
        }
    }
    (bodies, kept)
}

/// Encodes a `certified_commits.bin` `COMMIT_KEEP` body (`1 || encoded_finality_commit`).
pub fn encode_commit_keep_body(finality_commit_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + finality_commit_bytes.len());
    body.push(COMMIT_KEEP);
    body.extend_from_slice(finality_commit_bytes);
    body
}

/// Encodes a `certified_commits.bin` `COMMIT_DROP` body (`0 || tx_id[32]`).
pub fn encode_commit_drop_body(tx_id: &Hash32) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = COMMIT_DROP;
    out[1..].copy_from_slice(tx_id.as_bytes());
    out
}

/// Encodes a `contract_receipts.bin` `RECEIPT_KEEP` body (`1 || op_id[32] || encoded_response`).
pub fn encode_receipt_keep_body(op_id: &Hash32, response_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(33 + response_bytes.len());
    body.push(RECEIPT_KEEP);
    body.extend_from_slice(op_id.as_bytes());
    body.extend_from_slice(response_bytes);
    body
}

/// Encodes a `contract_receipts.bin` `RECEIPT_DROP` body (`0 || op_id[32]`).
pub fn encode_receipt_drop_body(op_id: &Hash32) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = RECEIPT_DROP;
    out[1..].copy_from_slice(op_id.as_bytes());
    out
}

// ---------------------------------------------------------------------------------------------- //
// 4.10 `dtn_bridge_nullifiers.bin` (`XBN1`)
// ---------------------------------------------------------------------------------------------- //

/// Filename of the crash-safe DTN locality-bridge nullifier log.
pub const DTN_BRIDGE_NULLIFIERS_FILE: &str = "dtn_bridge_nullifiers.bin";
/// 4-byte header magic of `dtn_bridge_nullifiers.bin`.
pub const BRIDGE_NULLIFIER_STORE_MAGIC: [u8; 4] = *b"XBN1";
/// Fixed record byte length (`32B nullifier || 1B kind`).
pub const BRIDGE_NULLIFIER_RECORD_LEN: usize = 33;
/// Nullifier kind byte: submitted outbound.
pub const BRIDGE_NULLIFIER_KIND_SUBMITTED: u8 = 1;
/// Nullifier kind byte: delivered inbound.
pub const BRIDGE_NULLIFIER_KIND_DELIVERED: u8 = 2;
/// Maximum nullifiers retained in `dtn_bridge_nullifiers.bin`.
pub const MAX_BRIDGE_NULLIFIERS: usize = 16_384;

/// Encodes the DTN locality-bridge nullifier map (`b"XBN1" || count[4] || [hash32 || kind]*`).
pub fn encode_bridge_nullifiers(map: &BTreeMap<Hash32, u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + map.len() * BRIDGE_NULLIFIER_RECORD_LEN);
    out.extend_from_slice(&BRIDGE_NULLIFIER_STORE_MAGIC);
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    for (hash, &kind) in map {
        out.extend_from_slice(hash.as_bytes());
        out.push(kind);
    }
    out
}

/// Decodes a `dtn_bridge_nullifiers.bin` (`XBN1`) buffer, rejecting bad magic, out-of-range
/// counts, or length mismatches.
pub fn decode_bridge_nullifiers(raw: &[u8]) -> Option<BTreeMap<Hash32, u8>> {
    if raw.len() < 8 || raw[..4] != BRIDGE_NULLIFIER_STORE_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    if count > MAX_BRIDGE_NULLIFIERS || raw.len() != 8 + count * BRIDGE_NULLIFIER_RECORD_LEN {
        return None;
    }
    let mut map = BTreeMap::new();
    let mut pos = 8usize;
    for _ in 0..count {
        let bytes: [u8; 32] = raw[pos..pos + 32].try_into().ok()?;
        let kind = raw[pos + 32];
        if kind == BRIDGE_NULLIFIER_KIND_SUBMITTED || kind == BRIDGE_NULLIFIER_KIND_DELIVERED {
            map.insert(Hash32::from_bytes(bytes), kind);
        }
        pos += BRIDGE_NULLIFIER_RECORD_LEN;
    }
    Some(map)
}

// ---------------------------------------------------------------------------------------------- //
// 4.11 Node Identity & Reward Policy (`XCRNKEY1`, `XCRSEED1`, `pay_to.pub`, `XCRPOL01`)
// ---------------------------------------------------------------------------------------------- //

/// Filename holding the node's peer/validator identity seed.
pub const NODE_IDENTITY_FILE: &str = "node_identity.bin";
/// 8-byte header magic of `node_identity.bin`.
pub const NODE_KEY_MAGIC: [u8; 8] = *b"XCRNKEY1";
/// Fixed 40-byte length of `node_identity.bin` (`magic[8] || seed[32]`).
pub const NODE_KEY_FILE_LEN: usize = 40;

/// Filename holding the node's own wallet master seed.
pub const NODE_WALLET_FILE: &str = "node.wallet";
/// 8-byte header magic of plain `node.wallet` (`XCRSEED1`).
pub const WALLET_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";
/// Fixed 40-byte length of `XCRSEED1` wallet seed files (`magic[8] || seed[32]`).
pub const WALLET_FILE_LEN: usize = 40;

/// Filename naming the wallet new rewards should reach (`33B PublicKey` or UTF-8 `@handle.xcr`).
pub const PAY_TO_FILE: &str = "pay_to.pub";
/// Filename of the owner-signed reward routing policy (`XCRPOL01`).
pub const PAY_TO_POLICY_FILE: &str = "pay_to.policy";
/// 8-byte header magic of `pay_to.policy`.
pub const REWARD_POLICY_MAGIC: [u8; 8] = *b"XCRPOL01";
/// Domain-separation tag for [`SignedRewardPolicy`] signatures.
pub const REWARD_POLICY_DOMAIN: &str = "XCR.NODE.REWARD_POLICY.V1";
/// Maximum weighted payout destinations permitted in one [`SignedRewardPolicy`].
pub const MAX_REWARD_POLICY_TARGETS: usize = 32;
/// Maximum serialized signature byte length accepted in [`SignedRewardPolicy`].
pub const MAX_REWARD_POLICY_SIG_BYTES: usize = 16_384;
/// Total-weight threshold for smooth weighted round-robin scheduling in [`SignedRewardPolicy`].
pub const MAX_SMOOTH_SCHEDULE_TOTAL_WEIGHT: u64 = 1_024;

/// Encodes a 40-byte `XCRNKEY1` node identity file (`b"XCRNKEY1" || seed[32]`).
pub fn encode_node_key_file(seed: &[u8; 32]) -> [u8; NODE_KEY_FILE_LEN] {
    let mut out = [0u8; NODE_KEY_FILE_LEN];
    out[..8].copy_from_slice(&NODE_KEY_MAGIC);
    out[8..].copy_from_slice(seed);
    out
}

/// Decodes a 40-byte `XCRNKEY1` node identity file into its 32-byte seed.
pub fn decode_node_key_file(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() != NODE_KEY_FILE_LEN || raw[..8] != NODE_KEY_MAGIC {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw[8..40]);
    Some(seed)
}

/// Encodes a 40-byte `XCRSEED1` plain wallet seed file (`b"XCRSEED1" || seed[32]`).
pub fn encode_wallet_seed_file(seed: &[u8; 32]) -> [u8; WALLET_FILE_LEN] {
    let mut out = [0u8; WALLET_FILE_LEN];
    out[..8].copy_from_slice(&WALLET_FILE_MAGIC);
    out[8..].copy_from_slice(seed);
    out
}

/// Decodes a 40-byte `XCRSEED1` plain wallet seed file into its 32-byte master seed.
pub fn decode_wallet_seed_file(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() != WALLET_FILE_LEN || raw[..8] != WALLET_FILE_MAGIC {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw[8..40]);
    Some(seed)
}

/// Encodes a [`PublicKey`] as 33 bytes (`scheme[1] || merkle_root[32]`) for `pay_to.pub` and
/// `XCRPOL01`.
pub fn pay_to_bytes(pk: &PublicKey) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = pk.scheme as u8;
    out[1..].copy_from_slice(pk.merkle_root.as_bytes());
    out
}

/// Decodes a 33-byte [`PublicKey`] from `pay_to.pub` or `XCRPOL01`.
pub fn pay_to_pubkey(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != 33 {
        return None;
    }
    let scheme = SignatureScheme::from_u8(bytes[0])?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..]);
    Some(PublicKey {
        scheme,
        merkle_root: Hash32(root),
    })
}

/// Encodes a human-readable `@handle.xcr` string in canonical UTF-8 form for `pay_to.pub`.
pub fn pay_to_handle_bytes(raw_handle: &str) -> Option<Vec<u8>> {
    let norm = xcr_contracts::handles::normalize_xcr_handle(raw_handle)?;
    Some(format!("@{norm}.xcr").into_bytes())
}

/// Destination named by `pay_to.pub` or an entry in [`SignedRewardPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewardTarget {
    /// Direct 33-byte account public key (follows rotated active spend key in the ledger).
    Pubkey(PublicKey),
    /// Canonical lowercase normalized handle (`"alice"` for `@alice.xcr`).
    Handle(String),
}

impl RewardTarget {
    /// Builds a [`RewardTarget::Handle`] after normalizing `raw_handle`.
    pub fn from_handle(raw_handle: &str) -> Option<Self> {
        xcr_contracts::handles::normalize_xcr_handle(raw_handle).map(Self::Handle)
    }

    /// Returns a canonicalized clone of this target, or `None` if an embedded handle is invalid.
    pub fn normalized(&self) -> Option<Self> {
        match self {
            Self::Pubkey(pk) => Some(Self::Pubkey(*pk)),
            Self::Handle(raw) => Self::from_handle(raw),
        }
    }

    /// Returns `true` if a handle target is already in canonical normalized form.
    pub fn is_canonical(&self) -> bool {
        match self {
            Self::Pubkey(_) => true,
            Self::Handle(h) => {
                xcr_contracts::handles::normalize_xcr_handle(h).as_deref() == Some(h.as_str())
            }
        }
    }
}

/// Parses `pay_to.pub` bytes as either a 33-byte [`PublicKey`] or a UTF-8 `@handle.xcr` target.
pub fn pay_to_target(bytes: &[u8]) -> Option<RewardTarget> {
    if let Some(pk) = pay_to_pubkey(bytes) {
        return Some(RewardTarget::Pubkey(pk));
    }
    let text = core::str::from_utf8(bytes).ok()?;
    RewardTarget::from_handle(text)
}

/// Weighted payout entry inside a [`SignedRewardPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewardTargetSpec {
    pub target: RewardTarget,
    pub weight: u16,
}

impl RewardTargetSpec {
    /// Creates a weighted direct-key reward destination (`weight >= 1`).
    pub fn pubkey(pk: PublicKey, weight: u16) -> Option<Self> {
        (weight >= 1).then_some(Self {
            target: RewardTarget::Pubkey(pk),
            weight,
        })
    }

    /// Creates a weighted `@handle.xcr` reward destination (`weight >= 1`), normalizing the handle.
    pub fn handle(raw_handle: &str, weight: u16) -> Option<Self> {
        if weight == 0 {
            return None;
        }
        Some(Self {
            target: RewardTarget::from_handle(raw_handle)?,
            weight,
        })
    }

    /// Returns a normalized clone of this spec (`weight >= 1` and canonical handle).
    pub fn normalized(&self) -> Option<Self> {
        if self.weight == 0 {
            return None;
        }
        Some(Self {
            target: self.target.normalized()?,
            weight: self.weight,
        })
    }
}

/// Computes the domain-separated signing digest (`"XCR.NODE.REWARD_POLICY.V1"`) for a reward
/// policy.
pub fn reward_policy_digest(
    owner_pubkey: &PublicKey,
    revision: u64,
    targets: &[RewardTargetSpec],
) -> Hash32 {
    let mut canonical = Vec::with_capacity(64 + targets.len() * 40);
    canonical.extend_from_slice(&pay_to_bytes(owner_pubkey));
    canonical.extend_from_slice(&revision.to_le_bytes());
    canonical.extend_from_slice(&(targets.len() as u32).to_le_bytes());
    for spec in targets {
        canonical.extend_from_slice(&spec.weight.to_le_bytes());
        match &spec.target {
            RewardTarget::Pubkey(pk) => {
                canonical.push(1u8);
                canonical.extend_from_slice(&pay_to_bytes(pk));
            }
            RewardTarget::Handle(norm) => {
                canonical.push(2u8);
                canonical.extend_from_slice(&(norm.len() as u16).to_le_bytes());
                canonical.extend_from_slice(norm.as_bytes());
            }
        }
    }
    domain_hash(REWARD_POLICY_DOMAIN, &[&canonical])
}

/// Owner-authenticated reward routing policy persisted in `pay_to.policy` (`XCRPOL01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRewardPolicy {
    pub owner_pubkey: PublicKey,
    pub revision: u64,
    pub targets: Vec<RewardTargetSpec>,
    pub signature_bytes: Vec<u8>,
}

impl SignedRewardPolicy {
    /// Signs a reward policy with the hybrid account keypair derived from `account_seed`.
    pub fn sign(
        account_seed: &[u8; 32],
        revision: u64,
        targets: Vec<RewardTargetSpec>,
    ) -> Result<Self, DiskFormatError> {
        let mut kp = xcr_contracts::keys::account_keypair(account_seed);
        Self::sign_with_keypair(&mut kp, revision, targets)
    }

    /// Signs a reward policy using `kp`, normalizing any handle targets and rejecting empty or
    /// zero-weight target lists.
    pub fn sign_with_keypair(
        kp: &mut Keypair,
        revision: u64,
        targets: Vec<RewardTargetSpec>,
    ) -> Result<Self, DiskFormatError> {
        if targets.is_empty() || targets.len() > MAX_REWARD_POLICY_TARGETS {
            return Err(DiskFormatError::InvalidInput(
                "reward policy must contain 1..=32 targets",
            ));
        }
        let mut normalized_targets = Vec::with_capacity(targets.len());
        for spec in &targets {
            let Some(clean) = spec.normalized() else {
                return Err(DiskFormatError::InvalidInput(
                    "reward policy target has zero weight or invalid @handle.xcr",
                ));
            };
            normalized_targets.push(clean);
        }
        let owner_pubkey = kp.public_key();
        let digest = reward_policy_digest(&owner_pubkey, revision, &normalized_targets);
        let signature_bytes = xcr_contracts::keys::sign_self_contained(kp, digest.as_bytes());
        Ok(Self {
            owner_pubkey,
            revision,
            targets: normalized_targets,
            signature_bytes,
        })
    }

    /// Verifies target invariants and the self-contained post-quantum/hybrid owner signature.
    pub fn verify(&self) -> bool {
        if self.targets.is_empty()
            || self.targets.len() > MAX_REWARD_POLICY_TARGETS
            || self.signature_bytes.is_empty()
            || self.signature_bytes.len() > MAX_REWARD_POLICY_SIG_BYTES
        {
            return false;
        }
        if self
            .targets
            .iter()
            .any(|t| t.weight == 0 || !t.target.is_canonical())
        {
            return false;
        }
        let digest = reward_policy_digest(&self.owner_pubkey, self.revision, &self.targets);
        let owner_addr = self.owner_pubkey.to_address();
        xcr_contracts::handles::verify_handle_sig(
            &self.owner_pubkey,
            &owner_addr,
            &digest,
            &self.signature_bytes,
        )
    }

    /// Deterministically selects the active [`RewardTargetSpec`] for `epoch` using GCD-reduced
    /// smooth weighted round-robin scheduling.
    pub fn select_target(&self, epoch: EpochId) -> Option<&RewardTargetSpec> {
        if self.targets.is_empty() || self.targets.iter().any(|t| t.weight == 0) {
            return None;
        }
        if self.targets.len() == 1 {
            return self.targets.first();
        }
        let mut g = u64::from(self.targets[0].weight);
        for spec in &self.targets[1..] {
            g = gcd_u64(g, u64::from(spec.weight));
        }
        let g = g.max(1);
        let reduced: Vec<u64> = self
            .targets
            .iter()
            .map(|t| (u64::from(t.weight) / g).max(1))
            .collect();
        let total: u64 = reduced.iter().copied().sum();
        if total == 0 {
            return self.targets.first();
        }
        let slot = epoch.0 % total;
        if total <= MAX_SMOOTH_SCHEDULE_TOTAL_WEIGHT {
            let n = reduced.len();
            let mut current = vec![0i64; n];
            let total_i64 = total as i64;
            let mut chosen = 0usize;
            for _ in 0..=slot {
                let mut best_idx = 0usize;
                for i in 0..n {
                    current[i] += reduced[i] as i64;
                    if current[i] > current[best_idx] {
                        best_idx = i;
                    }
                }
                current[best_idx] -= total_i64;
                chosen = best_idx;
            }
            return self.targets.get(chosen);
        }
        let mut acc = 0u64;
        for (idx, &w) in reduced.iter().enumerate() {
            acc += w;
            if slot < acc {
                return self.targets.get(idx);
            }
        }
        self.targets.last()
    }

    /// Serializes this policy into its versioned `XCRPOL01` binary envelope.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.targets.len() * 36 + self.signature_bytes.len());
        out.extend_from_slice(&REWARD_POLICY_MAGIC);
        out.extend_from_slice(&pay_to_bytes(&self.owner_pubkey));
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(&(self.targets.len() as u16).to_le_bytes());
        for spec in &self.targets {
            out.extend_from_slice(&spec.weight.to_le_bytes());
            match &spec.target {
                RewardTarget::Pubkey(pk) => {
                    out.push(1u8);
                    out.extend_from_slice(&pay_to_bytes(pk));
                }
                RewardTarget::Handle(norm) => {
                    out.push(2u8);
                    out.push(norm.len() as u8);
                    out.extend_from_slice(norm.as_bytes());
                }
            }
        }
        out.extend_from_slice(&(self.signature_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.signature_bytes);
        out
    }

    /// Decodes and cryptographically verifies an `XCRPOL01` binary policy envelope.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, DiskFormatError> {
        let bad = DiskFormatError::InvalidData;
        if raw.len() < 8 + 33 + 8 + 2 + 4 || raw[..8] != REWARD_POLICY_MAGIC {
            return Err(bad("invalid pay_to.policy header"));
        }
        let mut pos = 8usize;
        let owner_pubkey =
            pay_to_pubkey(&raw[pos..pos + 33]).ok_or(bad("invalid policy owner key"))?;
        pos += 33;
        let revision = u64::from_le_bytes(
            raw[pos..pos + 8]
                .try_into()
                .map_err(|_| bad("truncated policy revision"))?,
        );
        pos += 8;
        let count = u16::from_le_bytes(
            raw[pos..pos + 2]
                .try_into()
                .map_err(|_| bad("truncated policy target count"))?,
        ) as usize;
        pos += 2;
        if count == 0 || count > MAX_REWARD_POLICY_TARGETS {
            return Err(bad("invalid policy target count"));
        }
        let mut targets = Vec::with_capacity(count);
        for _ in 0..count {
            if pos + 3 > raw.len() {
                return Err(bad("truncated policy target"));
            }
            let weight = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
            if weight == 0 {
                return Err(bad("policy target weight cannot be zero"));
            }
            let kind = raw[pos + 2];
            pos += 3;
            let target = match kind {
                1 => {
                    if pos + 33 > raw.len() {
                        return Err(bad("truncated policy pubkey target"));
                    }
                    let pk = pay_to_pubkey(&raw[pos..pos + 33])
                        .ok_or(bad("invalid policy target pubkey"))?;
                    pos += 33;
                    RewardTarget::Pubkey(pk)
                }
                2 => {
                    if pos >= raw.len() {
                        return Err(bad("truncated policy handle length"));
                    }
                    let h_len = raw[pos] as usize;
                    pos += 1;
                    if pos + h_len > raw.len() {
                        return Err(bad("truncated policy handle bytes"));
                    }
                    let text = core::str::from_utf8(&raw[pos..pos + h_len])
                        .map_err(|_| bad("non-utf8 policy handle"))?;
                    pos += h_len;
                    if xcr_contracts::handles::normalize_xcr_handle(text).as_deref() != Some(text) {
                        return Err(bad("non-canonical policy handle"));
                    }
                    RewardTarget::Handle(text.to_owned())
                }
                _ => return Err(bad("unknown policy target variant")),
            };
            targets.push(RewardTargetSpec { target, weight });
        }
        if pos + 4 > raw.len() {
            return Err(bad("truncated policy signature length"));
        }
        let sig_len = u32::from_le_bytes(
            raw[pos..pos + 4]
                .try_into()
                .map_err(|_| bad("truncated policy signature length"))?,
        ) as usize;
        pos += 4;
        if sig_len == 0 || sig_len > MAX_REWARD_POLICY_SIG_BYTES || pos + sig_len != raw.len() {
            return Err(bad("invalid policy signature length"));
        }
        let policy = Self {
            owner_pubkey,
            revision,
            targets,
            signature_bytes: raw[pos..].to_vec(),
        };
        if !policy.verify() {
            return Err(bad("pay_to.policy signature verification failed"));
        }
        Ok(policy)
    }
}

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

// ============================================================================================== //
// Unit tests
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal_record::TAG_RETIRED_SHIELDED_POOL;

    #[test]
    fn wal_frame_roundtrip_and_corruption_classification() {
        let rec = WalRecord::OpenSeal {
            epoch: EpochId(7),
            time_unix: 1_700_000_000,
        };
        let mut wal = WAL_MAGIC.to_vec();
        encode_wal_record_frame_into(&rec, 1, &mut wal).unwrap();
        assert!(wal_is_intact_xcrwal(&wal));

        let mut pos = WAL_MAGIC.len();
        let (seq, decoded) = decode_wal_record_frame(&wal, &mut pos).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(decoded, rec);
        assert_eq!(pos, wal.len());

        // Flip one payload byte -> ChecksumMismatch and wal_is_intact_xcrwal == false.
        let mut bad_mac = wal.clone();
        bad_mac[WAL_MAGIC.len() + WAL_FRAME_HEADER_LEN] ^= 0x01;
        let mut pos2 = WAL_MAGIC.len();
        assert!(matches!(
            decode_wal_record_frame(&bad_mac, &mut pos2),
            Err(WalFrameError::ChecksumMismatch { seq: 1, .. })
        ));
        assert_eq!(pos2, WAL_MAGIC.len());
        assert!(!wal_is_intact_xcrwal(&bad_mac));

        // Truncated frame -> Truncated.
        let mut pos3 = WAL_MAGIC.len();
        assert_eq!(
            decode_wal_record_frame(&wal[..wal.len() - 1], &mut pos3),
            Err(WalFrameError::Truncated)
        );

        // Retired tag with valid checksum -> RetiredTag (never treated as torn).
        let mut retired = Vec::new();
        encode_raw_wal_frame_into(1, TAG_RETIRED_SHIELDED_POOL, &[1, 2, 3], &mut retired).unwrap();
        let mut pos4 = 0;
        assert_eq!(
            decode_wal_record_frame(&retired, &mut pos4),
            Err(WalFrameError::RetiredTag {
                seq: 1,
                tag: TAG_RETIRED_SHIELDED_POOL
            })
        );

        // Unknown tag with valid checksum -> UnknownTag.
        let mut unknown = Vec::new();
        encode_raw_wal_frame_into(2, 250, &[9, 8], &mut unknown).unwrap();
        let mut pos5 = 0;
        assert_eq!(
            decode_wal_record_frame(&unknown, &mut pos5),
            Err(WalFrameError::UnknownTag { seq: 2, tag: 250 })
        );
    }

    #[test]
    fn kv_manifest_wal_bloom_and_sstable_roundtrip_and_corruption_rejection() {
        // Manifest round-trip + corruption checks.
        let manifest = KvManifest {
            wal_seq: 9,
            next_sst_id: 5,
            sst_ids: vec![4, 2, 0],
        };
        let encoded_manifest = manifest.encode().unwrap();
        assert_eq!(encoded_manifest.len(), KV_MANIFEST_MIN_BYTES + 3 * 8);
        assert_eq!(&encoded_manifest[..8], &KV_MANIFEST_MAGIC);
        assert_eq!(KvManifest::decode(&encoded_manifest).unwrap(), manifest);

        let mut bad_manifest = encoded_manifest.clone();
        bad_manifest[10] ^= 0x80;
        assert!(KvManifest::decode(&bad_manifest).is_err());

        // Reject manifest with sst_id >= next_sst_id.
        let bad_id_manifest = KvManifest {
            wal_seq: 1,
            next_sst_id: 2,
            sst_ids: vec![2],
        };
        let raw_bad_id = bad_id_manifest.encode().unwrap();
        assert!(KvManifest::decode(&raw_bad_id).is_err());

        // KV WAL batch frames + replay + torn-tail tolerance + mid-file corruption rejection.
        let b1 = vec![
            BatchOp::Put(b"alpha".to_vec(), b"one".to_vec()),
            BatchOp::Put(b"beta".to_vec(), b"two".to_vec()),
        ];
        let b2 = vec![BatchOp::Delete(b"alpha".to_vec())];
        let f1 = encode_kv_wal_frame(&b1).unwrap();
        let f2 = encode_kv_wal_frame(&b2).unwrap();
        let mut kv_wal = KV_WAL_MAGIC.to_vec();
        kv_wal.extend_from_slice(&f1);
        kv_wal.extend_from_slice(&f2);

        let (replayed, clean_off, torn) = replay_kv_wal_bytes(&kv_wal).unwrap();
        assert!(!torn);
        assert_eq!(clean_off, kv_wal.len());
        assert_eq!(replayed.len(), 2);
        assert_eq!(
            replayed[0],
            vec![
                (b"alpha".to_vec(), Some(b"one".to_vec())),
                (b"beta".to_vec(), Some(b"two".to_vec())),
            ]
        );
        assert_eq!(replayed[1], vec![(b"alpha".to_vec(), None)]);

        // Torn tail at the end of frame 2 -> recovers frame 1 cleanly.
        let (replayed_torn, clean_torn, was_torn) =
            replay_kv_wal_bytes(&kv_wal[..kv_wal.len() - 3]).unwrap();
        assert!(was_torn);
        assert_eq!(clean_torn, KV_WAL_MAGIC.len() + f1.len());
        assert_eq!(replayed_torn.len(), 1);

        // Mid-file checksum corruption in frame 1 (followed by frame 2) -> rejected.
        let mut bad_mid = kv_wal.clone();
        bad_mid[KV_WAL_MAGIC.len() + KV_WAL_FRAME_HEADER_BYTES] ^= 0xFF;
        assert!(replay_kv_wal_bytes(&bad_mid).is_err());

        // Mid-file payload_len corruption in frame 1 (followed by valid frame 2) -> rejected via tail scan.
        let mut bad_len = kv_wal.clone();
        bad_len[KV_WAL_MAGIC.len()..KV_WAL_MAGIC.len() + 4]
            .copy_from_slice(&(999_999u32).to_le_bytes());
        assert!(replay_kv_wal_bytes(&bad_len).is_err());

        // SSTable + sparse index + Bloom filter + 72-byte trailer.
        let mut owned_entries: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        for i in 0u32..40 {
            let k = format!("key-{i:04}").into_bytes();
            let v = if i % 7 == 0 {
                None
            } else {
                Some(format!("val-{i:04}").into_bytes())
            };
            owned_entries.push((k, v));
        }
        let refs: Vec<(&[u8], Option<&[u8]>)> = owned_entries
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_deref()))
            .collect();
        let sst = encode_kv_sst_bytes(refs, owned_entries.len()).unwrap();
        assert_eq!(&sst[sst.len() - 8..], &KV_SST_MAGIC);

        let meta = decode_kv_sst_meta(&sst).unwrap();
        assert_eq!(meta.trailer.entry_count, 40);
        assert_eq!(meta.index.len(), 40usize.div_ceil(KV_SPARSE_INDEX_STRIDE));
        assert_eq!(meta.min_key, b"key-0000");
        assert_eq!(meta.max_key, b"key-0039");

        // Verify every key (puts and tombstones) and Bloom/bounds rejection.
        for (k, v) in &owned_entries {
            let (lookup, skipped) = kv_sst_lookup_bytes(&sst, &meta, k).unwrap();
            assert!(!skipped);
            assert_eq!(lookup, KvSstLookup::Found(v.clone()));
        }
        let (absent_oob, _) = kv_sst_lookup_bytes(&sst, &meta, b"zzz").unwrap();
        assert_eq!(absent_oob, KvSstLookup::NotFound);

        let all = kv_sst_decode_all_records(&sst[..meta.trailer.index_offset as usize]).unwrap();
        assert_eq!(all, owned_entries);

        // Corrupting any byte inside the SSTable fails full-file SHA3-256 verification.
        let mut bad_sst = sst.clone();
        bad_sst[5] ^= 0x01;
        assert!(decode_kv_sst_meta(&bad_sst).is_err());

        // Bloom filter standalone encode/decode & prefix/filename helpers.
        let mut bloom_wire = Vec::new();
        meta.bloom.encode_into(&mut bloom_wire).unwrap();
        assert_eq!(KvBloomFilter::decode(&bloom_wire).unwrap(), meta.bloom);
        assert_eq!(kv_prefix_upper_bound(b"abc"), Some(b"abd".to_vec()));
        assert_eq!(kv_prefix_upper_bound(&[0xFF, 0xFF]), None);
        assert_eq!(
            kv_parse_numbered_file("sst-42.dat", "sst-", ".dat"),
            Some(42)
        );
        assert_eq!(kv_parse_numbered_file("wal-7.log", "wal-", ".log"), Some(7));
    }

    #[test]
    fn raid6_gf256_inverses_and_single_plus_dual_sector_erasure_recovery() {
        // Exhaustively verify GF(2^8) (0x11D) multiplicative inverses for all 255 nonzero elements.
        for x in 1u8..=255 {
            assert_eq!(gf256_mul(x, gf256_inv(x)), 1);
        }

        // Build a 22,000-byte payload (6 sectors, 1 stripe group) and parity sidecar.
        let original: Vec<u8> = (0..22_000usize)
            .map(|i| (i.wrapping_mul(73) ^ (i >> 5)) as u8)
            .collect();
        let parity = encode_wal_parity_sidecar(&original);
        let hdr = parse_wal_parity_header(&parity).unwrap();
        assert!(hdr.is_v2);
        assert_eq!(hdr.wal_len, 22_000);
        assert_eq!(hdr.stripe_groups, 1);
        assert_eq!(hdr.wal_digest, Some(sha256(&original)));

        // Dual-sector corruption (sector 1 and sector 4).
        let mut damaged_dual = original.clone();
        damaged_dual[5_000..5_128].fill(0xFF);
        damaged_dual[17_500..17_900].fill(0x00);
        assert_eq!(
            verify_and_heal_wal_bytes(&mut damaged_dual, &parity).unwrap(),
            2
        );
        assert_eq!(damaged_dual, original);

        // Single-sector corruption healed via P.
        let mut damaged_one = original.clone();
        damaged_one[100..200].fill(0xAA);
        assert_eq!(
            verify_and_heal_wal_bytes(&mut damaged_one, &parity).unwrap(),
            1
        );
        assert_eq!(damaged_one, original);

        // Single-sector corruption healed via Q when P block itself is damaged in sidecar!
        // Re-sign sidecar MAC after flipping a byte inside P block (so P's SHA-256 fails while Q's passes).
        let mut parity_bad_p = parity.clone();
        let body_end = parity_bad_p.len() - 32;
        // Stripe 0 layout: 52B header + 1B count + 6*32B sec_hashes + 32B p_hash + 32B q_hash + 4096B P + 4096B Q
        let p_offset = 52 + 1 + 6 * 32 + 64;
        parity_bad_p[p_offset] ^= 0x55;
        let resigned = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[&parity_bad_p[..body_end]]);
        parity_bad_p[body_end..].copy_from_slice(resigned.as_bytes());

        let mut damaged_q = original.clone();
        damaged_q[9_000..9_100].fill(0x33);
        assert_eq!(
            verify_and_heal_wal_bytes(&mut damaged_q, &parity_bad_p).unwrap(),
            1
        );
        assert_eq!(damaged_q, original);

        // Triple-sector corruption in one stripe -> unrecoverable Err, buffer left untouched.
        let mut damaged_three = original.clone();
        damaged_three[10] ^= 0xFF;
        damaged_three[5_000] ^= 0xFF;
        damaged_three[10_000] ^= 0xFF;
        let snapshot = damaged_three.clone();
        assert!(verify_and_heal_wal_bytes(&mut damaged_three, &parity).is_err());
        assert_eq!(damaged_three, snapshot);

        // Tampered sidecar MAC -> rejected.
        let mut bad_parity = parity.clone();
        let last = bad_parity.len() - 1;
        bad_parity[last] ^= 0x01;
        let mut buf = original.clone();
        assert!(verify_and_heal_wal_bytes(&mut buf, &bad_parity).is_err());

        // NODE-05 guard: an intact XCRWAL02 of the exact same byte length is never overwritten by
        // a stale parity sidecar belonging to a different WAL.
        let mut wal_a = WAL_MAGIC.to_vec();
        encode_wal_record_frame_into(
            &WalRecord::OpenSeal {
                epoch: EpochId(1),
                time_unix: 100,
            },
            1,
            &mut wal_a,
        )
        .unwrap();
        let mut wal_b = WAL_MAGIC.to_vec();
        encode_wal_record_frame_into(
            &WalRecord::OpenSeal {
                epoch: EpochId(2),
                time_unix: 200,
            },
            1,
            &mut wal_b,
        )
        .unwrap();
        assert_eq!(wal_a.len(), wal_b.len());
        let parity_a = encode_wal_parity_sidecar(&wal_a);
        let wal_b_orig = wal_b.clone();
        assert_eq!(verify_and_heal_wal_bytes(&mut wal_b, &parity_a).unwrap(), 0);
        assert_eq!(wal_b, wal_b_orig);
    }

    #[test]
    fn node_envelopes_roundtrip_and_reject_tampering() {
        // 4.1 seal_chain.bin + seal_chain_root.bin (40B / 57B / 73B)
        let mut chain_bytes = SEAL_CHAIN_MAGIC.to_vec();
        encode_seal_chain_record_into(b"link-body", &mut chain_bytes).unwrap();
        encode_seal_chain_record_into(b"handover-body", &mut chain_bytes).unwrap();
        let (recs, clean_len) = decode_seal_chain_file(&chain_bytes).unwrap();
        assert_eq!(recs, vec![&b"link-body"[..], &b"handover-body"[..]]);
        assert_eq!(clean_len, chain_bytes.len());
        // Torn trailing byte is dropped cleanly.
        let mut torn_chain = chain_bytes.clone();
        torn_chain.extend_from_slice(&[0x05, 0x00]);
        let (recs2, clean2) = decode_seal_chain_file(&torn_chain).unwrap();
        assert_eq!(recs2.len(), 2);
        assert_eq!(clean2, chain_bytes.len());

        let sc_v1 = StateCommitment::v1(Hash32([0x11; 32]));
        let sc_v2 = StateCommitment::V2_384([0x22; 48]);
        let sc_v3 = StateCommitment::V3_512([0x33; 64]);
        let r1 = encode_seal_chain_root(EpochId(10), sc_v1);
        let r2 = encode_seal_chain_root(EpochId(11), sc_v2);
        let r3 = encode_seal_chain_root(EpochId(12), sc_v3);
        assert_eq!(r1.len(), 40);
        assert_eq!(r2.len(), 57);
        assert_eq!(r3.len(), 73);
        assert_eq!(decode_seal_chain_root(&r1), Some((EpochId(10), sc_v1)));
        assert_eq!(decode_seal_chain_root(&r2), Some((EpochId(11), sc_v2)));
        assert_eq!(decode_seal_chain_root(&r3), Some((EpochId(12), sc_v3)));
        assert_eq!(decode_seal_chain_root(&r1[..39]), None);

        // 4.2 seal_snapshots (XCRSSN01, XCRSSN02 & XCRSSN03)
        let s1 = encode_seal_snapshot_envelope(EpochId(5), sc_v1, 2, b"framed-items-v1");
        assert_eq!(&s1[..8], &SEAL_SNAPSHOT_MAGIC);
        let d1 = decode_seal_snapshot_envelope(&s1).unwrap();
        assert_eq!(d1.epoch, EpochId(5));
        assert_eq!(d1.commitment, sc_v1);
        assert_eq!(d1.item_count, 2);
        assert_eq!(d1.framed_items, b"framed-items-v1");

        let mut s2 = encode_seal_snapshot_envelope(EpochId(6), sc_v2, 3, b"framed-items-v2");
        assert_eq!(&s2[..8], &SEAL_SNAPSHOT_MAGIC_V2);
        let d2 = decode_seal_snapshot_envelope(&s2).unwrap();
        assert_eq!(d2.commitment, sc_v2);
        assert_eq!(d2.item_count, 3);
        s2[12] ^= 0x01;
        assert!(decode_seal_snapshot_envelope(&s2).is_none());

        // Auto-upgrade to XCRSSN03 above u32::MAX (WAL Audit H-6) and explicit V3 for all widths.
        let large_count = u64::from(u32::MAX) + 705_032_705; // 5_000_000_000
        let mut s3_auto =
            encode_seal_snapshot_envelope(EpochId(7), sc_v1, large_count, b"framed-items-v3-auto");
        assert_eq!(&s3_auto[..8], &SNAPSHOT_MAGIC_V3);
        let d3_auto = decode_seal_snapshot_envelope(&s3_auto).unwrap();
        assert_eq!(d3_auto.epoch, EpochId(7));
        assert_eq!(d3_auto.commitment, sc_v1);
        assert_eq!(d3_auto.item_count, large_count);
        assert_eq!(d3_auto.framed_items, b"framed-items-v3-auto");
        s3_auto[20] ^= 0x80;
        assert!(decode_seal_snapshot_envelope(&s3_auto).is_none());

        for (ep, sc, cnt) in [
            (EpochId(8), sc_v1, 42u64),
            (EpochId(9), sc_v2, u64::from(u32::MAX) + 1),
            (EpochId(10), sc_v3, u64::MAX),
        ] {
            let s3 = encode_seal_snapshot_envelope_v3(ep, sc, cnt, b"v3-payload");
            assert_eq!(&s3[..8], &SEAL_SNAPSHOT_MAGIC_V3);
            let d3 = decode_seal_snapshot_envelope(&s3).unwrap();
            assert_eq!(d3.epoch, ep);
            assert_eq!(d3.commitment, sc);
            assert_eq!(d3.item_count, cnt);
            assert_eq!(d3.framed_items, b"v3-payload");
        }

        // 4.3 epoch_state.bin (XCREPST2 `i128` > i64::MAX + legacy XCREPST1 backward read)
        for fee in [
            -42i128,
            i128::from(i64::MAX) + 500_000_000_000_000i128,
            i128::from(i64::MIN) - 999_999_999_999i128,
        ] {
            let ep_hdr = EpochStateHeader {
                active_epoch: EpochId(99),
                active_epoch_seed: Hash32([0xAB; 32]),
                endurance_balance: Amount::from_bits(123_456),
                unsettled_fee_bits: fee,
            };
            let mut ep_bytes = encode_epoch_state_envelope(&ep_hdr, b"members-and-bundles");
            assert_eq!(&ep_bytes[..8], &EPOCH_STATE_MAGIC_V2);
            let (dec_hdr, dec_tail) = decode_epoch_state_envelope(&ep_bytes).unwrap();
            assert_eq!(dec_hdr, ep_hdr);
            assert_eq!(dec_tail, b"members-and-bundles");
            ep_bytes[16] ^= 0x01;
            assert!(decode_epoch_state_envelope(&ep_bytes).is_none());
        }
        // Legacy XCREPST1 (`i64`) still decodes cleanly into `i128`:
        let mut legacy_v1 = Vec::new();
        legacy_v1.extend_from_slice(&EPOCH_STATE_MAGIC_V1);
        legacy_v1.extend_from_slice(&99u64.to_le_bytes());
        legacy_v1.extend_from_slice(&[0xAB; 32]);
        legacy_v1.extend_from_slice(&123_456u128.to_le_bytes());
        legacy_v1.extend_from_slice(&(-42i64).to_le_bytes());
        legacy_v1.extend_from_slice(b"legacy-tail");
        finalize_epoch_state_envelope(&mut legacy_v1);
        let (v1_hdr, v1_tail) = decode_epoch_state_envelope(&legacy_v1).unwrap();
        assert_eq!(v1_hdr.unsettled_fee_bits, -42i128);
        assert_eq!(v1_tail, b"legacy-tail");

        // 4.4 last_seal_shares.bin (XCRLSS02)
        let lss = encode_last_seal_shares_envelope(EpochId(44), b"genesis-wire");
        assert_eq!(
            decode_last_seal_shares_envelope(&lss),
            Some((EpochId(44), &b"genesis-wire"[..]))
        );
        assert!(decode_last_seal_shares_envelope(b"XCRLSS0100000000").is_none());

        // 4.5 stealth_v3_meta + stealth_memos
        let addr = Address::from_bytes([0x44; 32]);
        let key = stealth_v3_meta_key(&[0x55; 32], 0x07, &[0x66; 12]);
        let mut v3_map = StealthV3MetaMap::new();
        v3_map.insert((addr, key), ([0x77; 16], vec![1, 2, 3, 4]));
        let v3_wire = encode_stealth_v3_meta_map(&v3_map);
        assert_eq!(decode_stealth_v3_meta_bytes(&v3_wire), v3_map);

        let mut memos = BTreeMap::new();
        memos.insert(addr, vec![0xAA; 20]);
        let memo_wire = encode_stealth_memos_map(&memos);
        assert_eq!(decode_stealth_memos_bytes(&memo_wire), memos);

        // 4.6 payment_guards.bin (XCRPGRD1)
        let mut frozen = BTreeSet::new();
        frozen.insert(addr);
        let mut frozen_stealth = BTreeSet::new();
        let s_addr = Address::from_bytes([0x88; 32]);
        frozen_stealth.insert(s_addr);
        let pg_wire = encode_payment_guards_journal(
            EpochId(12),
            &frozen,
            &frozen_stealth,
            [&b"vote-req-msg"[..]],
        )
        .unwrap();
        let pg_entries = decode_payment_guards_journal(&pg_wire).unwrap();
        assert_eq!(
            pg_entries,
            vec![
                PaymentGuardEntry::FrozenEpoch(EpochId(12)),
                PaymentGuardEntry::FrozenAccount(addr),
                PaymentGuardEntry::FrozenStealth(s_addr),
                PaymentGuardEntry::LockedPayment(b"vote-req-msg"),
            ]
        );

        // 4.7 pool_spend_votes.bin (XCRPSV01)
        let mut psv = BTreeMap::new();
        psv.insert(
            Hash32([0x01; 32]),
            vec![Hash32([0x02; 32]), Hash32([0x03; 32])],
        );
        let mut psv_wire = encode_pool_spend_votes(EpochId(21), true, &psv);
        assert_eq!(
            decode_pool_spend_votes(&psv_wire),
            Some((EpochId(21), true, psv.clone()))
        );
        psv_wire[10] ^= 0x01;
        assert!(decode_pool_spend_votes(&psv_wire).is_none());

        // 4.8 & 4.9 SideLog (XCRCMT01 / XCRRCP01)
        let c_keep = encode_commit_keep_body(b"commit-msg");
        let c_drop = encode_commit_drop_body(&Hash32([0x99; 32]));
        let c_file = encode_side_log_file(
            COMMITS_MAGIC,
            COMMITS_DOMAIN,
            [c_keep.as_slice(), &c_drop[..]],
        );
        let (c_bodies, c_clean) = decode_side_log_bytes(&c_file, COMMITS_MAGIC, COMMITS_DOMAIN);
        assert_eq!(c_bodies, vec![c_keep.as_slice(), &c_drop[..]]);
        assert_eq!(c_clean, c_file.len());
        // Wrong domain fails authentication at record 0.
        let (bad_dom, bad_clean) = decode_side_log_bytes(&c_file, COMMITS_MAGIC, RECEIPTS_DOMAIN);
        assert!(bad_dom.is_empty());
        assert_eq!(bad_clean, 8);

        let r_keep = encode_receipt_keep_body(&Hash32([0x12; 32]), b"rpc-resp");
        let r_drop = encode_receipt_drop_body(&Hash32([0x34; 32]));
        let r_file = encode_side_log_file(
            RECEIPTS_MAGIC,
            RECEIPTS_DOMAIN,
            [r_keep.as_slice(), &r_drop[..]],
        );
        let (r_bodies, r_clean) = decode_side_log_bytes(&r_file, RECEIPTS_MAGIC, RECEIPTS_DOMAIN);
        assert_eq!(r_bodies, vec![r_keep.as_slice(), &r_drop[..]]);
        assert_eq!(r_clean, r_file.len());

        // 4.10 dtn_bridge_nullifiers.bin (XBN1)
        let mut bn = BTreeMap::new();
        bn.insert(Hash32([0xA1; 32]), BRIDGE_NULLIFIER_KIND_SUBMITTED);
        bn.insert(Hash32([0xB2; 32]), BRIDGE_NULLIFIER_KIND_DELIVERED);
        let bn_wire = encode_bridge_nullifiers(&bn);
        assert_eq!(&bn_wire[..4], &BRIDGE_NULLIFIER_STORE_MAGIC);
        assert_eq!(decode_bridge_nullifiers(&bn_wire), Some(bn));
        assert!(decode_bridge_nullifiers(&bn_wire[..bn_wire.len() - 1]).is_none());

        // 4.11 XCRNKEY1, XCRSEED1, pay_to.pub, XCRPOL01
        let seed = [0x5A; 32];
        let nkey = encode_node_key_file(&seed);
        assert_eq!(decode_node_key_file(&nkey), Some(seed));
        assert_eq!(decode_wallet_seed_file(&nkey), None);
        let wseed = encode_wallet_seed_file(&seed);
        assert_eq!(decode_wallet_seed_file(&wseed), Some(seed));
        assert_eq!(decode_node_key_file(&wseed), None);

        let owner_seed = [0x11; 32];
        let pk = xcr_contracts::keys::account_keypair(&owner_seed).public_key();
        let pk_bytes = pay_to_bytes(&pk);
        assert_eq!(pay_to_pubkey(&pk_bytes), Some(pk));
        assert_eq!(pay_to_target(&pk_bytes), Some(RewardTarget::Pubkey(pk)));
        let handle_bytes = pay_to_handle_bytes("@Alice.XCR").unwrap();
        assert_eq!(handle_bytes, b"@alice.xcr");
        assert_eq!(
            pay_to_target(&handle_bytes),
            Some(RewardTarget::Handle("alice".to_owned()))
        );

        let policy = SignedRewardPolicy::sign(
            &owner_seed,
            3,
            vec![
                RewardTargetSpec::pubkey(pk, 50).unwrap(),
                RewardTargetSpec::handle("@Alice.XCR", 50).unwrap(),
            ],
        )
        .unwrap();
        assert!(policy.verify());
        assert_eq!(
            policy.select_target(EpochId(0)).unwrap().target,
            RewardTarget::Pubkey(pk)
        );
        assert_eq!(
            policy.select_target(EpochId(1)).unwrap().target,
            RewardTarget::Handle("alice".to_owned())
        );

        let mut pol_wire = policy.to_bytes();
        assert_eq!(&pol_wire[..8], &REWARD_POLICY_MAGIC);
        let decoded_pol = SignedRewardPolicy::from_bytes(&pol_wire).unwrap();
        assert_eq!(decoded_pol, policy);

        // Tampering with revision invalidates signature verification.
        pol_wire[8 + 33] ^= 0x01;
        assert!(SignedRewardPolicy::from_bytes(&pol_wire).is_err());
    }
}
