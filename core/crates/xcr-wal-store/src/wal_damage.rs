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

//! Telling a torn tail from damage in the middle of the log.
//!
//! A power cut can only leave the end of the log half-written: every record before the last
//! `sync_data` was on the disk whole. So when replay meets a frame that fails its check, it looks
//! for an intact frame after it. If there is none, the bad bytes are a torn tail and are cut off
//! (`docs/SECURITY.md`, "Power loss or torn WAL writes"). If an intact frame follows, the log was
//! damaged in the middle, by bit rot, a bad disk or another program. Cutting there would throw
//! away every good record after the damage without a word, so the node stops instead, leaves the
//! file as it is and says how to recover: restore a backup, or run `xcr-console repair-wal`, which
//! keeps a copy of the damaged file and only then cuts the log at the damage
//! ([`cut_wal_at_damage`]).

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_state::disk_formats::{WAL_FRAME_CHECKSUM_LEN, WAL_FRAME_HEADER_LEN, WAL_FRAME_OVERHEAD};
use xcr_state::wal_engine::MAX_WAL_DAMAGE_SCAN_BYTES;
use xcr_state::wal_header::{decode_var_count, is_retired_wal_tag};
use xcr_state::wal_record::{
    MAX_PQ_NOTE_BYTES, TAG_SNAPSHOT_PQ_POOL, TAG_UPSERT_PQ_POOL, TAG_UPSERT_SWAP_OFFER,
};

use crate::wal_frame_io::{
    MAX_WAL_PAYLOAD_LEN, is_known_wal_tag, read_exact_or_torn, record_checksum_16,
};
use crate::wal_raid6_ecc;
use crate::wal_record::WAL_MAGIC;

/// The smallest whole frame: a header, an empty payload and a check value.
const MIN_FRAME_BYTES: u64 = WAL_FRAME_OVERHEAD as u64;
/// How much of the log the search for an intact frame reads at a time.
const SCAN_WINDOW_BYTES: usize = 1 << 20;
/// Maximum corrupted region scanned forward looking for an intact WAL frame (`WAL Audit H-6`),
/// delegated to [`xcr_state::wal_engine::MAX_WAL_DAMAGE_SCAN_BYTES`].
pub const MAX_DAMAGE_SCAN_BYTES: u64 = MAX_WAL_DAMAGE_SCAN_BYTES as u64;
/// Maximum total payload bytes hashed across candidate frame probes during one damage scan.
const MAX_DAMAGE_HASH_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum candidate frame MAC verifications attempted during one damage scan.
const MAX_CANDIDATE_PROBES: usize = 65_536;

/// One verified frame, handed to the caller of [`walk_wal`] in log order.
pub(crate) struct ReplayFrame<'a> {
    pub offset: u64,
    pub seq: u64,
    pub tag: u8,
    pub payload: &'a [u8],
}

/// How far [`walk_wal`] got.
pub(crate) struct WalWalk {
    /// The end of the last verified frame. Bytes after it are a torn tail unless
    /// [`Self::damage`] is set.
    pub valid_end: u64,
    /// Sequence number expected at `valid_end` (`1 + replayed_records`).
    pub next_seq: u64,
    /// Set when a frame fails its check and an intact frame follows it.
    pub damage: Option<WalDamage>,
}

/// Damage in the middle of the log: a frame that fails its check, with an intact frame after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalDamage {
    /// Byte offset where the first frame that fails its check starts. Every frame before it
    /// verified.
    pub offset: u64,
    /// The sequence number the damaged frame should have had.
    pub expected_seq: u64,
    /// Byte offset of the first intact frame after the damage.
    pub intact_offset: u64,
    /// That frame's sequence number.
    pub intact_seq: u64,
    /// The length of the log file.
    pub file_len: u64,
}

impl WalDamage {
    /// The error that stops a node opening a log damaged in the middle.
    pub(crate) fn into_error(self, wal_path: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "WAL {path} is damaged in the middle: the record at byte offset {offset} (seq \
                 {expected}) fails its check, but an intact record (seq {intact_seq}) follows at \
                 byte offset {intact_offset}. A power cut only ever damages the end of the log, \
                 so this is damage to data already on the disk, and the {lost} bytes after it are \
                 not cut off. The file has been left untouched. Restore the data folder from a \
                 backup, or run `xcr-console repair-wal --data-dir <folder>`: it keeps a copy of \
                 the damaged file next to it, then cuts the log at byte offset {offset}, and the \
                 node catches up on the records after it from its peers",
                path = wal_path.display(),
                offset = self.offset,
                expected = self.expected_seq,
                intact_seq = self.intact_seq,
                intact_offset = self.intact_offset,
                lost = self.file_len - self.offset,
            ),
        )
    }
}

/// What [`cut_wal_at_damage`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalDamageCut {
    /// Where the log was damaged.
    pub damage: WalDamage,
    /// The copy of the whole damaged file, made before the cut.
    pub damaged_copy: PathBuf,
    /// How many bytes were cut off the end of the log.
    pub bytes_cut: u64,
}

/// Reads the log in `file` from its start, checks the header and every frame's check value, and
/// hands each verified frame to `on_frame` in order. An error from `on_frame` stops the walk and
/// is returned. Stops at the first frame that fails its check, or at the end of the file.
pub(crate) fn walk_wal(
    file: &File,
    file_len: u64,
    on_frame: impl FnMut(ReplayFrame<'_>) -> io::Result<()>,
) -> io::Result<WalWalk> {
    walk_wal_with_scan_cap(file, file_len, MAX_DAMAGE_SCAN_BYTES, on_frame)
}

pub(crate) fn walk_wal_with_scan_cap(
    file: &File,
    file_len: u64,
    max_scan_bytes: u64,
    mut on_frame: impl FnMut(ReplayFrame<'_>) -> io::Result<()>,
) -> io::Result<WalWalk> {
    let mut handle = file.try_clone()?;
    handle.seek(SeekFrom::Start(0))?;
    let mut reader = BufReader::with_capacity(64 * 1024, &mut handle);
    let mut magic = [0u8; 8];
    if !read_exact_or_torn(&mut reader, &mut magic)? || magic != WAL_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid XCRWAL02 header magic",
        ));
    }

    let mut offset = WAL_MAGIC.len() as u64;
    let mut next_seq = 1u64;
    let mut hdr = [0u8; WAL_FRAME_HEADER_LEN];
    let mut checksum = [0u8; WAL_FRAME_CHECKSUM_LEN];
    let mut payload: Vec<u8> = Vec::with_capacity(512);
    while offset < file_len {
        if offset.saturating_add(MIN_FRAME_BYTES) > file_len {
            // Too few bytes left for any frame, so none can follow: a torn tail.
            break;
        }
        if !read_exact_or_torn(&mut reader, &mut hdr)? {
            break;
        }
        let (seq, payload_len, tag) = parse_header(&hdr);
        let frame_bytes = MIN_FRAME_BYTES.saturating_add(payload_len as u64);
        let fits =
            payload_len <= MAX_WAL_PAYLOAD_LEN && offset.saturating_add(frame_bytes) <= file_len;
        // A frame whose sequence is not the next one is not this log's next record, even
        // when its check value matches: a copy of an earlier frame, or a frame moved
        // here, would otherwise be applied again.
        let verified = fits && seq == next_seq && {
            payload.resize(payload_len, 0);
            read_exact_or_torn(&mut reader, &mut payload)?
                && read_exact_or_torn(&mut reader, &mut checksum)?
                && checksum == record_checksum_16(seq, tag, &payload)
        };
        if !verified {
            // Mirror `xcr_state::wal_engine` (`NODE-12` & `06 HIGH-03`): any intact record after
            // `offset` MUST carry `seq >= next_seq + 1` when `hdr` looks like a torn EOF write of
            // `next_seq`, and smuggled inner frames inside user-controlled blobs cannot masquerade
            // as mid-WAL damage unless `next_seq`'s own MAC sits immediately before `intact_offset`.
            let torn_eof_header = seq == next_seq
                && is_known_wal_tag(tag)
                && payload_len <= MAX_WAL_PAYLOAD_LEN
                && offset.saturating_add(frame_bytes) > file_len;
            let min_intact_seq = if torn_eof_header {
                next_seq.saturating_add(1)
            } else {
                next_seq
            };
            let damage = find_intact_frame_bounded(
                file,
                offset,
                offset.saturating_add(1),
                file_len,
                min_intact_seq,
                torn_eof_header.then_some((offset, next_seq, tag, payload_len)),
                max_scan_bytes,
                MAX_DAMAGE_HASH_BYTES,
                MAX_CANDIDATE_PROBES,
            )?
            .map(|(intact_offset, intact_seq)| WalDamage {
                offset,
                expected_seq: next_seq,
                intact_offset,
                intact_seq,
                file_len,
            });
            return Ok(WalWalk {
                valid_end: offset,
                next_seq,
                damage,
            });
        }
        on_frame(ReplayFrame {
            offset,
            seq,
            tag,
            payload: &payload,
        })?;
        next_seq = seq.saturating_add(1);
        offset = offset.saturating_add(frame_bytes);
    }
    Ok(WalWalk {
        valid_end: offset,
        next_seq,
        damage: None,
    })
}

fn parse_header(hdr: &[u8]) -> (u64, usize, u8) {
    let seq = u64::from_le_bytes([
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
    ]);
    let payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    (seq, payload_len, hdr[12])
}

/// Streaming mirror of `xcr_state::wal_engine::is_inside_torn_outer_blob` (`NODE-12` / `06 HIGH-03`):
/// returns `true` iff `[cand_off..cand_end]` lies strictly inside a user-controlled byte blob
/// (`notes[i]`, `frontier`, or `signature_bytes`) of a genuinely truncated outer frame at
/// `outer_off`.
fn is_inside_torn_outer_blob_file(
    reader: &mut File,
    file_len: u64,
    outer_off: u64,
    outer_tag: u8,
    outer_payload_len: usize,
    cand_off: u64,
    cand_end: u64,
) -> io::Result<bool> {
    if !matches!(
        outer_tag,
        TAG_UPSERT_PQ_POOL | TAG_SNAPSHOT_PQ_POOL | TAG_UPSERT_SWAP_OFFER
    ) {
        return Ok(false);
    }
    let Some(payload_start_abs) = outer_off.checked_add(WAL_FRAME_HEADER_LEN as u64) else {
        return Ok(false);
    };
    let Some(payload_end_abs) = payload_start_abs.checked_add(outer_payload_len as u64) else {
        return Ok(false);
    };
    if cand_off < payload_start_abs || cand_end > payload_end_abs {
        return Ok(false);
    }
    let read_end = file_len.min(payload_end_abs);
    let slice_len = read_end.saturating_sub(outer_off) as usize;
    if slice_len > MAX_WAL_PAYLOAD_LEN + WAL_FRAME_HEADER_LEN {
        return Ok(false);
    }
    let mut bytes = vec![0u8; slice_len];
    reader.seek(SeekFrom::Start(outer_off))?;
    reader.read_exact(&mut bytes)?;

    let payload_start = WAL_FRAME_HEADER_LEN;
    let payload_end = payload_start.saturating_add(outer_payload_len);
    let cand_rel_off = (cand_off - outer_off) as usize;
    let cand_rel_end = (cand_end - outer_off) as usize;

    let inside = match outer_tag {
        TAG_UPSERT_PQ_POOL | TAG_SNAPSHOT_PQ_POOL => (|| -> Option<bool> {
            let mut pos = payload_start;
            if outer_tag == TAG_UPSERT_PQ_POOL {
                let after_tx = pos.checked_add(32)?;
                if after_tx > bytes.len() {
                    return Some(false);
                }
                pos = after_tx;
            }
            let nf_count = decode_var_count(&bytes, &mut pos, 32, usize::MAX)?;
            let after_nfs = nf_count.checked_mul(32)?.checked_add(pos)?;
            if after_nfs > bytes.len() {
                return Some(false);
            }
            pos = after_nfs;

            let notes_hdr_end = pos.checked_add(2)?;
            if notes_hdr_end > bytes.len() {
                return Some(false);
            }
            let note_count = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            pos = notes_hdr_end;
            for _ in 0..note_count {
                let len_end = pos.checked_add(2)?;
                if len_end > bytes.len() {
                    return Some(false);
                }
                let note_len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                if note_len > MAX_PQ_NOTE_BYTES {
                    return Some(false);
                }
                let blob_start = len_end;
                let blob_end = blob_start.checked_add(note_len)?;
                if blob_end > payload_end {
                    return Some(false);
                }
                if cand_rel_off >= blob_start && cand_rel_end <= blob_end {
                    return Some(true);
                }
                if blob_end > bytes.len() {
                    return Some(false);
                }
                pos = blob_end;
            }

            let roots_hdr_end = pos.checked_add(4)?;
            if roots_hdr_end > bytes.len() {
                return Some(false);
            }
            let root_count =
                u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                    as usize;
            let after_roots = root_count.checked_mul(32)?.checked_add(roots_hdr_end)?;
            if after_roots > bytes.len() {
                return Some(false);
            }
            pos = after_roots;

            let front_hdr_end = pos.checked_add(2)?;
            if front_hdr_end > bytes.len() {
                return Some(false);
            }
            let frontier_len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            let blob_start = front_hdr_end;
            let blob_end = blob_start.checked_add(frontier_len)?;
            Some(blob_end <= payload_end && cand_rel_off >= blob_start && cand_rel_end <= blob_end)
        })()
        .unwrap_or(false),
        TAG_UPSERT_SWAP_OFFER => (|| -> Option<bool> {
            let mut pos = payload_start.checked_add(113)?;
            for max_len in [24usize, 32usize] {
                if pos >= bytes.len() {
                    return Some(false);
                }
                let text_len = usize::from(bytes[pos]);
                if text_len == 0 || text_len > max_len {
                    return Some(false);
                }
                let next = pos.checked_add(1)?.checked_add(text_len)?;
                if next > bytes.len() {
                    return Some(false);
                }
                pos = next;
            }
            let sig_hdr = pos.checked_add(48)?;
            let sig_start = sig_hdr.checked_add(2)?;
            if sig_start > bytes.len() {
                return Some(false);
            }
            let sig_len = u16::from_le_bytes([bytes[sig_hdr], bytes[sig_hdr + 1]]) as usize;
            if sig_len > xcr_crypto::MAX_AGILE_SIG_BYTES {
                return Some(false);
            }
            let sig_end = sig_start.checked_add(sig_len)?;
            Some(sig_end <= payload_end && cand_rel_off >= sig_start && cand_rel_end <= sig_end)
        })()
        .unwrap_or(false),
        _ => false,
    };
    Ok(inside)
}

/// Walks consecutive MAC-verified and decodable `XCRWAL02` frames starting at `first_end`
/// (`first_seq + 1`), returning `(chained_after, reaches_clean_eof)`, mirroring
/// `xcr_state::wal_engine::inspect_frame_chain` (`06 HIGH-03`, `NODE-12`).
fn inspect_frame_chain(
    frames: &mut File,
    first_end: u64,
    first_seq: u64,
    file_len: u64,
) -> io::Result<(usize, bool)> {
    let mut off = first_end;
    let mut expected_seq = first_seq.saturating_add(1);
    let mut hdr = [0u8; WAL_FRAME_HEADER_LEN];
    let mut checksum = [0u8; WAL_FRAME_CHECKSUM_LEN];
    let mut payload = Vec::new();
    let mut chained_after = 0usize;
    while off < file_len {
        if chained_after >= 1 && off.saturating_sub(first_end) > MAX_WAL_PAYLOAD_LEN as u64 {
            return Ok((chained_after, true));
        }
        if off.saturating_add(MIN_FRAME_BYTES) > file_len {
            return Ok((chained_after, true));
        }
        frames.seek(SeekFrom::Start(off))?;
        frames.read_exact(&mut hdr)?;
        let (seq, payload_len, tag) = parse_header(&hdr);
        if seq != expected_seq
            || payload_len > MAX_WAL_PAYLOAD_LEN
            || !(is_known_wal_tag(tag) || is_retired_wal_tag(tag))
        {
            return Ok((
                chained_after,
                chained_after >= 1 && off.saturating_add(4096) >= file_len,
            ));
        }
        let frame_bytes = MIN_FRAME_BYTES.saturating_add(payload_len as u64);
        let Some(end) = off.checked_add(frame_bytes) else {
            return Ok((chained_after, true));
        };
        if end > file_len {
            return Ok((chained_after, true));
        }
        payload.resize(payload_len, 0);
        frames.read_exact(&mut payload)?;
        frames.read_exact(&mut checksum)?;
        if checksum != record_checksum_16(seq, tag, &payload) {
            return Ok((chained_after, chained_after >= 1 && end == file_len));
        }
        chained_after = chained_after.saturating_add(1);
        expected_seq = expected_seq.saturating_add(1);
        off = end;
    }
    Ok((chained_after, true))
}

#[allow(clippy::too_many_arguments)]
fn find_intact_frame_bounded(
    file: &File,
    damage_offset: u64,
    from: u64,
    file_len: u64,
    min_seq: u64,
    torn_outer_hdr: Option<(u64, u64, u8, usize)>,
    max_scan_bytes: u64,
    max_hash_bytes: u64,
    max_probes: usize,
) -> io::Result<Option<(u64, u64)>> {
    if from >= file_len {
        return Ok(None);
    }
    // Every frame takes at least MIN_FRAME_BYTES, so no later frame can number past this.
    let max_seq = min_seq.saturating_add((file_len - from) / MIN_FRAME_BYTES);
    // `file.try_clone()` shares the kernel seek offset across duplicated handles (`WAL Audit C-2`).
    // Use one cloned handle and explicitly track & restore `window_pos` before every window read
    // so candidate verification seeks can never corrupt window alignment, skip bytes, or loop.
    let mut reader = file.try_clone()?;
    let scan_end = from.saturating_add(max_scan_bytes).min(file_len);
    let mut window_pos = from;

    let mut buf: Vec<u8> = Vec::with_capacity(SCAN_WINDOW_BYTES + WAL_FRAME_HEADER_LEN);
    let mut base = from; // file offset of buf[0]
    let mut chunk = vec![0u8; SCAN_WINDOW_BYTES];
    let mut payload: Vec<u8> = Vec::new();
    let mut checksum = [0u8; WAL_FRAME_CHECKSUM_LEN];
    let mut hashed_bytes = 0u64;
    let mut probe_count = 0usize;
    loop {
        let remaining_to_scan = scan_end.saturating_sub(window_pos);
        let n = if remaining_to_scan == 0 {
            0
        } else {
            let want = (remaining_to_scan as usize).min(chunk.len());
            reader.seek(SeekFrom::Start(window_pos))?;
            loop {
                match reader.read(&mut chunk[..want]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        };
        window_pos = window_pos.saturating_add(n as u64);
        buf.extend_from_slice(&chunk[..n]);
        let at_end = n == 0;
        let mut i = 0usize;
        while i + WAL_FRAME_HEADER_LEN <= buf.len() {
            let offset = base.saturating_add(i as u64);
            if offset.saturating_add(MIN_FRAME_BYTES) > file_len {
                return Ok(None);
            }
            let (seq, payload_len, tag) = parse_header(&buf[i..i + WAL_FRAME_HEADER_LEN]);
            let frame_bytes = MIN_FRAME_BYTES.saturating_add(payload_len as u64);
            if (min_seq..=max_seq).contains(&seq)
                && (is_known_wal_tag(tag) || is_retired_wal_tag(tag))
                && payload_len <= MAX_WAL_PAYLOAD_LEN
                && offset.saturating_add(frame_bytes) <= file_len
            {
                probe_count = probe_count.saturating_add(1);
                hashed_bytes = hashed_bytes.saturating_add(payload_len as u64);
                if probe_count > max_probes || hashed_bytes > max_hash_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "WAL damage scan at byte offset {damage_offset} exceeded probe budget \
                             ({probe_count} probes, {hashed_bytes} hashed bytes) with {} unverified \
                             bytes remaining; refusing to truncate automatically — file left untouched",
                            file_len.saturating_sub(damage_offset),
                        ),
                    ));
                }
                reader.seek(SeekFrom::Start(
                    offset.saturating_add(WAL_FRAME_HEADER_LEN as u64),
                ))?;
                payload.resize(payload_len, 0);
                reader.read_exact(&mut payload)?;
                reader.read_exact(&mut checksum)?;
                if checksum == record_checksum_16(seq, tag, &payload) {
                    let cand_end = offset.saturating_add(frame_bytes);
                    let outer_ok = if let Some((outer_off, outer_seq, outer_tag, _)) =
                        torn_outer_hdr
                    {
                        if offset >= outer_off.saturating_add(MIN_FRAME_BYTES) {
                            let prev_payload_len = (offset - outer_off - MIN_FRAME_BYTES) as usize;
                            if prev_payload_len <= MAX_WAL_PAYLOAD_LEN {
                                let mut prev_payload = vec![0u8; prev_payload_len];
                                let mut prev_mac = [0u8; WAL_FRAME_CHECKSUM_LEN];
                                reader.seek(SeekFrom::Start(
                                    outer_off.saturating_add(WAL_FRAME_HEADER_LEN as u64),
                                ))?;
                                reader.read_exact(&mut prev_payload)?;
                                reader.read_exact(&mut prev_mac)?;
                                prev_mac == record_checksum_16(outer_seq, outer_tag, &prev_payload)
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        true
                    };
                    let inside_torn_blob = if let Some((
                        outer_off,
                        _,
                        outer_tag,
                        outer_payload_len,
                    )) = torn_outer_hdr
                    {
                        is_inside_torn_outer_blob_file(
                            &mut reader,
                            file_len,
                            outer_off,
                            outer_tag,
                            outer_payload_len,
                            offset,
                            cand_end,
                        )?
                    } else {
                        false
                    };
                    let (chained_after, reaches_clean_eof) =
                        inspect_frame_chain(&mut reader, cand_end, seq, file_len)?;
                    let confirmed_mid_damage = if inside_torn_blob {
                        outer_ok && reaches_clean_eof
                    } else {
                        reaches_clean_eof || chained_after >= 1
                    };
                    if confirmed_mid_damage {
                        return Ok(Some((offset, seq)));
                    }
                }
            }
            i += 1;
        }
        if at_end {
            if scan_end < file_len {
                // Unverified trailing region exceeds `max_scan_bytes`: fail closed instead of
                // silently truncating bytes past the scan horizon (`WAL Audit H-6`).
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "WAL damage scan at byte offset {damage_offset} exceeded maximum scan \
                         bound ({max_scan_bytes} bytes) with {} unverified bytes remaining; \
                         refusing to truncate automatically — file left untouched",
                        file_len.saturating_sub(damage_offset),
                    ),
                ));
            }
            return Ok(None);
        }
        // Keep the bytes that could still start a header once the next window is read.
        buf.drain(..i);
        base = base.saturating_add(i as u64);
    }
}

/// Repairs a log damaged in the middle (or damaged beyond RAID-6's 2-sector-per-stripe healing
/// capacity, `13 H-09`), for an operator who has chosen to lose the records after the damage (a
/// node catches up on them from its peers).
///
/// Acquires the exclusive OS WAL lock (`13 H-02`) before touching the file, lets the parity
/// sidecar heal what it can ([`wal_raid6_ecc::verify_and_heal_wal_file`]), and if unrecoverable
/// damage remains, creates `<wal_path>.damaged-<unix seconds>` exclusively (`O_EXCL` / owner-only,
/// refusing symlinks, `13 M-06`), stream-copies and `fsync`s the damaged file, and only then cuts
/// the log at the damage offset and clears stale `.parity`/`.pending` sidecars.
///
/// Returns `None`, changing nothing, when the log has no unrecoverable damage; a plain torn tail
/// (without unrecoverable RAID-6 corruption) is left for [`crate::PersistentLedger::open`] to cut
/// as usual.
///
/// # Errors
///
/// I/O errors (including [`io::ErrorKind::WouldBlock`] if another process holds the WAL lock),
/// and [`io::ErrorKind::InvalidData`] for a file that is not a WAL.
pub fn cut_wal_at_damage(wal_path: &Path) -> io::Result<Option<WalDamageCut>> {
    // `13 H-02`: Hold the exclusive OS lock for the entire repair so `repair-wal` cannot race a
    // running node or a concurrent compaction/repair process.
    let _wal_lock = crate::ledger::acquire_wal_lock(wal_path)?;

    // `13 H-09`: Attempt RAID-6 healing first; if parity cannot heal (missing sidecar, corrupt
    // sidecar, or >2 bad sectors in a 64 KiB stripe), proceed to locate the first unrecoverable
    // frame in the WAL itself, back up the full damaged file, and truncate cleanly at the damage
    // offset rather than deadlocking the operator.
    let parity_unrecoverable = match wal_raid6_ecc::verify_and_heal_wal_file(wal_path) {
        Ok(_) => false,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => true,
        Err(e) => return Err(e),
    };

    let mut file = xcr_durable_fs::open_rw_nofollow(wal_path)?;
    let file_len = file.metadata()?.len();
    let walk = walk_wal(&file, file_len, |_| Ok(()))?;
    let damage = if let Some(d) = walk.damage {
        d
    } else if parity_unrecoverable && walk.valid_end < file_len {
        WalDamage {
            offset: walk.valid_end,
            expected_seq: walk.next_seq,
            intact_offset: file_len,
            intact_seq: walk.next_seq,
            file_len,
        }
    } else {
        return Ok(None);
    };

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut name = wal_path.as_os_str().to_os_string();
    name.push(format!(".damaged-{stamp}"));
    let damaged_copy = PathBuf::from(name);

    // `13 M-06`: Create `.damaged-<ts>` exclusively with owner-only permissions (no symlink TOCTOU).
    let mut backup = match xcr_secrets::create_new_owner_only_file(&damaged_copy) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} already exists; try again in a second",
                    damaged_copy.display()
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    file.seek(SeekFrom::Start(0))?;
    let copy_res = io::copy(&mut file, &mut backup).and_then(|_| backup.sync_all());
    drop(backup);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&damaged_copy);
        return Err(e);
    }
    xcr_durable_fs::sync_parent_dir(&damaged_copy)?;

    file.set_len(damage.offset)?;
    file.sync_data()?;
    // Remove stale `.parity` and `.pending` sidecars from the pre-cut WAL (`NODE-05`).
    let _ = fs::remove_file(wal_raid6_ecc::parity_sidecar_path(wal_path));
    let _ = fs::remove_file(crate::ledger::group_pending_path(wal_path));
    let _ = xcr_durable_fs::sync_parent_dir(wal_path);
    Ok(Some(WalDamageCut {
        bytes_cut: file_len - damage.offset,
        damaged_copy,
        damage,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn swap_offer_torn_outer_blob_accepts_slh_dsa_256s_and_rejects_oversized_sig() {
        let dir =
            std::env::temp_dir().join(format!("xcr_wal_damage_swap_sig_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("swap_offer.wal");

        let build_swap_offer_frame =
            |sig_len: usize, embed_offset_in_sig: usize| -> (Vec<u8>, u64, u64) {
                let mut payload = vec![0u8; 113];
                // two length-prefixed text fields (asset/terms)
                payload.push(3);
                payload.extend_from_slice(b"BTC");
                payload.push(4);
                payload.extend_from_slice(b"0.05");
                // 48 fixed trailing bytes before sig_len
                payload.extend_from_slice(&[0x11; 48]);
                payload.extend_from_slice(&(sig_len as u16).to_le_bytes());
                let sig_start_in_payload = payload.len();
                payload.resize(sig_start_in_payload + sig_len, 0xaa);

                let mut frame = Vec::with_capacity(WAL_FRAME_HEADER_LEN + payload.len());
                frame.extend_from_slice(&1u64.to_le_bytes());
                frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                frame.push(TAG_UPSERT_SWAP_OFFER);
                frame.extend_from_slice(&payload);

                let cand_off =
                    (WAL_FRAME_HEADER_LEN + sig_start_in_payload + embed_offset_in_sig) as u64;
                let cand_end = cand_off + 32;
                (frame, cand_off, cand_end)
            };

        // 1. SLH-DSA-256s signature (`29,857 B`) inside `TAG_UPSERT_SWAP_OFFER` is recognized!
        let (slh_frame, cand_off, cand_end) =
            build_swap_offer_frame(xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES, 128);
        let payload_len = slh_frame.len() - WAL_FRAME_HEADER_LEN;
        {
            let mut f = File::create(&path).unwrap();
            // Truncate trailing 16 bytes to simulate a torn write inside the signature blob.
            f.write_all(&slh_frame[..slh_frame.len() - 16]).unwrap();
        }
        let mut reader = File::open(&path).unwrap();
        let file_len = reader.metadata().unwrap().len();
        assert!(
            is_inside_torn_outer_blob_file(
                &mut reader,
                file_len,
                0,
                TAG_UPSERT_SWAP_OFFER,
                payload_len,
                cand_off,
                cand_end,
            )
            .unwrap(),
            "SLH-DSA-256s AtomicSwapOffer signature bytes must be recognized as opaque payload"
        );

        // 2. Signature exceeding `MAX_AGILE_SIG_BYTES` (`36,864 + 1`) MUST fail closed (`false`)!
        let (too_big_frame, big_off, big_end) =
            build_swap_offer_frame(xcr_crypto::MAX_AGILE_SIG_BYTES + 1, 128);
        let big_payload_len = too_big_frame.len() - WAL_FRAME_HEADER_LEN;
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(&too_big_frame[..too_big_frame.len() - 16])
                .unwrap();
        }
        let mut reader = File::open(&path).unwrap();
        let big_file_len = reader.metadata().unwrap().len();
        assert!(
            !is_inside_torn_outer_blob_file(
                &mut reader,
                big_file_len,
                0,
                TAG_UPSERT_SWAP_OFFER,
                big_payload_len,
                big_off,
                big_end,
            )
            .unwrap(),
            "sig_len > MAX_AGILE_SIG_BYTES must NOT be treated as a valid AtomicSwapOffer blob"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
