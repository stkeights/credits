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

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::wal_frame_io::{
    MAX_WAL_PAYLOAD_LEN, is_known_wal_tag, read_exact_or_torn, record_checksum_16,
};
use crate::wal_raid6_ecc;
use crate::wal_record::WAL_MAGIC;

/// Sequence number (8 bytes), payload length (4) and tag (1).
const FRAME_HEADER_BYTES: usize = 13;
/// The frame's check value, after the payload.
const FRAME_CHECKSUM_BYTES: usize = 16;
/// The smallest whole frame: a header, an empty payload and a check value.
const MIN_FRAME_BYTES: u64 = (FRAME_HEADER_BYTES + FRAME_CHECKSUM_BYTES) as u64;
/// How much of the log the search for an intact frame reads at a time.
const SCAN_WINDOW_BYTES: usize = 1 << 20;
/// Maximum corrupted region scanned forward looking for an intact WAL frame (`WAL Audit H-6`).
/// Four times [`MAX_WAL_PAYLOAD_LEN`]: if more unverified bytes remain past this bound without
/// locating an intact frame, recovery fails closed instead of stalling startup or truncating data.
pub const MAX_DAMAGE_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum total payload bytes hashed across candidate frame probes during one damage scan.
const MAX_DAMAGE_HASH_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum candidate frame MAC verifications attempted during one damage scan.
const MAX_CANDIDATE_PROBES: usize = 65_536;

/// One verified frame, handed to the caller of [`walk_wal`] in log order.
pub(crate) struct ReplayFrame<'a> {
    /// Byte offset of the frame in the file.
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
    let mut hdr = [0u8; FRAME_HEADER_BYTES];
    let mut checksum = [0u8; FRAME_CHECKSUM_BYTES];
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
            // `NODE-12`: Any intact record *after* the damaged record at `offset` (`expected_seq = next_seq`)
            // MUST carry `seq >= next_seq + 1`. Furthermore, when `hdr` at `offset` has `seq == next_seq`,
            // a known tag, and a valid length that extends past `file_len` (an EOF-torn write of `next_seq`),
            // prevent smuggled payload frames inside `offset + 13 .. file_len` from masquerading as mid-WAL
            // damage unless the bytes before `intact_offset` carry `next_seq`'s intact frame checksum (i.e. only
            // `hdr.payload_len` was corrupted on an already-synced middle record).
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
                torn_eof_header.then_some((offset, next_seq, tag)),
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
        damage: None,
    })
}

fn parse_header(hdr: &[u8]) -> (u64, usize, u8) {
    let seq = u64::from_le_bytes(hdr[0..8].try_into().expect("8 bytes"));
    let payload_len = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes")) as usize;
    (seq, payload_len, hdr[12])
}

/// Looks for an intact frame starting at or after byte `from`: one whose sequence number could
/// come after `min_seq - 1`, which fits in the file, and whose check value verifies. Returns its
/// offset and sequence number.
///
/// Every byte offset is tried, since the damage may have changed a length and so hidden where the
/// next frame starts. Only an offset whose header passes the cheap tests is read in full and
/// hashed, so random or zeroed bytes cost one header test per byte.
/// Verifies that `cand_offset` (`cand_seq`) chains cleanly through the remainder of the WAL up to
/// `file_len` (allowing only a genuine torn tail at EOF), rejecting isolated smuggled frames
/// embedded inside user-controlled note/memo payloads (`NODE-12`).
fn candidate_chains_to_eof(
    frames: &mut File,
    first_end: u64,
    first_seq: u64,
    file_len: u64,
) -> io::Result<bool> {
    let mut off = first_end;
    let mut expected_seq = first_seq.saturating_add(1);
    let mut hdr = [0u8; FRAME_HEADER_BYTES];
    let mut checksum = [0u8; FRAME_CHECKSUM_BYTES];
    let mut payload = Vec::new();
    let mut chained_after = 0usize;
    while off < file_len {
        // Once consecutive MAC-verified sequential frames extend strictly past the largest
        // possible single torn WAL frame (`MAX_WAL_PAYLOAD_LEN`), this chain cannot be a smuggled
        // payload inside a torn record; return early so multi-GB logs don't stall startup (`H-6`).
        if chained_after >= 1 && off.saturating_sub(first_end) > MAX_WAL_PAYLOAD_LEN as u64 {
            return Ok(true);
        }
        if off.saturating_add(MIN_FRAME_BYTES) > file_len {
            // Trailing torn stub `< 29` bytes at EOF is allowed once we reached the tail.
            return Ok(true);
        }
        frames.seek(SeekFrom::Start(off))?;
        frames.read_exact(&mut hdr)?;
        let (seq, payload_len, tag) = parse_header(&hdr);
        if seq != expected_seq || payload_len > MAX_WAL_PAYLOAD_LEN {
            // Trailing non-frame garbage at EOF is only allowed if at least one full subsequent
            // record already chained cleanly (e.g. middle damage + torn tail at EOF).
            return Ok(chained_after >= 1 && off.saturating_add(4096) >= file_len);
        }
        let frame_bytes = MIN_FRAME_BYTES.saturating_add(payload_len as u64);
        if off.saturating_add(frame_bytes) > file_len {
            // Torn final record with matching `expected_seq` at EOF.
            return Ok(true);
        }
        payload.resize(payload_len, 0);
        frames.read_exact(&mut payload)?;
        frames.read_exact(&mut checksum)?;
        if checksum != record_checksum_16(seq, tag, &payload) {
            return Ok(chained_after >= 1 && off.saturating_add(frame_bytes) == file_len);
        }
        chained_after = chained_after.saturating_add(1);
        expected_seq = expected_seq.saturating_add(1);
        off = off.saturating_add(frame_bytes);
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn find_intact_frame_bounded(
    file: &File,
    damage_offset: u64,
    from: u64,
    file_len: u64,
    min_seq: u64,
    torn_outer_hdr: Option<(u64, u64, u8)>,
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

    let mut buf: Vec<u8> = Vec::with_capacity(SCAN_WINDOW_BYTES + FRAME_HEADER_BYTES);
    let mut base = from; // file offset of buf[0]
    let mut chunk = vec![0u8; SCAN_WINDOW_BYTES];
    let mut payload: Vec<u8> = Vec::new();
    let mut checksum = [0u8; FRAME_CHECKSUM_BYTES];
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
        while i + FRAME_HEADER_BYTES <= buf.len() {
            let offset = base.saturating_add(i as u64);
            if offset.saturating_add(MIN_FRAME_BYTES) > file_len {
                return Ok(None);
            }
            let (seq, payload_len, tag) = parse_header(&buf[i..i + FRAME_HEADER_BYTES]);
            let frame_bytes = MIN_FRAME_BYTES.saturating_add(payload_len as u64);
            if (min_seq..=max_seq).contains(&seq)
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
                    offset.saturating_add(FRAME_HEADER_BYTES as u64),
                ))?;
                payload.resize(payload_len, 0);
                reader.read_exact(&mut payload)?;
                reader.read_exact(&mut checksum)?;
                if checksum == record_checksum_16(seq, tag, &payload) {
                    let cand_end = offset.saturating_add(frame_bytes);
                    let outer_ok = if let Some((outer_off, outer_seq, outer_tag)) = torn_outer_hdr {
                        // Outer frame had valid `seq == next_seq` and known tag, with `payload_len`
                        // extending past EOF. Accept `offset` only if the bytes `[outer_off+13..offset]`
                        // carry `outer_seq`'s genuine checksum (meaning `outer.payload_len` suffered a bit-flip
                        // on an already-synced middle record rather than a smuggled payload inside a torn EOF write).
                        if offset >= outer_off.saturating_add(MIN_FRAME_BYTES) {
                            let prev_payload_len = (offset - outer_off - MIN_FRAME_BYTES) as usize;
                            if prev_payload_len <= MAX_WAL_PAYLOAD_LEN {
                                let mut prev_payload = vec![0u8; prev_payload_len];
                                let mut prev_mac = [0u8; FRAME_CHECKSUM_BYTES];
                                reader.seek(SeekFrom::Start(
                                    outer_off.saturating_add(FRAME_HEADER_BYTES as u64),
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
                    if outer_ok && candidate_chains_to_eof(&mut reader, cand_end, seq, file_len)? {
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

/// Repairs a log damaged in the middle, for an operator who has chosen to lose the records
/// after the damage (a node catches up on them from its peers).
///
/// First lets the parity sidecar heal what it can ([`wal_raid6_ecc::verify_and_heal_wal_file`]).
/// If the log is still damaged in the middle, copies the whole file to
/// `<wal_path>.damaged-<unix seconds>` and syncs the copy, and only then cuts the log at the
/// damage. Returns `None`, changing nothing, when the log has no damage in the middle; a torn
/// tail is left for [`crate::PersistentLedger::open`] to cut as usual.
///
/// # Errors
///
/// I/O errors, and [`io::ErrorKind::InvalidData`] for a file that is not a WAL.
pub fn cut_wal_at_damage(wal_path: &Path) -> io::Result<Option<WalDamageCut>> {
    // Heal first when the sidecar can; unrecoverable WAL stripe damage fails closed.
    // A missing or junk sidecar is ignored so the operator cut of the WAL itself can proceed.
    match wal_raid6_ecc::verify_and_heal_wal_file(wal_path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e)
            if e.kind() == io::ErrorKind::InvalidData
                && (e.to_string().contains("sidecar") || e.to_string().contains("parity")) => {}
        Err(e) => return Err(e),
    }
    let file = OpenOptions::new().read(true).write(true).open(wal_path)?;
    let file_len = file.metadata()?.len();
    let walk = walk_wal(&file, file_len, |_| Ok(()))?;
    let Some(damage) = walk.damage else {
        return Ok(None);
    };

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut name = wal_path.as_os_str().to_os_string();
    name.push(format!(".damaged-{stamp}"));
    let damaged_copy = PathBuf::from(name);
    if damaged_copy.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} already exists; try again in a second",
                damaged_copy.display()
            ),
        ));
    }
    fs::copy(wal_path, &damaged_copy)?;
    // Opened for writing: Windows only flushes a file through a handle that may write it.
    OpenOptions::new()
        .write(true)
        .open(&damaged_copy)?
        .sync_all()?;
    xcr_durable_fs::sync_parent_dir(&damaged_copy)?;

    file.set_len(damage.offset)?;
    file.sync_data()?;
    // Remove stale `.parity` and `.pending` sidecars from the pre-cut WAL (`NODE-05`).
    let _ = fs::remove_file(wal_raid6_ecc::parity_sidecar_path(wal_path));
    let _ = fs::remove_file(crate::ledger::group_pending_path(wal_path));
    Ok(Some(WalDamageCut {
        bytes_cut: file_len - damage.offset,
        damaged_copy,
        damage,
    }))
}
