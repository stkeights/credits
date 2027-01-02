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

//! **Self-Healing `GF(256)` RAID-6 (`P + Q`) WAL Bit-Rot Parity Scrub** (`wal_raid6_ecc`,
//! `docs/LONG_TERM_SUSTAINABILITY.md` #22).
//!
//! Frozen pure `GF(2^8)` (`0x11D`) `P + Q` parity math, `XCRSCRB1`/`XCRSCRB2`/`XCRSCRB3` (`u64`
//! `stripe_groups` supporting `> 256 TiB` WALs, `S3-14`) sidecar codec, and stripe healing math
//! live in `xcr_state::disk_formats`; this module streams WAL and `.parity` files in bounded
//! `64 KiB` stripes (`WAL Audit C-7`) so multi-gigabyte and multi-terabyte WALs never load fully
//! into RAM.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: On-disk `XCRSCRB1`/`XCRSCRB2`/`XCRSCRB3` `.parity` stripe
//!   layout, `GF(256)` (`0x11D`) `P + Q` parity math, and sector digests must stay
//!   backwards-compatible so existing parity files verify and heal.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use xcr_crypto::{Sha256, SinglePartDomainHasher, sha256};
use xcr_state::disk_formats::{
    WAL_SCRUB_MAC_DOMAIN, compute_raid6_stripe_pq, encode_wal_parity_header_v3,
    heal_raid6_stripe_dual, heal_raid6_stripe_single_p, heal_raid6_stripe_single_q,
};

use crate::wal_damage;
use crate::wal_record::{WAL_MAGIC, WalRecord};

pub use xcr_state::disk_formats::{
    SCRUB_MAGIC, SCRUB_MAGIC_V2, SCRUB_MAGIC_V3, SCRUB_SECTOR_BYTES, SCRUB_STRIPE_SECTORS,
};

/// Fixed byte length of a V1 (`XCRSCRB1`) header (`magic[8] || wal_len[8] || stripe_groups[4]`).
const V1_HEADER_BYTES: u64 = 20;
/// Fixed byte length of a V2 (`XCRSCRB2`) header (`V1 + wal_digest[32]`).
const V2_HEADER_BYTES: u64 = 52;
/// Fixed byte length of a V3 (`XCRSCRB3`) header (`magic[8] || wal_len[8] || stripe_groups[8] || wal_digest[32]`, `S3-14`).
const V3_HEADER_BYTES: u64 = 56;
/// Fixed byte length of the trailing `WAL_SCRUB_MAC_DOMAIN` SHA-256 authenticator.
const SIDECAR_MAC_BYTES: u64 = 32;
/// Fixed byte size of one full 16-sector RAID-6 stripe (`64 KiB`).
const STRIPE_BYTES: usize = SCRUB_SECTOR_BYTES * SCRUB_STRIPE_SECTORS;

/// Companion `.parity` path for `wal_path`.
pub fn parity_sidecar_path(wal_path: &Path) -> PathBuf {
    let mut os = wal_path.as_os_str().to_os_string();
    os.push(".parity");
    PathBuf::from(os)
}

/// Computes the exact SHA-256 digest of the first `len` bytes of `file` using a `64 KiB` buffer.
fn stream_file_sha256(file: &mut File, len: u64) -> io::Result<[u8; 32]> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STRIPE_BYTES];
    let mut remaining = len;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        file.read_exact(&mut buf[..want])?;
        hasher.update(&buf[..want]);
        remaining -= want as u64;
    }
    Ok(hasher.finalize())
}

/// Streams exact `count` (`<= 16`) zero-padded `4 KiB` sectors for the next stripe from `file`,
/// returning the exact unpadded byte count read (`<= count * 4096`).
fn read_stripe_sectors(
    file: &mut File,
    remaining_wal_bytes: u64,
    sectors: &mut [[u8; SCRUB_SECTOR_BYTES]],
) -> io::Result<usize> {
    let stripe_raw_bytes = (remaining_wal_bytes as usize).min(sectors.len() * SCRUB_SECTOR_BYTES);
    let mut left = stripe_raw_bytes;
    for sec in sectors.iter_mut() {
        if left >= SCRUB_SECTOR_BYTES {
            file.read_exact(sec)?;
            left -= SCRUB_SECTOR_BYTES;
        } else if left > 0 {
            file.read_exact(&mut sec[..left])?;
            sec[left..].fill(0);
            left = 0;
        } else {
            sec.fill(0);
        }
    }
    Ok(stripe_raw_bytes)
}

/// Writes exact `stripe_raw_bytes` from `sectors` into `writer` and `hasher`.
fn write_stripe_raw_bytes(
    writer: &mut BufWriter<File>,
    hasher: &mut Sha256,
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
    mut stripe_raw_bytes: usize,
) -> io::Result<()> {
    for sec in sectors {
        if stripe_raw_bytes == 0 {
            break;
        }
        let n = stripe_raw_bytes.min(SCRUB_SECTOR_BYTES);
        writer.write_all(&sec[..n])?;
        hasher.update(&sec[..n]);
        stripe_raw_bytes -= n;
    }
    Ok(())
}

/// Streaming check for whether `wal_file` is already a 100% intact `XCRWAL02` log (`NODE-05`).
fn wal_file_is_intact_xcrwal(wal_file: &File, wal_len: u64) -> bool {
    if wal_len < WAL_MAGIC.len() as u64 {
        return false;
    }
    matches!(
        wal_damage::walk_wal(wal_file, wal_len, |frame| {
            WalRecord::decode(frame.tag, frame.payload)
                .map(|_| ())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "undecodable frame"))
        }),
        Ok(walk) if walk.damage.is_none() && walk.valid_end == wal_len
    )
}

struct StreamedParityHeader {
    wal_len: u64,
    stripe_groups: u64,
    wal_digest: Option<[u8; 32]>,
    stripes_offset: u64,
    body_end: u64,
}

/// Validates sidecar header length (56B V3 / 52B V2 / 20B V1 + 32B MAC) FIRST, then stream-verifies
/// the trailing `WAL_SCRUB_MAC_DOMAIN` SHA-256 authenticator in `64 KiB` chunks (`WAL Audit C-7`,
/// `S3-14`).
fn read_and_verify_parity_header(sidecar_file: &mut File) -> io::Result<StreamedParityHeader> {
    let sidecar_len = sidecar_file.metadata()?.len();
    if sidecar_len < V1_HEADER_BYTES + SIDECAR_MAC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt WAL parity sidecar header",
        ));
    }
    sidecar_file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 8];
    sidecar_file.read_exact(&mut magic)?;

    let (stripes_offset, wal_len, stripe_groups, wal_digest) = if magic == SCRUB_MAGIC_V3 {
        if sidecar_len < V3_HEADER_BYTES + SIDECAR_MAC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt WAL parity sidecar header",
            ));
        }
        let mut rest = [0u8; (V3_HEADER_BYTES - 8) as usize];
        sidecar_file.read_exact(&mut rest)?;
        let wal_len = u64::from_le_bytes([
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
        ]);
        let stripe_groups = u64::from_le_bytes([
            rest[8], rest[9], rest[10], rest[11], rest[12], rest[13], rest[14], rest[15],
        ]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&rest[16..48]);
        (V3_HEADER_BYTES, wal_len, stripe_groups, Some(digest))
    } else if magic == SCRUB_MAGIC_V2 {
        if sidecar_len < V2_HEADER_BYTES + SIDECAR_MAC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt WAL parity sidecar header",
            ));
        }
        let mut rest = [0u8; (V2_HEADER_BYTES - 8) as usize];
        sidecar_file.read_exact(&mut rest)?;
        let wal_len = u64::from_le_bytes([
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
        ]);
        let stripe_groups = u64::from(u32::from_le_bytes([rest[8], rest[9], rest[10], rest[11]]));
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&rest[12..44]);
        (V2_HEADER_BYTES, wal_len, stripe_groups, Some(digest))
    } else if magic == SCRUB_MAGIC {
        let mut rest = [0u8; (V1_HEADER_BYTES - 8) as usize];
        sidecar_file.read_exact(&mut rest)?;
        let wal_len = u64::from_le_bytes([
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
        ]);
        let stripe_groups = u64::from(u32::from_le_bytes([rest[8], rest[9], rest[10], rest[11]]));
        (V1_HEADER_BYTES, wal_len, stripe_groups, None)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt WAL parity sidecar header",
        ));
    };

    let body_end = sidecar_len - SIDECAR_MAC_BYTES;
    // Stream-verify the domain-separated MAC over `[0 .. body_end)` in 64 KiB chunks via
    // `xcr_crypto::SinglePartDomainHasher` (BI-M02).
    sidecar_file.seek(SeekFrom::Start(0))?;
    let mut mac_hasher = SinglePartDomainHasher::new(WAL_SCRUB_MAC_DOMAIN, body_end);
    let mut buf = vec![0u8; STRIPE_BYTES];
    let mut remaining = body_end;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        sidecar_file.read_exact(&mut buf[..want])?;
        mac_hasher.update(&buf[..want]);
        remaining -= want as u64;
    }
    let mut stored_mac = [0u8; 32];
    sidecar_file.read_exact(&mut stored_mac)?;
    if mac_hasher.finalize().map(|h| h.0) != Some(stored_mac) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WAL parity sidecar failed SHA-256 authentication",
        ));
    }

    Ok(StreamedParityHeader {
        wal_len,
        stripe_groups,
        wal_digest,
        stripes_offset,
        body_end,
    })
}

/// Generates and atomically writes `<wal_path>.parity` covering all bytes of `wal_path` by
/// streaming in `64 KiB` stripes (`WAL Audit C-7`, `S3-14`), producing byte-for-byte identical
/// `XCRSCRB2` output (and automatically upgrading to `XCRSCRB3` with `u64` `stripe_groups` above
/// `u32::MAX` stripe groups / `256 TiB`) with `O(64 KiB)` RAM.
pub fn write_wal_parity_sidecar(wal_path: &Path) -> io::Result<()> {
    write_wal_parity_sidecar_inner(wal_path, false)
}

/// Generates and atomically writes an `XCRSCRB3` (`u64` `stripe_groups`, `S3-14`) `<wal_path>.parity`
/// sidecar covering all bytes of `wal_path` by streaming in `64 KiB` stripes, producing
/// byte-for-byte identical output to [`xcr_state::disk_formats::encode_wal_parity_sidecar_v3`].
pub fn write_wal_parity_sidecar_v3(wal_path: &Path) -> io::Result<()> {
    write_wal_parity_sidecar_inner(wal_path, true)
}

fn write_wal_parity_sidecar_inner(wal_path: &Path, force_v3: bool) -> io::Result<()> {
    let mut wal_file = xcr_durable_fs::open_regular_nofollow(wal_path)?;
    let total_len = wal_file.metadata()?.len();
    let wal_digest = stream_file_sha256(&mut wal_file, total_len)?;

    let total_sectors = total_len.div_ceil(SCRUB_SECTOR_BYTES as u64);
    let stripe_groups_u64 = total_sectors.div_ceil(SCRUB_STRIPE_SECTORS as u64);
    let stripe_groups_u32 = u32::try_from(stripe_groups_u64).ok();
    let use_v3 = force_v3 || stripe_groups_u32.is_none();
    let header_bytes = if use_v3 {
        V3_HEADER_BYTES
    } else {
        V2_HEADER_BYTES
    };

    let per_stripe_fixed = 1u64 + 64 + 2 * (SCRUB_SECTOR_BYTES as u64);
    let expected_body_len = header_bytes
        .checked_add(
            stripe_groups_u64
                .checked_mul(per_stripe_fixed)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "parity sidecar size overflow")
                })?,
        )
        .and_then(|v| v.checked_add(total_sectors.checked_mul(32)?))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "parity sidecar size overflow")
        })?;

    let sidecar = parity_sidecar_path(wal_path);
    let (tmp_file, tmp_path) = xcr_durable_fs::open_unique_sibling_tmp(&sidecar)?;
    let write_res: io::Result<()> = (|| {
        let mut writer = BufWriter::with_capacity(STRIPE_BYTES, tmp_file);
        let mut mac_hasher = SinglePartDomainHasher::new(WAL_SCRUB_MAC_DOMAIN, expected_body_len);
        let mut written = 0u64;
        let mut write_hashed = |bytes: &[u8]| -> io::Result<()> {
            writer.write_all(bytes)?;
            mac_hasher.update(bytes);
            written = written.saturating_add(bytes.len() as u64);
            Ok(())
        };

        if use_v3 {
            let hdr_v3 = encode_wal_parity_header_v3(total_len, stripe_groups_u64, wal_digest);
            write_hashed(&hdr_v3)?;
        } else {
            let groups_u32 = stripe_groups_u32.unwrap_or(0);
            write_hashed(&SCRUB_MAGIC_V2)?;
            write_hashed(&total_len.to_le_bytes())?;
            write_hashed(&groups_u32.to_le_bytes())?;
            write_hashed(&wal_digest)?;
        }

        wal_file.seek(SeekFrom::Start(0))?;
        let mut sectors = vec![[0u8; SCRUB_SECTOR_BYTES]; SCRUB_STRIPE_SECTORS];
        let mut remaining = total_len;
        for g in 0..stripe_groups_u64 {
            let start_sec = g * (SCRUB_STRIPE_SECTORS as u64);
            let count = (total_sectors - start_sec).min(SCRUB_STRIPE_SECTORS as u64) as usize;
            let stripe_raw = read_stripe_sectors(&mut wal_file, remaining, &mut sectors[..count])?;
            remaining = remaining.saturating_sub(stripe_raw as u64);

            write_hashed(&[count as u8])?;
            for sec in &sectors[..count] {
                write_hashed(&sha256(sec))?;
            }
            let (p, q) = compute_raid6_stripe_pq(&sectors[..count]);
            write_hashed(&sha256(&p))?;
            write_hashed(&sha256(&q))?;
            write_hashed(&p)?;
            write_hashed(&q)?;
        }
        debug_assert_eq!(written, expected_body_len);
        let tag = mac_hasher
            .finalize()
            .ok_or_else(|| io::Error::other("WAL parity sidecar MAC byte-count mismatch"))?;
        writer.write_all(&tag.0)?;
        writer.flush()?;
        writer.into_inner().map_err(|e| e.into_error())?.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = xcr_durable_fs::rename_durably(&tmp_path, &sidecar) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Scrubs `wal_path` against `<wal_path>.parity` (if present), streaming in `64 KiB` stripes and
/// healing up to 2 silently corrupted `4 KiB` sectors per 16-sector stripe group (`WAL Audit C-7`,
/// `S3-14`). Seamlessly reads `XCRSCRB1`, `XCRSCRB2`, and `XCRSCRB3` (`u64` `stripe_groups`)
/// sidecars. Returns the number of healed sectors.
pub fn verify_and_heal_wal_file(wal_path: &Path) -> io::Result<usize> {
    let sidecar = parity_sidecar_path(wal_path);
    let mut sidecar_file = match xcr_durable_fs::open_regular_nofollow(&sidecar) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let header = read_and_verify_parity_header(&mut sidecar_file)?;

    let mut wal_file = xcr_durable_fs::open_regular_nofollow(wal_path)?;
    let wal_len = wal_file.metadata()?.len();
    if wal_len != header.wal_len {
        return Ok(0);
    }

    let total_sectors = wal_len.div_ceil(SCRUB_SECTOR_BYTES as u64);
    let expected_groups = total_sectors.div_ceil(SCRUB_STRIPE_SECTORS as u64);
    if header.stripe_groups != expected_groups {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WAL parity sidecar stripe group count mismatch",
        ));
    }

    if let Some(expected_digest) = header.wal_digest {
        if stream_file_sha256(&mut wal_file, wal_len)? == expected_digest {
            return Ok(0);
        }
        if wal_file_is_intact_xcrwal(&wal_file, wal_len) {
            return Ok(0);
        }
    } else if wal_file_is_intact_xcrwal(&wal_file, wal_len) {
        return Ok(0);
    }

    sidecar_file.seek(SeekFrom::Start(header.stripes_offset))?;
    let mut sidecar_reader = BufReader::with_capacity(STRIPE_BYTES, sidecar_file);
    let mut sidecar_pos = header.stripes_offset;

    wal_file.seek(SeekFrom::Start(0))?;
    let mut sectors = vec![[0u8; SCRUB_SECTOR_BYTES]; SCRUB_STRIPE_SECTORS];
    let mut p_blk = [0u8; SCRUB_SECTOR_BYTES];
    let mut q_blk = [0u8; SCRUB_SECTOR_BYTES];
    let mut sec_hashes = Vec::with_capacity(SCRUB_STRIPE_SECTORS);
    let mut bad_indices = Vec::with_capacity(SCRUB_STRIPE_SECTORS);

    let mut healed_total = 0usize;
    let mut healed_tmp: Option<(BufWriter<File>, PathBuf, Sha256)> = None;

    let scrub_res: io::Result<()> = (|| {
        for g in 0..expected_groups {
            if sidecar_pos >= header.body_end {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated parity sidecar",
                ));
            }
            let mut count_buf = [0u8; 1];
            sidecar_reader.read_exact(&mut count_buf)?;
            sidecar_pos += 1;
            let count = count_buf[0] as usize;
            if count == 0 || count > SCRUB_STRIPE_SECTORS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid stripe sector count",
                ));
            }
            let needed = (count * 32 + 64 + 2 * SCRUB_SECTOR_BYTES) as u64;
            if sidecar_pos.saturating_add(needed) > header.body_end {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated stripe parity entry",
                ));
            }
            let start_sec = g * (SCRUB_STRIPE_SECTORS as u64);
            let expected_count =
                (total_sectors - start_sec).min(SCRUB_STRIPE_SECTORS as u64) as usize;
            if count != expected_count {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stripe sector count disagrees with WAL length",
                ));
            }

            sec_hashes.clear();
            for _ in 0..count {
                let mut h = [0u8; 32];
                sidecar_reader.read_exact(&mut h)?;
                sec_hashes.push(h);
            }
            let mut p_hash = [0u8; 32];
            let mut q_hash = [0u8; 32];
            sidecar_reader.read_exact(&mut p_hash)?;
            sidecar_reader.read_exact(&mut q_hash)?;
            sidecar_reader.read_exact(&mut p_blk)?;
            sidecar_reader.read_exact(&mut q_blk)?;
            sidecar_pos += needed;

            let stripe_byte_start = start_sec * (SCRUB_SECTOR_BYTES as u64);
            let remaining_wal = wal_len.saturating_sub(stripe_byte_start);
            let stripe_raw =
                read_stripe_sectors(&mut wal_file, remaining_wal, &mut sectors[..count])?;
            let next_wal_pos = stripe_byte_start + stripe_raw as u64;

            bad_indices.clear();
            for (s, expected_h) in sec_hashes.iter().enumerate() {
                if &sha256(&sectors[s]) != expected_h {
                    bad_indices.push(s);
                }
            }

            if !bad_indices.is_empty() {
                let p_ok = sha256(&p_blk) == p_hash;
                let q_ok = sha256(&q_blk) == q_hash;
                if bad_indices.len() == 1 && p_ok {
                    let i = bad_indices[0];
                    let rec = heal_raid6_stripe_single_p(&sectors[..count], &p_blk, i);
                    if sha256(&rec) != sec_hashes[i] {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RAID-6 P heal failed SHA-256",
                        ));
                    }
                    sectors[i] = rec;
                    healed_total += 1;
                } else if bad_indices.len() == 1 && q_ok {
                    let i = bad_indices[0];
                    let rec = heal_raid6_stripe_single_q(&sectors[..count], &q_blk, i);
                    if sha256(&rec) != sec_hashes[i] {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RAID-6 Q heal failed SHA-256",
                        ));
                    }
                    sectors[i] = rec;
                    healed_total += 1;
                } else if bad_indices.len() == 2 && p_ok && q_ok {
                    let (i, j) = (bad_indices[0], bad_indices[1]);
                    let (rec_i, rec_j) =
                        heal_raid6_stripe_dual(&sectors[..count], &p_blk, &q_blk, i, j);
                    if sha256(&rec_i) != sec_hashes[i] || sha256(&rec_j) != sec_hashes[j] {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "RAID-6 dual-sector heal failed SHA-256",
                        ));
                    }
                    sectors[i] = rec_i;
                    sectors[j] = rec_j;
                    healed_total += 2;
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WAL bit-rot exceeds 2 sectors per 64 KiB stripe group",
                    ));
                }

                if healed_tmp.is_none() {
                    let (tmp_f, tmp_p) = xcr_durable_fs::open_unique_sibling_tmp(wal_path)?;
                    let mut writer = BufWriter::with_capacity(STRIPE_BYTES, tmp_f);
                    let mut sha = Sha256::new();
                    if stripe_byte_start > 0 {
                        // Copy verified prefix `[0 .. stripe_byte_start)` in 64 KiB chunks, then
                        // restore `wal_file` to `next_wal_pos`.
                        wal_file.seek(SeekFrom::Start(0))?;
                        let mut copy_buf = vec![0u8; STRIPE_BYTES];
                        let mut prefix_rem = stripe_byte_start;
                        while prefix_rem > 0 {
                            let want = (prefix_rem as usize).min(copy_buf.len());
                            wal_file.read_exact(&mut copy_buf[..want])?;
                            writer.write_all(&copy_buf[..want])?;
                            sha.update(&copy_buf[..want]);
                            prefix_rem -= want as u64;
                        }
                        wal_file.seek(SeekFrom::Start(next_wal_pos))?;
                    }
                    healed_tmp = Some((writer, tmp_p, sha));
                }
            }

            if let Some((ref mut writer, _, ref mut sha)) = healed_tmp {
                write_stripe_raw_bytes(writer, sha, &sectors[..count], stripe_raw)?;
            }
        }
        Ok(())
    })();

    if let Err(e) = scrub_res {
        if let Some((writer, tmp_path, _)) = healed_tmp {
            drop(writer);
            let _ = fs::remove_file(&tmp_path);
        }
        return Err(e);
    }

    if let Some((mut writer, tmp_path, sha)) = healed_tmp {
        if let Some(expected_digest) = header.wal_digest
            && sha.finalize() != expected_digest
        {
            drop(writer);
            let _ = fs::remove_file(&tmp_path);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "healed WAL failed full-file digest check",
            ));
        }
        let synced = writer
            .flush()
            .and_then(|()| writer.into_inner().map_err(|e| e.into_error()))
            .and_then(|f| f.sync_all());
        if let Err(e) = synced {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        // Close open handles on `wal_path` before replacing it (required on Windows).
        drop(wal_file);
        drop(sidecar_reader);
        if let Err(e) = xcr_durable_fs::rename_durably(&tmp_path, wal_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    Ok(healed_total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use xcr_state::disk_formats::encode_wal_parity_sidecar;

    /// Proves CLAIM-SAFE-22.
    #[test]
    fn raid6_wal_parity_scrub_detects_and_heals_dual_sector_ssd_bit_rot() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_scrub_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal = dir.join("credit.wal");

        let original: Vec<u8> = (0..22_000usize)
            .map(|i| (i.wrapping_mul(73) ^ (i >> 5)) as u8)
            .collect();
        fs::write(&wal, &original).unwrap();
        write_wal_parity_sidecar(&wal).unwrap();

        // Streaming sidecar encoder must produce byte-for-byte identical output to the frozen codec.
        assert_eq!(
            fs::read(parity_sidecar_path(&wal)).unwrap(),
            encode_wal_parity_sidecar(&original)
        );

        // Silently corrupt TWO distinct 4 KiB sectors (sector 1 at offset 5_000 and sector 4 at offset 17_500):
        let mut damaged = original.clone();
        damaged[5_000..5_128].fill(0xff);
        damaged[17_500..17_900].fill(0x00);
        assert_ne!(damaged, original);
        fs::write(&wal, &damaged).unwrap();

        let healed = verify_and_heal_wal_file(&wal).unwrap();
        assert_eq!(healed, 2);
        assert_eq!(fs::read(&wal).unwrap(), original);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn raid6_streaming_heals_across_multiple_64kib_stripes_and_rejects_short_v2_header() {
        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_scrub_multi_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal = dir.join("credit.wal");

        // 3 stripes (~160 KiB): stripe 0 healthy, stripe 1 has 2 bad sectors, stripe 2 has 1 bad sector.
        let original: Vec<u8> = (0..(2 * STRIPE_BYTES + 30_000))
            .map(|i| (i.wrapping_mul(131) ^ (i >> 7)) as u8)
            .collect();
        fs::write(&wal, &original).unwrap();
        write_wal_parity_sidecar(&wal).unwrap();
        assert_eq!(
            fs::read(parity_sidecar_path(&wal)).unwrap(),
            encode_wal_parity_sidecar(&original)
        );

        let mut damaged = original.clone();
        damaged[STRIPE_BYTES + 100] ^= 0xAA;
        damaged[STRIPE_BYTES + 5 * SCRUB_SECTOR_BYTES + 7] ^= 0x55;
        damaged[2 * STRIPE_BYTES + 2 * SCRUB_SECTOR_BYTES + 19] ^= 0xFF;
        fs::write(&wal, &damaged).unwrap();

        let healed = verify_and_heal_wal_file(&wal).unwrap();
        assert_eq!(healed, 3);
        assert_eq!(fs::read(&wal).unwrap(), original);

        // A truncated V2 header (< 52 + 32 bytes) must be rejected immediately by header validation.
        let mut short_v2 = vec![0u8; 60];
        short_v2[..8].copy_from_slice(&SCRUB_MAGIC_V2);
        fs::write(parity_sidecar_path(&wal), &short_v2).unwrap();
        let err = verify_and_heal_wal_file(&wal).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression (`S3-14`): `XCRSCRB3` (`u64` `stripe_groups`) sidecar generation, streaming
    /// multi-stripe dual-sector healing, short-header rejection, and `> 256 TiB` (`> u32::MAX`
    /// stripe groups) header parsing without truncation.
    #[test]
    fn raid6_v3_u64_stripe_groups_heals_multi_stripe_and_parses_over_256_tib_s3_14() {
        use xcr_crypto::domain_hash;
        use xcr_state::disk_formats::encode_wal_parity_sidecar_v3;

        let mut dir = env::temp_dir();
        dir.push(format!("xcr_wal_scrub_v3_s3_14_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal = dir.join("credit.wal");

        let original: Vec<u8> = (0..(2 * STRIPE_BYTES + 22_000))
            .map(|i| (i.wrapping_mul(97) ^ (i >> 6)) as u8)
            .collect();
        fs::write(&wal, &original).unwrap();
        write_wal_parity_sidecar_v3(&wal).unwrap();

        let sidecar_bytes = fs::read(parity_sidecar_path(&wal)).unwrap();
        assert_eq!(&sidecar_bytes[..8], &SCRUB_MAGIC_V3);
        assert_eq!(sidecar_bytes, encode_wal_parity_sidecar_v3(&original));

        // Corrupt 2 sectors in stripe 0 and 2 sectors in stripe 2 -> streaming V3 heal recovers all 4.
        let mut damaged = original.clone();
        damaged[500] ^= 0x3C;
        damaged[3 * SCRUB_SECTOR_BYTES + 123] ^= 0xC3;
        damaged[2 * STRIPE_BYTES + 10] ^= 0xF0;
        damaged[2 * STRIPE_BYTES + 4 * SCRUB_SECTOR_BYTES + 88] ^= 0x0F;
        fs::write(&wal, &damaged).unwrap();

        let healed = verify_and_heal_wal_file(&wal).unwrap();
        assert_eq!(healed, 4);
        assert_eq!(fs::read(&wal).unwrap(), original);

        // Truncated V3 header (< 56 + 32 = 88 bytes) must be rejected immediately.
        let mut short_v3 = vec![0u8; 87];
        short_v3[..8].copy_from_slice(&SCRUB_MAGIC_V3);
        fs::write(parity_sidecar_path(&wal), &short_v3).unwrap();
        let err = verify_and_heal_wal_file(&wal).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Synthetic >256 TiB XCRSCRB3 header (`stripe_groups = u32::MAX + 77`) verifies cleanly
        // via streaming header parser without u32 overflow/truncation.
        let huge_groups = u64::from(u32::MAX) + 77;
        let huge_wal_len =
            huge_groups * (SCRUB_STRIPE_SECTORS as u64) * (SCRUB_SECTOR_BYTES as u64);
        let digest = sha256(b"huge-wal-s3-14");
        let mut huge_v3 = encode_wal_parity_header_v3(huge_wal_len, huge_groups, digest).to_vec();
        let mac = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[&huge_v3]);
        huge_v3.extend_from_slice(mac.as_bytes());
        let huge_sidecar_path = dir.join("huge.wal.parity");
        fs::write(&huge_sidecar_path, &huge_v3).unwrap();
        let mut huge_file = File::open(&huge_sidecar_path).unwrap();
        let parsed = read_and_verify_parity_header(&mut huge_file).unwrap();
        assert_eq!(parsed.wal_len, huge_wal_len);
        assert_eq!(parsed.stripe_groups, huge_groups);
        assert_eq!(parsed.wal_digest, Some(digest));
        assert_eq!(parsed.stripes_offset, V3_HEADER_BYTES);

        let _ = fs::remove_dir_all(&dir);
    }
}
