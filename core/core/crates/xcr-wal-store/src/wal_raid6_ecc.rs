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

//! **Self-Healing `GF(256)` RAID-6 (`P + Q`) WAL Bit-Rot Parity Scrub** (`wal_raid6_ecc`,
//! `docs/LONG_TERM_SUSTAINABILITY.md` #22).
//!
//! Protects multi-decade node storage against silent SSD/NVMe/magnetic cosmic-ray bit flips
//! ("uncorrectable bit error rate" ~`1 in 10^14..10^15` bits):
//! - Divides `credit.wal` into `4 KiB` sectors grouped into stripes of up to `16` data sectors.
//! - Stores each sector's 32-byte `SHA-256` digest plus dual `GF(2^8)` (`0x11D`) Reed-Solomon
//!   `P` (XOR) and `Q` (`2^i`-weighted) `4 KiB` parity blocks in `<wal_path>.parity`.
//! - [`verify_and_heal_wal_file`] verifies every sector's `SHA-256` and **mathematically heals up
//!   to 2 arbitrary corrupted `4 KiB` sectors per 16-sector (`64 KiB`) stripe group** in-place!

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use xcr_crypto::{domain_hash, sha256};

use crate::wal_frame_io::{MAX_WAL_PAYLOAD_LEN, record_checksum_16};
use crate::wal_record::{WAL_MAGIC, WalRecord};

pub const SCRUB_MAGIC: [u8; 8] = *b"XCRSCRB1";
pub const SCRUB_MAGIC_V2: [u8; 8] = *b"XCRSCRB2";
pub const SCRUB_SECTOR_BYTES: usize = 4_096;
pub const SCRUB_STRIPE_SECTORS: usize = 16;

/// Returns `true` if `raw` is a complete, undamaged `XCRWAL01` log whose sequential frames
/// verify from byte 0 to `raw.len()`. Used by `verify_and_heal_wal_file` so a stale `.parity`
/// sidecar from an earlier WAL of the same byte length can never overwrite a valid WAL (`NODE-05`).
fn wal_is_intact_xcrwal(raw: &[u8]) -> bool {
    if raw.len() < WAL_MAGIC.len() || raw[..8] != WAL_MAGIC {
        return false;
    }
    let mut off = WAL_MAGIC.len();
    let mut expected_seq = 1u64;
    while off < raw.len() {
        if raw.len() - off < 29 {
            return false;
        }
        let seq = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        let payload_len = u32::from_le_bytes(raw[off + 8..off + 12].try_into().unwrap()) as usize;
        let tag = raw[off + 12];
        if seq != expected_seq
            || payload_len > MAX_WAL_PAYLOAD_LEN
            || raw.len() - off < 29 + payload_len
        {
            return false;
        }
        let payload = &raw[off + 13..off + 13 + payload_len];
        let checksum = &raw[off + 13 + payload_len..off + 29 + payload_len];
        if checksum != record_checksum_16(seq, tag, payload)
            || WalRecord::decode(tag, payload).is_none()
        {
            return false;
        }
        off += 29 + payload_len;
        expected_seq = expected_seq.saturating_add(1);
    }
    true
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = (b & 1).wrapping_neg();
        p ^= a & mask;
        let hi = a & 0x80;
        a <<= 1;
        let red = (hi >> 7).wrapping_neg();
        a ^= 0x1d & red;
        b >>= 1;
    }
    p
}

#[inline]
fn gf_pow2(exp: usize) -> u8 {
    let mut acc = 1u8;
    for _ in 0..exp {
        acc = gf_mul(acc, 2);
    }
    acc
}

#[inline]
fn gf_inv(mut base: u8) -> u8 {
    debug_assert_ne!(base, 0);
    let mut exp = 254u8;
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

/// Companion `.parity` path for `wal_path`.
pub fn parity_sidecar_path(wal_path: &Path) -> PathBuf {
    let mut os = wal_path.as_os_str().to_os_string();
    os.push(".parity");
    PathBuf::from(os)
}

fn compute_stripe_pq(
    sectors: &[[u8; SCRUB_SECTOR_BYTES]],
) -> ([u8; SCRUB_SECTOR_BYTES], [u8; SCRUB_SECTOR_BYTES]) {
    let mut p = [0u8; SCRUB_SECTOR_BYTES];
    let mut q = [0u8; SCRUB_SECTOR_BYTES];
    for (idx, sec) in sectors.iter().enumerate() {
        let coeff = gf_pow2(idx);
        for b in 0..SCRUB_SECTOR_BYTES {
            p[b] ^= sec[b];
            q[b] ^= gf_mul(coeff, sec[b]);
        }
    }
    (p, q)
}

/// Generates and atomically writes `<wal_path>.parity` covering all bytes of `wal_path`.
pub fn write_wal_parity_sidecar(wal_path: &Path) -> io::Result<()> {
    let raw = fs::read(wal_path)?;
    let total_len = raw.len() as u64;
    let wal_digest = sha256(&raw);
    let total_sectors = raw.len().div_ceil(SCRUB_SECTOR_BYTES);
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
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(raw.len());
            let mut block = [0u8; SCRUB_SECTOR_BYTES];
            block[..end_off - byte_off].copy_from_slice(&raw[byte_off..end_off]);
            out.extend_from_slice(&sha256(&block));
            secs.push(block);
        }
        let (p, q) = compute_stripe_pq(&secs);
        out.extend_from_slice(&sha256(&p));
        out.extend_from_slice(&sha256(&q));
        out.extend_from_slice(&p);
        out.extend_from_slice(&q);
    }

    let tag = domain_hash("XCR.STORAGE.WAL_SCRUB_MAC.V1", &[&out]);
    out.extend_from_slice(tag.as_bytes());

    let sidecar = parity_sidecar_path(wal_path);
    let (mut f, tmp) = xcr_durable_fs::open_unique_sibling_tmp(&sidecar)?;
    if let Err(e) = f.write_all(&out).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = xcr_durable_fs::rename_durably(&tmp, &sidecar) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Scrubs `wal_path` against `<wal_path>.parity` (if present), healing up to 2 silently corrupted
/// `4 KiB` sectors per 16-sector stripe group in-place. Returns the number of healed sectors.
pub fn verify_and_heal_wal_file(wal_path: &Path) -> io::Result<usize> {
    let sidecar = parity_sidecar_path(wal_path);
    let parity_bytes = match fs::read(&sidecar) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let is_v2 = parity_bytes.len() >= 52 + 32 && parity_bytes[..8] == SCRUB_MAGIC_V2;
    let is_v1 = parity_bytes.len() >= 20 + 32 && parity_bytes[..8] == SCRUB_MAGIC;
    if !is_v2 && !is_v1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt WAL parity sidecar header",
        ));
    }
    let body_end = parity_bytes.len() - 32;
    let expected_checksum =
        domain_hash("XCR.STORAGE.WAL_SCRUB_MAC.V1", &[&parity_bytes[..body_end]]);
    if expected_checksum.as_bytes() != &parity_bytes[body_end..] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WAL parity sidecar failed SHA-256 authentication",
        ));
    }

    let raw_len_u64 = u64::from_le_bytes(parity_bytes[8..16].try_into().unwrap());
    let Ok(expected_wal_len) = usize::try_from(raw_len_u64) else {
        return Ok(0);
    };
    let stripe_groups = u32::from_le_bytes(parity_bytes[16..20].try_into().unwrap()) as usize;
    let expected_wal_digest: Option<[u8; 32]> = is_v2.then(|| {
        let mut d = [0u8; 32];
        d.copy_from_slice(&parity_bytes[20..52]);
        d
    });

    let mut wal_raw = fs::read(wal_path)?;
    if wal_raw.len() != expected_wal_len {
        // WAL received newer appended records since last checkpoint parity snapshot; skip stale scrub.
        return Ok(0);
    }

    let expected_groups = wal_raw
        .len()
        .div_ceil(SCRUB_SECTOR_BYTES)
        .div_ceil(SCRUB_STRIPE_SECTORS);
    if stripe_groups != expected_groups {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WAL parity sidecar stripe group count mismatch",
        ));
    }

    if let Some(expected_digest) = expected_wal_digest {
        if sha256(&wal_raw) == expected_digest {
            return Ok(0);
        }
        // `NODE-05`: If `wal_raw` is already a 100% valid, intact WAL with a different digest,
        // the `.parity` sidecar belongs to an older replaced WAL of the same length; never overwrite!
        if wal_is_intact_xcrwal(&wal_raw) {
            return Ok(0);
        }
    } else if wal_is_intact_xcrwal(&wal_raw) {
        return Ok(0);
    }

    let mut pos = if is_v2 { 52usize } else { 20usize };
    let mut healed_total = 0usize;

    for g in 0..stripe_groups {
        if pos >= body_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated parity sidecar",
            ));
        }
        let count = parity_bytes[pos] as usize;
        pos += 1;
        if count == 0 || count > SCRUB_STRIPE_SECTORS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stripe sector count",
            ));
        }
        let needed = count * 32 + 64 + 2 * SCRUB_SECTOR_BYTES;
        if pos + needed > body_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stripe sector count disagrees with WAL length",
            ));
        }
        let mut secs = Vec::with_capacity(count);
        let mut bad_indices = Vec::new();
        for (s, expected_h) in sec_hashes.iter().enumerate() {
            let byte_off = (start_sec + s) * SCRUB_SECTOR_BYTES;
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(wal_raw.len());
            let mut blk = [0u8; SCRUB_SECTOR_BYTES];
            blk[..end_off - byte_off].copy_from_slice(&wal_raw[byte_off..end_off]);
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
            let mut rec = p_blk;
            for (idx, sec) in secs.iter().enumerate() {
                if idx != i {
                    for b in 0..SCRUB_SECTOR_BYTES {
                        rec[b] ^= sec[b];
                    }
                }
            }
            if sha256(&rec) != sec_hashes[i] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RAID-6 P heal failed SHA-256",
                ));
            }
            secs[i] = rec;
            healed_total += 1;
        } else if bad_indices.len() == 1 && q_ok {
            let i = bad_indices[0];
            let inv_gi = gf_inv(gf_pow2(i));
            let mut rec = [0u8; SCRUB_SECTOR_BYTES];
            for b in 0..SCRUB_SECTOR_BYTES {
                let mut q_rem = q_blk[b];
                for (idx, sec) in secs.iter().enumerate() {
                    if idx != i {
                        q_rem ^= gf_mul(gf_pow2(idx), sec[b]);
                    }
                }
                rec[b] = gf_mul(q_rem, inv_gi);
            }
            if sha256(&rec) != sec_hashes[i] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RAID-6 Q heal failed SHA-256",
                ));
            }
            secs[i] = rec;
            healed_total += 1;
        } else if bad_indices.len() == 2 && p_ok && q_ok {
            // Solve 2x2 over GF(256):
            // D_i ^ D_j = S_p
            // g^i * D_i ^ g^j * D_j = S_q  =>  (g^i ^ g^j) * D_i = S_q ^ (g^j * S_p)
            let (i, j) = (bad_indices[0], bad_indices[1]);
            let gi = gf_pow2(i);
            let gj = gf_pow2(j);
            let inv_denom = gf_inv(gi ^ gj);
            let mut rec_i = [0u8; SCRUB_SECTOR_BYTES];
            let mut rec_j = [0u8; SCRUB_SECTOR_BYTES];
            for b in 0..SCRUB_SECTOR_BYTES {
                let mut sp = p_blk[b];
                let mut sq = q_blk[b];
                for (idx, sec) in secs.iter().enumerate() {
                    if idx != i && idx != j {
                        sp ^= sec[b];
                        sq ^= gf_mul(gf_pow2(idx), sec[b]);
                    }
                }
                let di = gf_mul(sq ^ gf_mul(gj, sp), inv_denom);
                let dj = sp ^ di;
                rec_i[b] = di;
                rec_j[b] = dj;
            }
            if sha256(&rec_i) != sec_hashes[i] || sha256(&rec_j) != sec_hashes[j] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RAID-6 dual-sector heal failed SHA-256",
                ));
            }
            secs[i] = rec_i;
            secs[j] = rec_j;
            healed_total += 2;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WAL bit-rot exceeds 2 sectors per 64 KiB stripe group",
            ));
        }

        for &s in &bad_indices {
            let byte_off = (start_sec + s) * SCRUB_SECTOR_BYTES;
            let end_off = (byte_off + SCRUB_SECTOR_BYTES).min(wal_raw.len());
            wal_raw[byte_off..end_off].copy_from_slice(&secs[s][..end_off - byte_off]);
        }
    }

    if healed_total > 0 {
        if let Some(expected_digest) = expected_wal_digest
            && sha256(&wal_raw) != expected_digest
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "healed WAL failed full-file digest check",
            ));
        }
        xcr_durable_fs::replace_file_durably(wal_path, &wal_raw)?;
    }
    Ok(healed_total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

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
}
