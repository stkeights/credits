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

//! Persistent, append-only shielded-pool note commitment & 32-level Merkle Mountain Range (MMR)
//! witness index (`CR-16`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Derived local disk index beside `credit.wal` answering `GetPoolWitnesses`
//!   (`tag 247`) in `O(32)` disk lookups and `O(1)` RAM for ANY `era_note_count <= 2^32` (well
//!   beyond the `4,096`-note hot RAM window `MAX_HOT_POOL_NOTE_CIPHERTEXTS`), without altering
//!   consensus rules, WAL record formats, or state roots.
//!
//! Layout per era `e` beside `<wal_path>`:
//! - `<wal_path>.pool_notes.e<e>`: 16-byte header (`XCRPNCM1 || era_le(4) || reserved(4)`) +
//!   packed 32-byte note commitments at byte offset `16 + local_pos * 32`.
//! - `<wal_path>.pool_mmr.e<e>`: 16-byte header (`XCRPMMR1 || era_le(4) || reserved(4)`) +
//!   packed 32-byte complete-subtree MMR nodes in post-order at byte offset `16 + mmr_idx * 32`.
//!   Total nodes for `N` leaves is `mmr_size(N) = 2*N - popcount(N) < 2*N`, updated in amortized
//!   `O(1)` (`<= 32` hashes worst-case) per note append and answering any depth-32 Merkle path in
//!   `<= 32` seeks and `O(1)` RAM.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Depth of one shielded-pool note-tree era (`2^32` notes per era).
pub const POOL_MERKLE_DEPTH: usize = 32;
/// Maximum leaves per shielded-pool era (`2^32`).
pub const POOL_ERA_CAP: u64 = 1u64 << POOL_MERKLE_DEPTH;

const INDEX_HEADER_LEN: u64 = 16;
const NODE_BYTES: u64 = 32;
const POOL_NOTES_MAGIC: [u8; 8] = *b"XCRPNCM1";
const POOL_MMR_MAGIC: [u8; 8] = *b"XCRPMMR1";

/// Encoded `(local_position, leaf_commitment_32, depth_32_siblings)` returned by
/// `build_era_merkle_witnesses` (and `PersistentLedger::pq_pool_merkle_witnesses`).
pub type EraPoolWitness = (u64, [u8; 32], Vec<[u8; 32]>);

/// Exact total number of complete-subtree nodes in an append-only MMR after `leaf_count` leaves:
/// `2 * leaf_count - popcount(leaf_count)`.
#[inline]
#[must_use]
pub const fn mmr_size(leaf_count: u64) -> u64 {
    (leaf_count << 1) - (leaf_count.count_ones() as u64)
}

/// Exact 0-based post-order MMR node index of the complete binary subtree at `(level, node_idx)`
/// covering leaves `[node_idx * 2^level .. (node_idx + 1) * 2^level)`.
#[inline]
#[must_use]
pub const fn mmr_idx(level: usize, node_idx: u64) -> u64 {
    let m = (node_idx + 1) << level;
    let t = m.trailing_zeros() as u64;
    mmr_size(m) - 1 - t + (level as u64)
}

/// Returns the largest `leaf_count <= POOL_ERA_CAP` whose complete MMR fits within `node_count`
/// persisted 32-byte nodes (exact inverse of [`mmr_size`], trimming any mid-append torn tail).
#[must_use]
pub fn leaf_count_from_mmr_nodes(node_count: u64) -> u64 {
    if node_count == 0 {
        return 0;
    }
    let mut lo = 0u64;
    let mut hi = POOL_ERA_CAP;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if mmr_size(mid) <= node_count {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

pub(crate) fn pool_notes_path(wal_path: &Path, era: u32) -> PathBuf {
    let mut os = wal_path.as_os_str().to_os_string();
    os.push(format!(".pool_notes.e{era}"));
    PathBuf::from(os)
}

pub(crate) fn pool_mmr_path(wal_path: &Path, era: u32) -> PathBuf {
    let mut os = wal_path.as_os_str().to_os_string();
    os.push(format!(".pool_mmr.e{era}"));
    PathBuf::from(os)
}

/// Removes all `.pool_notes.e*` and `.pool_mmr.e*` sibling files associated with `wal_path`
/// (called when full-state sync replaces `credit.wal` with an unrelated snapshot, NEVER during
/// in-place WAL checkpoint compaction).
pub(crate) fn purge_all_for_wal(wal_path: &Path) {
    let Some(parent) = wal_path.parent() else {
        return;
    };
    let Some(base) = wal_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let notes_prefix = format!("{base}.pool_notes.e");
    let mmr_prefix = format!("{base}.pool_mmr.e");
    let Ok(rd) = fs::read_dir(parent) else {
        return;
    };
    for ent in rd.flatten() {
        let Ok(name) = ent.file_name().into_string() else {
            continue;
        };
        if name.starts_with(&notes_prefix) || name.starts_with(&mmr_prefix) {
            let _ = fs::remove_file(ent.path());
        }
    }
}

fn open_index_file(path: &Path, create: bool, write: bool) -> io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to open pool index through symlink or non-regular path {}",
                path.display()
            ),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(write).create(create).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if create {
            opts.mode(0o600);
        }
        if let Some(nofollow) = xcr_secrets::owner_only::unix_o_nofollow() {
            opts.custom_flags(nofollow);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000): refuse following symlinks/junctions.
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    if opened.file_type().is_symlink() || !opened.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pool index {} is not a regular file", path.display()),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (opened.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("pool index {} is a Windows reparse point", path.display()),
            ));
        }
    }
    Ok(file)
}

fn encode_header(magic: [u8; 8], era: u32) -> [u8; 16] {
    let mut hdr = [0u8; 16];
    hdr[..8].copy_from_slice(&magic);
    hdr[8..12].copy_from_slice(&era.to_le_bytes());
    hdr
}

fn init_or_validate_header(file: &mut File, magic: [u8; 8], era: u32) -> io::Result<u64> {
    let mut len = file.metadata()?.len();
    if len == 0 {
        let hdr = encode_header(magic, era);
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&hdr)?;
        return Ok(0);
    }
    if len < INDEX_HEADER_LEN {
        // Torn header creation on crash: reset cleanly to empty header.
        let hdr = encode_header(magic, era);
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&hdr)?;
        return Ok(0);
    }
    let mut hdr = [0u8; 16];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut hdr)?;
    if hdr[..8] != magic || u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) != era {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt pool Merkle index header",
        ));
    }
    let body = len - INDEX_HEADER_LEN;
    let rem = body % NODE_BYTES;
    if rem != 0 {
        len -= rem;
        file.set_len(len)?;
    }
    Ok((len - INDEX_HEADER_LEN) / NODE_BYTES)
}

/// Validates a `.pool_mmr.e<era>` header or resets it to a clean empty header (`0` nodes) if
/// corrupt or truncated so the derived MMR index auto-rebuilds cleanly from `.pool_notes.e<era>`
/// (`RB2-H1`).
fn init_or_reset_mmr_header(file: &mut File, era: u32) -> io::Result<u64> {
    let mut len = file.metadata()?.len();
    let header_ok = if len >= INDEX_HEADER_LEN {
        let mut hdr = [0u8; 16];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut hdr)?;
        hdr[..8] == POOL_MMR_MAGIC && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == era
    } else {
        false
    };
    if !header_ok {
        let hdr = encode_header(POOL_MMR_MAGIC, era);
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&hdr)?;
        return Ok(0);
    }
    let body = len - INDEX_HEADER_LEN;
    let rem = body % NODE_BYTES;
    if rem != 0 {
        len -= rem;
        file.set_len(len)?;
    }
    Ok((len - INDEX_HEADER_LEN) / NODE_BYTES)
}

/// Removes any `.pool_notes.e<era>` file whose 16-byte header is corrupt or truncated so WAL
/// replay rebuilds it cleanly rather than aborting startup (`RB2-H1`).
pub(crate) fn remove_corrupt_note_headers_for_wal(wal_path: &Path) -> io::Result<()> {
    let Some(parent) = wal_path.parent() else {
        return Ok(());
    };
    let Some(base) = wal_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    let notes_prefix = format!("{base}.pool_notes.e");
    let rd = match fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut removed_any = false;
    for ent in rd.flatten() {
        let Ok(name) = ent.file_name().into_string() else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(&notes_prefix) else {
            continue;
        };
        let Ok(era) = suffix.parse::<u32>() else {
            continue;
        };
        let path = ent.path();
        let Ok(mut file) = open_index_file(&path, false, false) else {
            continue;
        };
        let len = file.metadata()?.len();
        let valid = if len >= INDEX_HEADER_LEN {
            let mut hdr = [0u8; 16];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut hdr).is_ok()
                && hdr[..8] == POOL_NOTES_MAGIC
                && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == era
        } else {
            false
        };
        drop(file);
        if !valid {
            let _ = fs::remove_file(&path);
            removed_any = true;
        }
    }
    if removed_any {
        let _ = xcr_durable_fs::sync_parent_dir(wal_path);
    }
    Ok(())
}

/// Resets `<wal_path>.pool_mmr.e<era>` to an empty valid header (`0` nodes) so the next
/// `sync_era_mmr` / `build_era_merkle_witnesses` rebuilds it cleanly from `.pool_notes.e<era>`
/// (`RB2-H1`).
pub(crate) fn reset_era_mmr(wal_path: &Path, era: u32) -> io::Result<()> {
    let mmr_path = pool_mmr_path(wal_path, era);
    let mut mmr_file = match open_index_file(&mmr_path, false, true) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let hdr = encode_header(POOL_MMR_MAGIC, era);
    mmr_file.set_len(0)?;
    mmr_file.seek(SeekFrom::Start(0))?;
    mmr_file.write_all(&hdr)?;
    xcr_durable_fs::sync_file_strict(&mmr_file)
}

/// Reconciles all `.pool_notes.e*` and `.pool_mmr.e*` sidecar index files beside `wal_path`
/// against the authoritative replayed [`xcr_state::LedgerState`] immediately after WAL replay
/// (including after torn-tail truncation or `cut_wal_at_damage`, `RB2-H1`):
/// 1. Deletes any stray `.pool_notes.e<e>` / `.pool_mmr.e<e>` files for `e > active_era`.
/// 2. Truncates `.pool_notes.e<active_era>` to exact `active_era_notes` leaves (resetting if
///    header-corrupt, and repairing any leaf in the replayed hot window that disagrees with the
///    WAL).
/// 3. Truncates `.pool_mmr.e<active_era>` to exact `mmr_size(active_era_notes)` nodes (or back to
///    any repaired leaf position), and resets any `.pool_mmr.e<era>` (`era <= active_era`) with a
///    corrupt header or invalid length so it auto-rebuilds cleanly from `.pool_notes.e<era>`.
pub(crate) fn reconcile_for_wal(wal_path: &Path, state: &xcr_state::LedgerState) -> io::Result<()> {
    let Some(parent) = wal_path.parent() else {
        return Ok(());
    };
    let Some(base) = wal_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    let total_notes = state.pq_pool_total_notes;
    let active_era = (total_notes >> POOL_MERKLE_DEPTH) as u32;
    let active_era_notes = total_notes & 0xFFFF_FFFF;

    let notes_prefix = format!("{base}.pool_notes.e");
    let mmr_prefix = format!("{base}.pool_mmr.e");
    let rd = match fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    let mut existing_note_eras: Vec<u32> = Vec::new();
    let mut existing_mmr_eras: Vec<u32> = Vec::new();
    let mut removed_any = false;
    for ent in rd.flatten() {
        let Ok(name) = ent.file_name().into_string() else {
            continue;
        };
        if let Some(suffix) = name.strip_prefix(&notes_prefix)
            && let Ok(era) = suffix.parse::<u32>()
        {
            if era > active_era {
                fs::remove_file(ent.path())?;
                removed_any = true;
            } else {
                existing_note_eras.push(era);
            }
        } else if let Some(suffix) = name.strip_prefix(&mmr_prefix)
            && let Ok(era) = suffix.parse::<u32>()
        {
            if era > active_era {
                fs::remove_file(ent.path())?;
                removed_any = true;
            } else {
                existing_mmr_eras.push(era);
            }
        }
    }

    // Reconcile `.pool_notes.e<active_era>` against `active_era_notes` and the replayed hot window.
    let mut active_mmr_cap_leaves = active_era_notes;
    if existing_note_eras.contains(&active_era) {
        let notes_path = pool_notes_path(wal_path, active_era);
        let mut file = open_index_file(&notes_path, false, true)?;
        let len = file.metadata()?.len();
        let header_ok = if len >= INDEX_HEADER_LEN {
            let mut hdr = [0u8; 16];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut hdr)?;
            hdr[..8] == POOL_NOTES_MAGIC
                && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == active_era
        } else {
            false
        };
        let mut modified = false;
        if !header_ok {
            let hdr = encode_header(POOL_NOTES_MAGIC, active_era);
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&hdr)?;
            active_mmr_cap_leaves = 0;
            modified = true;
        } else {
            let body = len - INDEX_HEADER_LEN;
            let rem = body % NODE_BYTES;
            let mut clean_len = len - rem;
            let max_len = INDEX_HEADER_LEN + active_era_notes * NODE_BYTES;
            if clean_len > max_len {
                clean_len = max_len;
            }
            if clean_len != len {
                file.set_len(clean_len)?;
                modified = true;
            }
            let existing_leaves = (clean_len - INDEX_HEADER_LEN) / NODE_BYTES;
            // Verify overlapping replayed hot-window commitments (`<= 4,096 * 32 = 128 KiB`).
            let era_base = u64::from(active_era) << POOL_MERKLE_DEPTH;
            let win_start = state.pq_pool_notes_window_start;
            let win_end = win_start
                .saturating_add(state.pq_pool_notes.len() as u64)
                .min(total_notes);
            let check_start = win_start.max(era_base);
            let check_end = win_end.min(era_base.saturating_add(existing_leaves));
            if check_start < check_end {
                let count = (check_end - check_start) as usize;
                let start_local = check_start - era_base;
                let mut disk_buf = vec![0u8; count * 32];
                file.seek(SeekFrom::Start(INDEX_HEADER_LEN + start_local * NODE_BYTES))?;
                file.read_exact(&mut disk_buf)?;
                let mut first_bad: Option<usize> = None;
                for idx in 0..count {
                    let rel = ((check_start - win_start) as usize) + idx;
                    if let Some(note) = state.pq_pool_notes.get(rel)
                        && let Some(expected_cm) = note.get(..32)
                        && disk_buf[idx * 32..(idx + 1) * 32] != *expected_cm
                    {
                        first_bad = Some(idx);
                        break;
                    }
                }
                if let Some(bad_idx) = first_bad {
                    let repair_local = start_local + bad_idx as u64;
                    let mut repair_buf = Vec::with_capacity((count - bad_idx) * 32);
                    for idx in bad_idx..count {
                        let rel = ((check_start - win_start) as usize) + idx;
                        if let Some(note) = state.pq_pool_notes.get(rel)
                            && let Some(expected_cm) = note.get(..32)
                        {
                            repair_buf.extend_from_slice(expected_cm);
                        }
                    }
                    file.seek(SeekFrom::Start(
                        INDEX_HEADER_LEN + repair_local * NODE_BYTES,
                    ))?;
                    file.write_all(&repair_buf)?;
                    active_mmr_cap_leaves = active_mmr_cap_leaves.min(repair_local);
                    modified = true;
                }
            }
        }
        if modified {
            xcr_durable_fs::sync_file_strict(&file)?;
        }
    }

    // Reconcile `.pool_mmr.e<active_era>` (truncate to `mmr_size(active_mmr_cap_leaves)`, or
    // reset on corrupt header so it auto-rebuilds cleanly from `.pool_notes.e<active_era>`).
    if existing_mmr_eras.contains(&active_era) {
        let mmr_path = pool_mmr_path(wal_path, active_era);
        let mut mmr_file = open_index_file(&mmr_path, false, true)?;
        let len = mmr_file.metadata()?.len();
        let header_ok = if len >= INDEX_HEADER_LEN {
            let mut hdr = [0u8; 16];
            mmr_file.seek(SeekFrom::Start(0))?;
            mmr_file.read_exact(&mut hdr)?;
            hdr[..8] == POOL_MMR_MAGIC
                && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == active_era
        } else {
            false
        };
        if !header_ok {
            let hdr = encode_header(POOL_MMR_MAGIC, active_era);
            mmr_file.set_len(0)?;
            mmr_file.seek(SeekFrom::Start(0))?;
            mmr_file.write_all(&hdr)?;
            xcr_durable_fs::sync_file_strict(&mmr_file)?;
        } else {
            let raw_nodes = (len - INDEX_HEADER_LEN) / NODE_BYTES;
            let clean_leaves = leaf_count_from_mmr_nodes(raw_nodes).min(active_mmr_cap_leaves);
            let target_len = INDEX_HEADER_LEN + mmr_size(clean_leaves) * NODE_BYTES;
            if len != target_len {
                mmr_file.set_len(target_len)?;
                xcr_durable_fs::sync_file_strict(&mmr_file)?;
            }
        }
    }

    // Reconcile retired eras (`era < active_era`): cap notes at `POOL_ERA_CAP`, snap/reset MMR.
    for era in existing_note_eras {
        if era >= active_era {
            continue;
        }
        let notes_path = pool_notes_path(wal_path, era);
        let mut file = open_index_file(&notes_path, false, true)?;
        let len = file.metadata()?.len();
        let header_ok = if len >= INDEX_HEADER_LEN {
            let mut hdr = [0u8; 16];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut hdr)?;
            hdr[..8] == POOL_NOTES_MAGIC
                && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == era
        } else {
            false
        };
        if !header_ok {
            drop(file);
            fs::remove_file(&notes_path)?;
            removed_any = true;
        } else {
            let body = len - INDEX_HEADER_LEN;
            let rem = body % NODE_BYTES;
            let max_len = INDEX_HEADER_LEN + POOL_ERA_CAP * NODE_BYTES;
            let clean_len = (len - rem).min(max_len);
            if clean_len != len {
                file.set_len(clean_len)?;
                xcr_durable_fs::sync_file_strict(&file)?;
            }
        }
    }
    for era in existing_mmr_eras {
        if era >= active_era {
            continue;
        }
        let mmr_path = pool_mmr_path(wal_path, era);
        let mut mmr_file = open_index_file(&mmr_path, false, true)?;
        let len = mmr_file.metadata()?.len();
        let header_ok = if len >= INDEX_HEADER_LEN {
            let mut hdr = [0u8; 16];
            mmr_file.seek(SeekFrom::Start(0))?;
            mmr_file.read_exact(&mut hdr)?;
            hdr[..8] == POOL_MMR_MAGIC
                && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == era
        } else {
            false
        };
        if !header_ok {
            let hdr = encode_header(POOL_MMR_MAGIC, era);
            mmr_file.set_len(0)?;
            mmr_file.seek(SeekFrom::Start(0))?;
            mmr_file.write_all(&hdr)?;
            xcr_durable_fs::sync_file_strict(&mmr_file)?;
        } else {
            let raw_nodes = (len - INDEX_HEADER_LEN) / NODE_BYTES;
            let clean_leaves = leaf_count_from_mmr_nodes(raw_nodes).min(POOL_ERA_CAP);
            let target_len = INDEX_HEADER_LEN + mmr_size(clean_leaves) * NODE_BYTES;
            if len != target_len {
                mmr_file.set_len(target_len)?;
                xcr_durable_fs::sync_file_strict(&mmr_file)?;
            }
        }
    }

    if removed_any {
        xcr_durable_fs::sync_parent_dir(wal_path)?;
    }
    Ok(())
}

/// Strictly `fsync`s all `.pool_notes.e*` and `.pool_mmr.e*` index files beside `wal_path` (plus
/// the parent directory) via [`xcr_durable_fs::sync_file_strict`] BEFORE WAL checkpoint compaction
/// atomically swaps `credit.wal` and discards historical `UpsertPqPool` frames (`RB2-H1`).
pub(crate) fn sync_all_for_wal_strict(wal_path: &Path) -> io::Result<()> {
    let Some(parent) = wal_path.parent() else {
        return Ok(());
    };
    let Some(base) = wal_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    let notes_prefix = format!("{base}.pool_notes.e");
    let mmr_prefix = format!("{base}.pool_mmr.e");
    let rd = match fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut synced_any = false;
    for ent in rd {
        let ent = ent?;
        let Ok(name) = ent.file_name().into_string() else {
            continue;
        };
        if name.starts_with(&notes_prefix) || name.starts_with(&mmr_prefix) {
            let file = open_index_file(&ent.path(), false, true)?;
            xcr_durable_fs::sync_file_strict(&file)?;
            synced_any = true;
        }
    }
    if synced_any {
        xcr_durable_fs::sync_parent_dir(wal_path)?;
    }
    Ok(())
}

fn read_node_at(file: &mut File, idx: u64) -> io::Result<[u8; 32]> {
    let off = INDEX_HEADER_LEN
        .checked_add(
            idx.checked_mul(NODE_BYTES)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "MMR offset overflow"))?,
        )
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "MMR offset overflow"))?;
    file.seek(SeekFrom::Start(off))?;
    let mut buf = [0u8; 32];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Appends contiguous 32-byte note commitments starting at `start_local_pos` in `era` to
/// `<wal_path>.pool_notes.e<era>`. Idempotent across WAL replay/restart and never introduces gaps.
pub(crate) fn append_note_commitments(
    wal_path: &Path,
    era: u32,
    start_local_pos: u64,
    commitments: &[[u8; 32]],
) -> io::Result<()> {
    if commitments.is_empty() {
        return Ok(());
    }
    let path = pool_notes_path(wal_path, era);
    let mut file = open_index_file(&path, true, true)?;
    let existing = init_or_validate_header(&mut file, POOL_NOTES_MAGIC, era)?;
    if start_local_pos > existing {
        // Cannot append past a missing gap (e.g., post-compaction snapshot sync without full
        // historical commitments): leave index untouched so witness queries fail closed.
        return Ok(());
    }
    let skip = usize::try_from(existing - start_local_pos).unwrap_or(commitments.len());
    if skip >= commitments.len() {
        return Ok(());
    }
    let to_write = &commitments[skip..];
    let mut buf = Vec::with_capacity(to_write.len().saturating_mul(32));
    for cm in to_write {
        buf.extend_from_slice(cm);
    }
    file.seek(SeekFrom::Start(INDEX_HEADER_LEN + existing * NODE_BYTES))?;
    file.write_all(&buf)?;
    Ok(())
}

/// Lazily or eagerly catches `<wal_path>.pool_mmr.e<era>` up to `target_leaf_count` in strictly
/// `O(delta)` amortized time and `O(1)` RAM (`32` peaks in memory), streaming missing leaves from
/// `<wal_path>.pool_notes.e<era>` (falling back to `fallback_cm` for any leaf present in hot RAM
/// or `DiskStateStore`). Returns the resulting complete leaf count indexed in `.pool_mmr.e<era>`.
pub(crate) fn sync_era_mmr<F, M>(
    wal_path: &Path,
    era: u32,
    target_leaf_count: u64,
    mut fallback_cm: F,
    mut merge_pair: M,
) -> io::Result<u64>
where
    F: FnMut(u64) -> io::Result<Option<[u8; 32]>>,
    M: FnMut(&[u8; 32], &[u8; 32]) -> io::Result<[u8; 32]>,
{
    if target_leaf_count == 0 || target_leaf_count > POOL_ERA_CAP {
        return Ok(0);
    }
    let mmr_path = pool_mmr_path(wal_path, era);
    let mut mmr_file = open_index_file(&mmr_path, true, true)?;
    let raw_nodes = init_or_reset_mmr_header(&mut mmr_file, era)?;
    let mut indexed_leaves = leaf_count_from_mmr_nodes(raw_nodes);
    let clean_nodes = mmr_size(indexed_leaves);
    if raw_nodes != clean_nodes {
        mmr_file.set_len(INDEX_HEADER_LEN + clean_nodes * NODE_BYTES)?;
    }
    if indexed_leaves >= target_leaf_count {
        return Ok(indexed_leaves);
    }

    // Open `.pool_notes.e<era>` if it exists so leaves below the hot RAM window stream at O(1) RAM.
    let notes_path = pool_notes_path(wal_path, era);
    let mut notes_handle = match open_index_file(&notes_path, false, false) {
        Ok(mut f) => {
            let count = {
                let len = f.metadata()?.len();
                if len >= INDEX_HEADER_LEN {
                    let mut hdr = [0u8; 16];
                    f.seek(SeekFrom::Start(0))?;
                    f.read_exact(&mut hdr)?;
                    if hdr[..8] == POOL_NOTES_MAGIC
                        && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == era
                    {
                        (len - INDEX_HEADER_LEN) / NODE_BYTES
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "corrupt pool note commitments index header",
                        ));
                    }
                } else {
                    0
                }
            };
            Some((f, count))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    // Load the active MMR peaks (`<= 32` nodes) for `indexed_leaves` so incremental appends need
    // zero disk reads per leaf!
    let mut peaks = [[0u8; 32]; POOL_MERKLE_DEPTH];
    for (d, slot) in peaks.iter_mut().enumerate() {
        if (indexed_leaves >> d) & 1 == 1 {
            let peak_node_idx = (indexed_leaves >> d) - 1;
            *slot = read_node_at(&mut mmr_file, mmr_idx(d, peak_node_idx))?;
        }
    }

    let mut write_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    mmr_file.seek(SeekFrom::Start(INDEX_HEADER_LEN + clean_nodes * NODE_BYTES))?;

    let start_pos = indexed_leaves;
    for pos in start_pos..target_leaf_count {
        let cm_opt = if let Some((ref mut nf, ncount)) = notes_handle
            && pos < ncount
        {
            Some(read_node_at(nf, pos)?)
        } else {
            fallback_cm(pos)?
        };
        let Some(cm) = cm_opt else {
            // Historical commitment before the retained window is not locally available: flush any
            // contiguous prefix indexed so far and stop fail-closed.
            break;
        };

        write_buf.extend_from_slice(&cm);
        let mut cur = cm;
        let mut idx = pos;
        let mut merged_all = true;
        for peak in peaks.iter_mut() {
            if (idx & 1) == 0 {
                *peak = cur;
                merged_all = false;
                break;
            }
            cur = merge_pair(peak, &cur)?;
            write_buf.extend_from_slice(&cur);
            idx >>= 1;
        }
        if merged_all {
            // Exact `2^32`-th leaf completed the full-era root (stored at `mmr_idx(32, 0)`).
            let _ = cur;
        }
        indexed_leaves = pos + 1;
        if write_buf.len() >= 64 * 1024 {
            mmr_file.write_all(&write_buf)?;
            write_buf.clear();
        }
    }

    if !write_buf.is_empty() {
        mmr_file.write_all(&write_buf)?;
    }
    Ok(indexed_leaves)
}

/// Computes exact 32-level Merkle authentication paths for `requested_local_positions` in `era`
/// at tree size `era_note_count` using strictly `O(32)` disk lookups per position and `O(1)` RAM
/// (`CR-16`).
///
/// Returns `Ok(None)` if historical commitments `< era_note_count` are unavailable locally (e.g.,
/// on a pruned post-compaction snapshot-synced node). Otherwise returns
/// `Ok(Some((computed_era_root, witnesses)))`.
pub(crate) fn build_era_merkle_witnesses<F, M>(
    wal_path: &Path,
    era: u32,
    era_note_count: u64,
    requested_local_positions: &[u64],
    empty_roots: &[[u8; 32]; POOL_MERKLE_DEPTH + 1],
    fallback_cm: F,
    mut merge_pair: M,
) -> io::Result<Option<([u8; 32], Vec<EraPoolWitness>)>>
where
    F: FnMut(u64) -> io::Result<Option<[u8; 32]>>,
    M: FnMut(&[u8; 32], &[u8; 32]) -> io::Result<[u8; 32]>,
{
    if era_note_count == 0 || era_note_count > POOL_ERA_CAP {
        return Ok(None);
    }
    let indexed = sync_era_mmr(wal_path, era, era_note_count, fallback_cm, &mut merge_pair)?;
    if indexed < era_note_count {
        return Ok(None);
    }

    let mmr_path = pool_mmr_path(wal_path, era);
    let mut mmr_file = open_index_file(&mmr_path, false, false)?;
    let raw_nodes = {
        let len = mmr_file.metadata()?.len();
        if len < INDEX_HEADER_LEN {
            return Ok(None);
        }
        let mut hdr = [0u8; 16];
        mmr_file.seek(SeekFrom::Start(0))?;
        mmr_file.read_exact(&mut hdr)?;
        if hdr[..8] != POOL_MMR_MAGIC
            || u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) != era
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt pool MMR index header",
            ));
        }
        (len - INDEX_HEADER_LEN) / NODE_BYTES
    };
    if raw_nodes < mmr_size(era_note_count) {
        return Ok(None);
    }

    // Precompute the 32 partial right-spine subtree roots (`partial_right[0..=32]`) in at most
    // 32 disk seeks + 32 hashes (shared across every position in `requested_local_positions`).
    let mut partial_right = [[0u8; 32]; POOL_MERKLE_DEPTH + 1];
    partial_right[0] = empty_roots[0];
    let computed_root = if era_note_count == POOL_ERA_CAP {
        read_node_at(&mut mmr_file, mmr_idx(POOL_MERKLE_DEPTH, 0))?
    } else {
        for k in 0..POOL_MERKLE_DEPTH {
            if (era_note_count >> k) & 1 == 1 {
                let peak_idx = (era_note_count >> k) - 1;
                let peak = read_node_at(&mut mmr_file, mmr_idx(k, peak_idx))?;
                partial_right[k + 1] = merge_pair(&peak, &partial_right[k])?;
            } else {
                partial_right[k + 1] = merge_pair(&partial_right[k], &empty_roots[k])?;
            }
        }
        partial_right[POOL_MERKLE_DEPTH]
    };

    let mut out = Vec::with_capacity(requested_local_positions.len());
    for &local_pos in requested_local_positions {
        if local_pos >= era_note_count {
            continue;
        }
        let leaf_cm = read_node_at(&mut mmr_file, mmr_idx(0, local_pos))?;
        let mut siblings = Vec::with_capacity(POOL_MERKLE_DEPTH);
        for d in 0..POOL_MERKLE_DEPTH {
            let sib = (local_pos >> d) ^ 1;
            let sib_start = sib << d;
            let sib_end = (sib + 1) << d;
            let hash = if sib_end <= era_note_count {
                read_node_at(&mut mmr_file, mmr_idx(d, sib))?
            } else if sib_start >= era_note_count {
                empty_roots[d]
            } else {
                partial_right[d]
            };
            siblings.push(hash);
        }
        out.push((local_pos, leaf_cm, siblings));
    }

    Ok(Some((computed_root, out)))
}
