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

//! Stealth announcements, memos and the stealth address directory kept on disk.

use super::*;

/// Maximum distinct candidate announcements retained per funded `one_time_address` (`NODE-03`).
pub(super) const MAX_STEALTH_CANDIDATES_PER_UTXO: usize = 4;

/// Extra candidate announcements (`#2..=#4`) per `one_time_address`: `(announcement, encrypted_memo)`.
pub(super) type StealthExtraCandidates = BTreeMap<Address, Vec<(StealthAnnouncement, Vec<u8>)>>;

/// One page of unclaimed stealth outputs, in address order, starting after `after` (or from the
/// first). At most `STEALTH_OUTPUTS_PER_PAGE`, about 80 KB.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn stealth_output_page(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    memos: &BTreeMap<Address, Vec<u8>>,
    after: Option<Address>,
) -> Vec<xcr_p2p::StealthOutputRecordV2> {
    let empty_extra = StealthExtraCandidates::new();
    stealth_output_page_with_candidates(ledger, announcements, &empty_extra, memos, after)
}

/// Paginated unclaimed stealth outputs emitting all `1..=4` distinct candidate announcements per
/// funded `one_time_address` without splitting an address across page boundaries (`NODE-03`).
pub(super) fn stealth_output_page_with_candidates(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    extra_candidates: &StealthExtraCandidates,
    memos: &BTreeMap<Address, Vec<u8>>,
    after: Option<Address>,
) -> Vec<xcr_p2p::StealthOutputRecordV2> {
    use std::ops::Bound;
    let from = after.map_or(Bound::Unbounded, Bound::Excluded);
    let mut out = Vec::with_capacity(xcr_p2p::STEALTH_OUTPUTS_PER_PAGE);
    for (&addr, &amt) in ledger.stealth_utxos.range((from, Bound::Unbounded)) {
        if amt.is_zero() {
            continue;
        }
        let Some((eph, vt, kem_ct)) = announcements.get(&addr) else {
            continue;
        };
        let extras = extra_candidates.get(&addr).map_or(&[][..], Vec::as_slice);
        let needed = 1 + extras.len().min(MAX_STEALTH_CANDIDATES_PER_UTXO - 1);
        if !out.is_empty() && out.len() + needed > xcr_p2p::STEALTH_OUTPUTS_PER_PAGE {
            break;
        }
        let primary_memo = memos.get(&addr).cloned().unwrap_or_default();
        out.push((addr, amt, *eph, *vt, primary_memo, kem_ct.clone()));
        for ((ex_eph, ex_vt, ex_ct), ex_memo) in
            extras.iter().take(MAX_STEALTH_CANDIDATES_PER_UTXO - 1)
        {
            out.push((addr, amt, *ex_eph, *ex_vt, ex_memo.clone(), ex_ct.clone()));
        }
        if out.len() >= xcr_p2p::STEALTH_OUTPUTS_PER_PAGE {
            break;
        }
    }
    out
}

#[allow(dead_code)]
pub(super) fn load_stealth_announcements(
    data_dir: &Path,
) -> BTreeMap<Address, StealthAnnouncement> {
    load_stealth_announcements_with_extras(data_dir).0
}

pub(super) fn load_stealth_announcements_with_extras(
    data_dir: &Path,
) -> (
    BTreeMap<Address, StealthAnnouncement>,
    StealthExtraCandidates,
) {
    let mut map: BTreeMap<Address, StealthAnnouncement> = BTreeMap::new();
    let mut extras: StealthExtraCandidates = BTreeMap::new();
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    let Ok(raw) = fs::read(&path) else {
        return (map, extras);
    };
    let clean_len = (raw.len() / STEALTH_RECORD_BYTES) * STEALTH_RECORD_BYTES;
    if clean_len < raw.len()
        && let Ok(f) = fs::OpenOptions::new().write(true).open(&path)
    {
        let _ = f.set_len(clean_len as u64);
        let _ = f.sync_all();
    }
    for rec in raw[..clean_len].as_chunks::<STEALTH_RECORD_BYTES>().0 {
        let mut addr_bytes = [0u8; 32];
        addr_bytes.copy_from_slice(&rec[..32]);
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&rec[32..64]);
        let vt = rec[64];
        let ct = rec[65..].to_vec();
        if !xcr_ledger_executor::is_valid_stealth_announcement(&eph, &ct) {
            continue;
        }
        let addr = Address::from_bytes(addr_bytes);
        if let Some(first) = map.get(&addr) {
            if first.0 == eph && first.1 == vt && first.2 == ct {
                continue;
            }
            let list = extras.entry(addr).or_default();
            if list.len() < MAX_STEALTH_CANDIDATES_PER_UTXO - 1
                && !list
                    .iter()
                    .any(|((e, v, c), _)| *e == eph && *v == vt && *c == ct)
            {
                list.push(((eph, vt, ct), Vec::new()));
            }
        } else if map.len() < 32_768 {
            map.insert(addr, (eph, vt, ct));
        }
    }
    (map, extras)
}

/// Most published stealth addresses a node keeps (about 125 MB at 1,248 bytes each).
pub(super) const MAX_STEALTH_DIRECTORY: usize = 100_000;
pub(super) const STEALTH_DIRECTORY_FILE: &str = "stealth_directory.bin";

pub(crate) fn load_stealth_directory(data_dir: &Path) -> BTreeMap<Hash32, Vec<u8>> {
    let mut map = BTreeMap::new();
    let path = data_dir.join(STEALTH_DIRECTORY_FILE);
    let Ok(raw) = fs::read(&path) else {
        return map;
    };
    let clean_len = (raw.len() / STEALTH_META_ADDRESS_BYTES) * STEALTH_META_ADDRESS_BYTES;
    if clean_len < raw.len()
        && let Ok(f) = fs::OpenOptions::new().write(true).open(&path)
    {
        let _ = f.set_len(clean_len as u64);
        let _ = f.sync_all();
    }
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
    // H-6: Compact on load if evicted/duplicate records bloated the file past 2x live entries.
    let live_bytes = map.len().saturating_mul(STEALTH_META_ADDRESS_BYTES);
    if clean_len > live_bytes.saturating_mul(2) {
        compact_stealth_directory(data_dir, &map);
    }
    map
}

/// Rewrites `stealth_directory.bin` atomically via `replace_file_durably` with only live entries
/// (`H-6`), reclaiming space left by evictions or duplicate records.
pub(crate) fn compact_stealth_directory(
    data_dir: &Path,
    directory: &BTreeMap<Hash32, Vec<u8>>,
) {
    let mut buf = Vec::with_capacity(directory.len().saturating_mul(STEALTH_META_ADDRESS_BYTES));
    for meta in directory.values() {
        if meta.len() == STEALTH_META_ADDRESS_BYTES {
            buf.extend_from_slice(meta);
        }
    }
    let _ = xcr_durable_fs::replace_file_durably(&data_dir.join(STEALTH_DIRECTORY_FILE), &buf);
}

/// Stores a published stealth address under its id if it parses (with a valid ML-KEM key).
/// Evicts an older entry when [`MAX_STEALTH_DIRECTORY`] is full, omits synchronous per-packet
/// `fdatasync` (`NODE-17`), and compacts via [`xcr_durable_fs::replace_file_durably`] whenever
/// the on-disk file exceeds 2x live entries (`H-6`).
pub(crate) fn accept_stealth_address(
    directory: &mut BTreeMap<Hash32, Vec<u8>>,
    data_dir: &Path,
    meta_bytes: &[u8],
) -> Option<(Hash32, bool)> {
    let mut no_order = VecDeque::new();
    accept_stealth_address_ordered(directory, &mut no_order, data_dir, meta_bytes)
}

pub(crate) fn accept_stealth_address_ordered(
    directory: &mut BTreeMap<Hash32, Vec<u8>>,
    order: &mut VecDeque<Hash32>,
    data_dir: &Path,
    meta_bytes: &[u8],
) -> Option<(Hash32, bool)> {
    StealthMetaAddress::from_bytes(meta_bytes)?;
    let id = stealth_address_id(meta_bytes);
    if directory.contains_key(&id) {
        return Some((id, false));
    }
    while directory.len() >= MAX_STEALTH_DIRECTORY {
        let evict = order
            .pop_front()
            .or_else(|| directory.keys().next().copied());
        let Some(evict_id) = evict else {
            break;
        };
        directory.remove(&evict_id);
    }
    directory.insert(id, meta_bytes.to_vec());
    order.push_back(id);
    let path = data_dir.join(STEALTH_DIRECTORY_FILE);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(meta_bytes);
        if let Ok(meta) = f.metadata() {
            let live_bytes = directory.len().saturating_mul(STEALTH_META_ADDRESS_BYTES);
            if (meta.len() as usize) > live_bytes.saturating_mul(2) {
                drop(f);
                compact_stealth_directory(data_dir, directory);
            }
        }
    }
    Some((id, true))
}

/// Flushes pending writes on `stealth_outputs_v2.bin`, `stealth_memos.bin`, and
/// `stealth_directory.bin` once per batch interval instead of per packet (`NODE-03`, `NODE-17`).
pub(super) fn sync_stealth_files(data_dir: &Path) {
    xcr_ledger_executor::sync_stealth_announcements_file(data_dir);
    for name in [STEALTH_DIRECTORY_FILE, "stealth_memos.bin"] {
        if let Ok(f) = fs::OpenOptions::new().write(true).open(data_dir.join(name)) {
            let _ = f.sync_data();
        }
    }
}

pub(super) fn load_stealth_memos(data_dir: &Path) -> BTreeMap<Address, Vec<u8>> {
    let mut map = BTreeMap::new();
    let path = data_dir.join("stealth_memos.bin");
    let Ok(raw) = fs::read(&path) else {
        return map;
    };
    let mut pos = 0usize;
    while pos + 33 <= raw.len() {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&raw[pos..pos + 32]);
        let len = raw[pos + 32] as usize;
        pos += 33;
        if len > 80 || pos + len > raw.len() {
            break;
        }
        map.insert(Address::from_bytes(addr), raw[pos..pos + len].to_vec());
        pos += len;
    }
    let live_bytes: usize = map.values().map(|v| 33 + v.len()).sum();
    if raw.len() > live_bytes.saturating_mul(2) && !map.is_empty() {
        compact_stealth_memos(data_dir, &map);
    }
    map
}

fn compact_stealth_memos(data_dir: &Path, memos: &BTreeMap<Address, Vec<u8>>) {
    let total: usize = memos.values().map(|v| 33 + v.len()).sum();
    let mut out = Vec::with_capacity(total);
    for (addr, memo) in memos {
        if !memo.is_empty() && memo.len() <= xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES {
            out.extend_from_slice(addr.as_bytes());
            out.push(memo.len() as u8);
            out.extend_from_slice(memo);
        }
    }
    let _ = xcr_durable_fs::replace_file_durably(&data_dir.join("stealth_memos.bin"), &out);
}

/// Appends a single framed stealth memo record (`32 B addr || 1 B len || memo`) without rewriting
/// the entire file synchronously (`H-6`); synced periodically via [`sync_stealth_files`].
pub(super) fn append_stealth_memo(
    data_dir: &Path,
    one_time_address: &Address,
    encrypted_memo: &[u8],
) {
    if encrypted_memo.is_empty()
        || encrypted_memo.len() > xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES
    {
        return;
    }
    let path = data_dir.join("stealth_memos.bin");
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&path) {
        let mut rec = Vec::with_capacity(33 + encrypted_memo.len());
        rec.extend_from_slice(one_time_address.as_bytes());
        rec.push(encrypted_memo.len() as u8);
        rec.extend_from_slice(encrypted_memo);
        let _ = f.write_all(&rec);
    }
}
