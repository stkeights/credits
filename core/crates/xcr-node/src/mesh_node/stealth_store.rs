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
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `stealth_v3_meta.bin` (`XCR.NODE.STEALTH_V3_META.V1`),
//!   `stealth_memos.bin`, and `stealth_directory.bin` binary codecs delegate to
//!   `xcr_state::disk_formats`; this module retains file I/O, compaction triggers, and RPC paging.

use super::*;
pub(super) use xcr_state::disk_formats::{
    MAX_STEALTH_CANDIDATES_PER_UTXO, MAX_STEALTH_DIRECTORY, STEALTH_DIRECTORY_FILE,
    STEALTH_V3_META_FILE, StealthV3MetaMap as StealthV3Meta, stealth_v3_meta_key,
};
use xcr_state::disk_formats::{
    STEALTH_MEMO_HEADER_BYTES, STEALTH_MEMOS_FILE, STEALTH_V3_META_HEADER_BYTES,
    decode_stealth_directory, decode_stealth_memos_bytes, decode_stealth_v3_meta_bytes,
    encode_stealth_directory, encode_stealth_memo_record_into, encode_stealth_memos_map,
    encode_stealth_v3_meta_map, encode_stealth_v3_meta_record_into,
};

/// Extra candidate announcements (`#2..=#4`) per `one_time_address`: `(announcement, encrypted_memo)`.
pub(super) type StealthExtraCandidates = BTreeMap<Address, Vec<(StealthAnnouncement, Vec<u8>)>>;

/// Paginated unclaimed V3 stealth outputs emitting `(one_time_address, amount, ephemeral_pub,
/// view_tag, encrypted_memo, kem_ciphertext, janus_tag, out_ciphertext)` for all `1..=4`
/// candidates per funded `one_time_address`.
pub(super) fn stealth_output_page_v3_with_candidates(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    extra_candidates: &StealthExtraCandidates,
    memos: &BTreeMap<Address, Vec<u8>>,
    v3_meta: &StealthV3Meta,
    after: Option<Address>,
) -> Vec<xcr_p2p::StealthOutputRecordV3> {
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
        let (janus_tag, out_ct) = v3_meta
            .get(&(addr, stealth_v3_meta_key(eph, *vt, kem_ct)))
            .cloned()
            .unwrap_or(([0u8; 16], Vec::new()));
        out.push((
            addr,
            amt,
            *eph,
            *vt,
            primary_memo,
            kem_ct.clone(),
            janus_tag,
            out_ct,
        ));
        for ((ex_eph, ex_vt, ex_ct), ex_memo) in
            extras.iter().take(MAX_STEALTH_CANDIDATES_PER_UTXO - 1)
        {
            let (ex_janus, ex_out_ct) = v3_meta
                .get(&(addr, stealth_v3_meta_key(ex_eph, *ex_vt, ex_ct)))
                .cloned()
                .unwrap_or(([0u8; 16], Vec::new()));
            out.push((
                addr,
                amt,
                *ex_eph,
                *ex_vt,
                ex_memo.clone(),
                ex_ct.clone(),
                ex_janus,
                ex_out_ct,
            ));
        }
        if out.len() >= xcr_p2p::STEALTH_OUTPUTS_PER_PAGE {
            break;
        }
    }
    out
}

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

pub(crate) fn load_stealth_directory(data_dir: &Path) -> BTreeMap<Hash32, Vec<u8>> {
    let path = data_dir.join(STEALTH_DIRECTORY_FILE);
    let Ok(raw) = fs::read(&path) else {
        return BTreeMap::new();
    };
    let (map, clean_len) = decode_stealth_directory(&raw);
    if clean_len < raw.len()
        && let Ok(f) = fs::OpenOptions::new().write(true).open(&path)
    {
        let _ = f.set_len(clean_len as u64);
        let _ = f.sync_all();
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
pub(crate) fn compact_stealth_directory(data_dir: &Path, directory: &BTreeMap<Hash32, Vec<u8>>) {
    let buf = encode_stealth_directory(directory);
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
    if let Err(err) = xcr_ledger_executor::sync_stealth_announcements_file(data_dir) {
        eprintln!("[stealth] failed to sync stealth announcements file: {err}");
    }
    for name in [
        STEALTH_DIRECTORY_FILE,
        STEALTH_MEMOS_FILE,
        STEALTH_V3_META_FILE,
    ] {
        if let Ok(f) = fs::OpenOptions::new().write(true).open(data_dir.join(name)) {
            let _ = f.sync_data();
        }
    }
}

pub(super) fn load_stealth_memos(data_dir: &Path) -> BTreeMap<Address, Vec<u8>> {
    let path = data_dir.join(STEALTH_MEMOS_FILE);
    let Ok(raw) = fs::read(&path) else {
        return BTreeMap::new();
    };
    let map = decode_stealth_memos_bytes(&raw);
    let live_bytes: usize = map
        .values()
        .map(|v| STEALTH_MEMO_HEADER_BYTES + v.len())
        .sum();
    if raw.len() > live_bytes.saturating_mul(2) && !map.is_empty() {
        compact_stealth_memos(data_dir, &map);
    }
    map
}

fn compact_stealth_memos(data_dir: &Path, memos: &BTreeMap<Address, Vec<u8>>) {
    let out = encode_stealth_memos_map(memos);
    let _ = xcr_durable_fs::replace_file_durably(&data_dir.join(STEALTH_MEMOS_FILE), &out);
}

/// Appends a single framed stealth memo record (`32 B addr || 1 B len || memo`) without rewriting
/// the entire file synchronously (`H-6`); synced periodically via [`sync_stealth_files`].
pub(super) fn append_stealth_memo(
    data_dir: &Path,
    one_time_address: &Address,
    encrypted_memo: &[u8],
) {
    let mut rec = Vec::with_capacity(STEALTH_MEMO_HEADER_BYTES + encrypted_memo.len());
    if encode_stealth_memo_record_into(one_time_address, encrypted_memo, &mut rec).is_err() {
        return;
    }
    let path = data_dir.join(STEALTH_MEMOS_FILE);
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&path) {
        let _ = f.write_all(&rec);
    }
}

pub(super) fn load_stealth_v3_meta(data_dir: &Path) -> StealthV3Meta {
    let path = data_dir.join(STEALTH_V3_META_FILE);
    let Ok(raw) = fs::read(&path) else {
        return StealthV3Meta::new();
    };
    let map = decode_stealth_v3_meta_bytes(&raw);
    let live_bytes: usize = map
        .values()
        .map(|(_, ct)| STEALTH_V3_META_HEADER_BYTES + ct.len())
        .sum();
    if raw.len() > live_bytes.saturating_mul(2) && !map.is_empty() {
        compact_stealth_v3_meta(data_dir, &map);
    }
    map
}

fn compact_stealth_v3_meta(data_dir: &Path, meta: &StealthV3Meta) {
    let out = encode_stealth_v3_meta_map(meta);
    let _ = xcr_durable_fs::replace_file_durably(&data_dir.join(STEALTH_V3_META_FILE), &out);
}

pub(super) fn append_stealth_v3_meta(
    data_dir: &Path,
    one_time_address: &Address,
    key: &Hash32,
    janus_tag: &[u8; 16],
    out_ciphertext: &[u8],
) {
    let mut rec = Vec::with_capacity(STEALTH_V3_META_HEADER_BYTES + out_ciphertext.len());
    if encode_stealth_v3_meta_record_into(
        one_time_address,
        key,
        janus_tag,
        out_ciphertext,
        &mut rec,
    )
    .is_err()
    {
        return;
    }
    let path = data_dir.join(STEALTH_V3_META_FILE);
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&path) {
        let _ = f.write_all(&rec);
    }
}
