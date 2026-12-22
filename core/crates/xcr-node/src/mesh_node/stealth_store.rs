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

use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom};

use super::*;
pub(super) use xcr_state::disk_formats::{
    MAX_STEALTH_CANDIDATES_PER_UTXO, MAX_STEALTH_DIRECTORY, STEALTH_DIRECTORY_FILE,
    STEALTH_V3_META_FILE, StealthV3MetaMap as StealthV3Meta, stealth_v3_meta_key,
};
use xcr_state::disk_formats::{
    STEALTH_MEMO_HEADER_BYTES, STEALTH_MEMOS_FILE, STEALTH_V3_META_HEADER_BYTES,
    encode_stealth_directory, encode_stealth_memo_record_into, encode_stealth_v3_meta_record_into,
};

/// Fixed-stride 16-byte compact stealth scan header index (`stealth_headers.idx`, `[S2-CRIT-2]`,
/// `[S5-E3]`). Record `seq` lives at exact byte offset `seq * 16`, matching `stealth_outputs_v2.bin`
/// record `seq` at exact byte offset `seq * STEALTH_RECORD_BYTES` (`1,153`).
pub(super) const STEALTH_HEADERS_INDEX_FILE: &str = "stealth_headers.idx";
/// Fixed byte size of one `stealth_headers.idx` entry (`CompactStealthHeaderWire::ENCODED_LEN`).
const STEALTH_HEADER_INDEX_BYTES: usize = xcr_p2p::rpc::CompactStealthHeaderWire::ENCODED_LEN;
/// Bounded hot in-RAM stealth announcement cache size (`65,536` entries; disk log is unbounded,
/// `[S2-CRIT-2]`).
pub(super) const MAX_HOT_STEALTH_CACHE: usize = 65_536;
/// Hard upper bound on V3 `(one_time_address, candidate_key)` metadata entries kept hot in RAM
/// (`NODE-H3`, `RB1-H4`); evicted live unspent entries remain addressable via `O(1)` disk seek.
pub(super) const MAX_STEALTH_V3_META_ENTRIES: usize =
    MAX_HOT_STEALTH_CACHE * MAX_STEALTH_CANDIDATES_PER_UTXO;
/// Maximum `(one_time_address -> seq)` direct lookup index entries retained in RAM (`512,000`
/// entries ≈ ~20 MiB worst-case), giving `O(1)` disk-seek lookups and zero-I/O `O(1)` negative
/// rejection for unannounced stealth UTXOs (`RB3-HIGH-03`).
const MAX_STEALTH_ADDR_INDEX: usize = 512_000;
/// Maximum `(one_time_address -> byte_offset)` memo disk-offset index entries retained in RAM
/// (`DA-C3 F-06`).
pub(super) const MAX_STEALTH_MEMOS_DISK_INDEX: usize = 512_000;
/// Maximum `((one_time_address, candidate_key) -> byte_offset)` V3 metadata disk-offset index
/// entries retained in RAM (`DA-C3 F-06`).
pub(super) const MAX_STEALTH_V3_META_DISK_INDEX: usize = 512_000;
/// Minimum sidecar file size before periodic online compaction rewrites a bloated stealth sidecar
/// (`DA-C3 F-06`).
pub(super) const STEALTH_ONLINE_COMPACT_MIN_BYTES: u64 = 64 * 1024;
/// Hard cap on disk fallback seeks performed during a single `GetStealthOutputs*` RPC request so
/// an attacker cannot stall the main event loop (`RB3-HIGH-03`).
pub(super) const MAX_STEALTH_DISK_LOOKUPS_PER_RPC: usize = 64;

/// Opens or creates a regular stealth data file without following symlinks or Windows NTFS
/// reparse points (`DA-C1-5`), seeking to the end for appending and returning `(file, end_offset)`.
fn open_append_nofollow(path: &Path) -> io::Result<(fs::File, u64)> {
    let mut f = xcr_durable_fs::open_or_create_rw_nofollow(path)?;
    let offset = f.seek(SeekFrom::End(0))?;
    Ok((f, offset))
}

/// Refuses to target a symbolic link or Windows NTFS reparse point before an atomic replace
/// (`DA-C1-5`).
fn reject_symlink_or_reparse_target(path: &Path) -> io::Result<()> {
    match xcr_durable_fs::is_symlink_or_reparse(path) {
        Ok(true) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to follow stealth symlink or reparse point at {}",
                path.display()
            ),
        )),
        Ok(false) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Extra candidate announcements (`#2..=#4`) per `one_time_address`: `(announcement, encrypted_memo)`.
pub(super) type StealthExtraCandidates = BTreeMap<Address, Vec<(StealthAnnouncement, Vec<u8>)>>;
/// Derives a distinct deterministic PQ view tag for `stealth_headers.idx` (`Item 12`):
/// binds to the PQ ML-KEM ciphertext (and V3 Carrot `janus_tag` when present) so PQ scanning
/// never collapses onto the classical X25519 `view_tag` byte.
pub(super) fn derive_pq_view_tag(kem_ciphertext: &[u8], janus_tag: Option<&[u8; 16]>) -> u8 {
    if let Some(jt) = janus_tag
        && *jt != [0u8; 16]
    {
        return jt[0];
    }
    xcr_crypto::sha3_256(kem_ciphertext)[0]
}

/// Decoded stealth announcement record `(one_time_address, ephemeral_pub, view_tag, kem_ct)`.
pub(super) type StealthAnnouncementRecord = (Address, [u8; 32], u8, Vec<u8>);

#[inline]
fn encode_compact_header(
    h: &xcr_p2p::rpc::CompactStealthHeaderWire,
) -> [u8; STEALTH_HEADER_INDEX_BYTES] {
    let mut buf = [0u8; STEALTH_HEADER_INDEX_BYTES];
    buf[0..8].copy_from_slice(&h.seq.to_le_bytes());
    buf[8] = h.view_tag;
    buf[9] = h.pq_view_tag;
    buf[10..14].copy_from_slice(&h.epoch_hint.to_le_bytes());
    buf[14..16].copy_from_slice(&h.short_digest);
    buf
}

#[inline]
fn decode_compact_header(
    raw: &[u8; STEALTH_HEADER_INDEX_BYTES],
) -> xcr_p2p::rpc::CompactStealthHeaderWire {
    let seq = u64::from_le_bytes(raw[0..8].try_into().unwrap_or([0u8; 8]));
    let view_tag = raw[8];
    let pq_view_tag = raw[9];
    let epoch_hint = u32::from_le_bytes(raw[10..14].try_into().unwrap_or([0u8; 4]));
    let short_digest = [raw[14], raw[15]];
    xcr_p2p::rpc::CompactStealthHeaderWire {
        seq,
        view_tag,
        pq_view_tag,
        epoch_hint,
        short_digest,
    }
}

/// Truncates any partial/torn trailing record on `stealth_outputs_v2.bin` (`[HIGH-3]`), returning
/// the exact number of clean `STEALTH_RECORD_BYTES` records on disk.
pub(super) fn truncate_torn_stealth_outputs_tail(data_dir: &Path) -> io::Result<u64> {
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    let raw_len = match xcr_durable_fs::open_regular_nofollow(&path) {
        Ok(f) => f.metadata()?.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let rec_len = STEALTH_RECORD_BYTES as u64;
    let records = raw_len / rec_len;
    let clean_len = records * rec_len;
    if clean_len < raw_len {
        let f = xcr_durable_fs::open_rw_nofollow(&path)?;
        f.set_len(clean_len)?;
        f.sync_data()?;
    }
    Ok(records)
}

/// Ensures `stealth_headers.idx` is torn-tail-free and synchronized with `stealth_outputs_v2.bin`
/// (`[S2-CRIT-2]`, `[HIGH-3]`), returning the total clean record count (`total_seq`).
pub(super) fn sync_stealth_header_index_with_outputs(
    data_dir: &Path,
    default_epoch_hint: u32,
) -> io::Result<u64> {
    let output_records = truncate_torn_stealth_outputs_tail(data_dir)?;
    let idx_path = data_dir.join(STEALTH_HEADERS_INDEX_FILE);
    let idx_rec_len = STEALTH_HEADER_INDEX_BYTES as u64;
    let mut idx_records = match xcr_durable_fs::open_regular_nofollow(&idx_path) {
        Ok(f) => {
            let raw_len = f.metadata()?.len();
            drop(f);
            let recs = raw_len / idx_rec_len;
            let clean_len = recs * idx_rec_len;
            if clean_len < raw_len {
                let wf = xcr_durable_fs::open_rw_nofollow(&idx_path)?;
                wf.set_len(clean_len)?;
                wf.sync_data()?;
            }
            recs
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };

    if idx_records > output_records {
        let f = xcr_durable_fs::open_rw_nofollow(&idx_path)?;
        f.set_len(output_records * idx_rec_len)?;
        f.sync_data()?;
        return Ok(output_records);
    }
    if idx_records == output_records {
        return Ok(output_records);
    }

    // Stream missing tail from `stealth_outputs_v2.bin` into `stealth_headers.idx` in 256-record
    // chunks (O(1) RAM regardless of whether the file holds 100 or 1,000,000,000 records).
    let mut out_file = xcr_durable_fs::open_regular_nofollow(&data_dir.join(STEALTH_OUTPUTS_FILE))?;
    out_file.seek(SeekFrom::Start(idx_records * STEALTH_RECORD_BYTES as u64))?;
    let (mut idx_file, _) = open_append_nofollow(&idx_path)?;
    const BATCH_RECS: usize = 256;
    let mut read_buf = vec![0u8; BATCH_RECS * STEALTH_RECORD_BYTES];
    let mut idx_buf = Vec::with_capacity(BATCH_RECS * STEALTH_HEADER_INDEX_BYTES);
    while idx_records < output_records {
        let want = ((output_records - idx_records) as usize).min(BATCH_RECS);
        let want_bytes = want * STEALTH_RECORD_BYTES;
        out_file.read_exact(&mut read_buf[..want_bytes])?;
        idx_buf.clear();
        for rec in read_buf[..want_bytes].as_chunks::<STEALTH_RECORD_BYTES>().0 {
            let short_digest = [rec[0], rec[1]];
            let view_tag = rec[64];
            let pq_view_tag = derive_pq_view_tag(&rec[65..], None);
            let hdr = xcr_p2p::rpc::CompactStealthHeaderWire {
                seq: idx_records,
                view_tag,
                pq_view_tag,
                epoch_hint: default_epoch_hint,
                short_digest,
            };
            idx_buf.extend_from_slice(&encode_compact_header(&hdr));
            idx_records += 1;
        }
        idx_file.write_all(&idx_buf)?;
    }
    idx_file.sync_data()?;
    Ok(output_records)
}

/// Disk-indexed stealth announcement log (`stealth_outputs_v2.bin` + 16-byte `stealth_headers.idx`)
/// supporting billions of stealth outputs over 1,000 years with `O(1)` seek, `O(log N)` birthday
/// epoch lookup, `O(1)` indexed address lookup (zero linear disk scans on unannounced UTXOs,
/// `RB3-HIGH-03`), bounded sidecar disk-offset indices (`DA-C3 F-06`), and zero `32,768` blackout
/// cap (`[S2-CRIT-2]`, `[HIGH-3]`, `[S5-E3]`).
#[derive(Clone, Debug)]
pub(super) struct StealthIndexedLog {
    data_dir: PathBuf,
    total_seq: u64,
    /// Bounded `O(1)` `one_time_address -> latest seq` index populated from `stealth_outputs_v2.bin`
    /// on open and updated on every append (`RB3-HIGH-03`).
    addr_index: HashMap<Address, u64>,
    /// FIFO eviction queue bounding `addr_index` at `MAX_STEALTH_ADDR_INDEX`.
    addr_index_order: VecDeque<Address>,
    /// Number of sequential `stealth_outputs_v2.bin` records already absorbed into `addr_index`.
    indexed_up_to_seq: u64,
    /// Bounded first-wins disk byte offset index into `stealth_memos.bin` for live unspent stealth
    /// UTXOs, enabling `O(1)` disk fallback past `MAX_HOT_STEALTH_CACHE` (`RB1-H4`, `DA-C3 F-06`).
    memos_index: BTreeMap<Address, u64>,
    memos_index_order: VecDeque<Address>,
    memos_index_cap: usize,
    memos_bytes_at_last_compact: u64,
    memos_pruned_since_compact: u64,
    /// Bounded first-wins disk byte offset index into `stealth_v3_meta.bin` for live unspent V3
    /// stealth candidates, enforcing `NODE-H3` write-once across FIFO evictions and enabling `O(1)`
    /// disk fallback (`RB1-H4`, `HI-27`, `DA-C3 F-06`).
    v3_meta_index: BTreeMap<(Address, Hash32), u64>,
    v3_meta_index_order: VecDeque<(Address, Hash32)>,
    v3_meta_index_cap: usize,
    v3_meta_bytes_at_last_compact: u64,
    v3_meta_pruned_since_compact: u64,
    #[cfg(test)]
    pub(super) disk_lookup_count: Arc<AtomicUsize>,
}

impl StealthIndexedLog {
    pub(super) fn open(data_dir: &Path, active_epoch: EpochId) -> io::Result<Self> {
        let epoch_hint = active_epoch.0.min(u64::from(u32::MAX)) as u32;
        let total_seq = sync_stealth_header_index_with_outputs(data_dir, epoch_hint)?;
        let memos_len = xcr_durable_fs::open_regular_nofollow(&data_dir.join(STEALTH_MEMOS_FILE))
            .and_then(|f| f.metadata().map(|m| m.len()))
            .unwrap_or(0);
        let v3_len = xcr_durable_fs::open_regular_nofollow(&data_dir.join(STEALTH_V3_META_FILE))
            .and_then(|f| f.metadata().map(|m| m.len()))
            .unwrap_or(0);
        let mut log = Self {
            data_dir: data_dir.to_path_buf(),
            total_seq,
            addr_index: HashMap::new(),
            addr_index_order: VecDeque::new(),
            indexed_up_to_seq: 0,
            memos_index: BTreeMap::new(),
            memos_index_order: VecDeque::new(),
            memos_index_cap: MAX_STEALTH_MEMOS_DISK_INDEX,
            memos_bytes_at_last_compact: memos_len,
            memos_pruned_since_compact: 0,
            v3_meta_index: BTreeMap::new(),
            v3_meta_index_order: VecDeque::new(),
            v3_meta_index_cap: MAX_STEALTH_V3_META_DISK_INDEX,
            v3_meta_bytes_at_last_compact: v3_len,
            v3_meta_pruned_since_compact: 0,
            #[cfg(test)]
            disk_lookup_count: Arc::new(AtomicUsize::new(0)),
        };
        log.index_output_records_from(total_seq.saturating_sub(MAX_STEALTH_ADDR_INDEX as u64))?;
        Ok(log)
    }

    pub(super) fn set_sidecar_disk_indices(
        &mut self,
        memos_index: BTreeMap<Address, u64>,
        v3_meta_index: BTreeMap<(Address, Hash32), u64>,
    ) {
        self.set_memos_disk_index(memos_index);
        self.set_v3_meta_disk_index(v3_meta_index);
    }

    pub(super) fn set_memos_disk_index(&mut self, memos_index: BTreeMap<Address, u64>) {
        self.memos_index.clear();
        self.memos_index_order.clear();
        let mut ordered: Vec<(u64, Address)> =
            memos_index.into_iter().map(|(a, off)| (off, a)).collect();
        ordered.sort_unstable_by_key(|(off, _)| *off);
        for (off, addr) in ordered {
            self.record_memo_offset(addr, off);
        }
    }

    pub(super) fn set_v3_meta_disk_index(
        &mut self,
        v3_meta_index: BTreeMap<(Address, Hash32), u64>,
    ) {
        self.v3_meta_index.clear();
        self.v3_meta_index_order.clear();
        let mut ordered: Vec<(u64, (Address, Hash32))> =
            v3_meta_index.into_iter().map(|(k, off)| (off, k)).collect();
        ordered.sort_unstable_by_key(|(off, _)| *off);
        for (off, key) in ordered {
            self.record_v3_meta_offset(key, off);
        }
    }

    pub(super) fn record_memo_offset(&mut self, addr: Address, offset: u64) {
        // First-wins immutability (`RB1-H4`) with bounded FIFO RAM cap (`DA-C3 F-06`).
        if self.memos_index.contains_key(&addr) {
            return;
        }
        if self.memos_index_order.len()
            > self.memos_index.len().saturating_mul(2).saturating_add(64)
        {
            let live = &self.memos_index;
            self.memos_index_order.retain(|a| live.contains_key(a));
        }
        let cap = self.memos_index_cap.max(1);
        while self.memos_index.len() >= cap {
            let evict = self
                .memos_index_order
                .pop_front()
                .or_else(|| self.memos_index.keys().next().copied());
            let Some(oldest) = evict else {
                break;
            };
            self.memos_index.remove(&oldest);
        }
        self.memos_index.insert(addr, offset);
        self.memos_index_order.push_back(addr);
    }

    pub(super) fn record_v3_meta_offset(&mut self, key: (Address, Hash32), offset: u64) {
        // NODE-H3 first-wins immutability (`RB1-H4`) with bounded FIFO RAM cap (`DA-C3 F-06`).
        if self.v3_meta_index.contains_key(&key) {
            return;
        }
        if self.v3_meta_index_order.len()
            > self
                .v3_meta_index
                .len()
                .saturating_mul(2)
                .saturating_add(64)
        {
            let live = &self.v3_meta_index;
            self.v3_meta_index_order.retain(|k| live.contains_key(k));
        }
        let cap = self.v3_meta_index_cap.max(1);
        while self.v3_meta_index.len() >= cap {
            let evict = self
                .v3_meta_index_order
                .pop_front()
                .or_else(|| self.v3_meta_index.keys().next().copied());
            let Some(oldest) = evict else {
                break;
            };
            self.v3_meta_index.remove(&oldest);
        }
        self.v3_meta_index.insert(key, offset);
        self.v3_meta_index_order.push_back(key);
    }

    pub(super) fn contains_memo_on_disk(&self, addr: &Address) -> bool {
        self.memos_index.contains_key(addr)
    }

    pub(super) fn contains_v3_meta_on_disk(&self, key: &(Address, Hash32)) -> bool {
        self.v3_meta_index.contains_key(key)
    }

    pub(super) fn remove_spent_sidecar_indices(&mut self, addr: &Address) {
        if self.memos_index.remove(addr).is_some() {
            self.memos_pruned_since_compact = self.memos_pruned_since_compact.saturating_add(1);
        }
        let before_v3 = self.v3_meta_index.len();
        self.v3_meta_index.retain(|(a, _), _| a != addr);
        let removed_v3 = before_v3.saturating_sub(self.v3_meta_index.len()) as u64;
        if removed_v3 > 0 {
            self.v3_meta_pruned_since_compact =
                self.v3_meta_pruned_since_compact.saturating_add(removed_v3);
        }
        let live_memos = &self.memos_index;
        self.memos_index_order
            .retain(|a| live_memos.contains_key(a));
        let live_v3 = &self.v3_meta_index;
        self.v3_meta_index_order.retain(|k| live_v3.contains_key(k));
    }

    pub(super) fn retain_live_sidecar_indices(
        &mut self,
        mut is_live: impl FnMut(&Address) -> bool,
    ) {
        let before_memos = self.memos_index.len();
        let before_v3 = self.v3_meta_index.len();
        self.memos_index.retain(|addr, _| is_live(addr));
        self.v3_meta_index.retain(|(addr, _), _| is_live(addr));
        let removed_memos = before_memos.saturating_sub(self.memos_index.len()) as u64;
        let removed_v3 = before_v3.saturating_sub(self.v3_meta_index.len()) as u64;
        self.memos_pruned_since_compact = self
            .memos_pruned_since_compact
            .saturating_add(removed_memos);
        self.v3_meta_pruned_since_compact =
            self.v3_meta_pruned_since_compact.saturating_add(removed_v3);
        let live_memos = &self.memos_index;
        self.memos_index_order
            .retain(|a| live_memos.contains_key(a));
        let live_v3 = &self.v3_meta_index;
        self.v3_meta_index_order.retain(|k| live_v3.contains_key(k));
    }

    /// Online streaming compaction for `stealth_memos.bin` and `stealth_v3_meta.bin` (`DA-C3 F-06`):
    /// rewrites either sidecar directly from disk when its size exceeds `min_file_bytes` and either
    /// doubled since last compaction or experienced significant spent-entry churn, preserving ALL
    /// live first-wins records (both hot and evicted-beyond-hot) and refreshing disk indices.
    pub(super) fn maybe_compact_sidecars_online(
        &mut self,
        min_file_bytes: u64,
        mut is_live: impl FnMut(&Address) -> bool,
    ) {
        let memos_path = self.data_dir.join(STEALTH_MEMOS_FILE);
        if let Ok(memos_len) = xcr_durable_fs::open_regular_nofollow(&memos_path)
            .and_then(|f| f.metadata().map(|m| m.len()))
        {
            let growth_trigger = memos_len >= min_file_bytes
                && memos_len > self.memos_bytes_at_last_compact.saturating_mul(2);
            let churn_trigger = memos_len >= min_file_bytes
                && self.memos_pruned_since_compact > 0
                && self.memos_pruned_since_compact >= (self.memos_index.len() as u64).max(1);
            if (growth_trigger || churn_trigger)
                && let Ok((refreshed, new_bytes)) = compact_stealth_memos_streaming(
                    &self.data_dir,
                    self.memos_index_cap,
                    &mut is_live,
                )
            {
                self.set_memos_disk_index(refreshed);
                self.memos_bytes_at_last_compact = new_bytes;
                self.memos_pruned_since_compact = 0;
            }
        }

        let v3_path = self.data_dir.join(STEALTH_V3_META_FILE);
        if let Ok(v3_len) = xcr_durable_fs::open_regular_nofollow(&v3_path)
            .and_then(|f| f.metadata().map(|m| m.len()))
        {
            let growth_trigger = v3_len >= min_file_bytes
                && v3_len > self.v3_meta_bytes_at_last_compact.saturating_mul(2);
            let churn_trigger = v3_len >= min_file_bytes
                && self.v3_meta_pruned_since_compact > 0
                && self.v3_meta_pruned_since_compact >= (self.v3_meta_index.len() as u64).max(1);
            if (growth_trigger || churn_trigger)
                && let Ok((refreshed, new_bytes)) = compact_stealth_v3_meta_streaming(
                    &self.data_dir,
                    self.v3_meta_index_cap,
                    &mut is_live,
                )
            {
                self.set_v3_meta_disk_index(refreshed);
                self.v3_meta_bytes_at_last_compact = new_bytes;
                self.v3_meta_pruned_since_compact = 0;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn memos_disk_index_len(&self) -> usize {
        self.memos_index.len()
    }

    #[cfg(test)]
    pub(super) fn v3_meta_disk_index_len(&self) -> usize {
        self.v3_meta_index.len()
    }

    #[cfg(test)]
    pub(super) fn set_sidecar_disk_index_caps_for_test(&mut self, memos_cap: usize, v3_cap: usize) {
        self.memos_index_cap = memos_cap.max(1);
        self.v3_meta_index_cap = v3_cap.max(1);
        while self.memos_index.len() > self.memos_index_cap {
            let evict = self
                .memos_index_order
                .pop_front()
                .or_else(|| self.memos_index.keys().next().copied());
            let Some(oldest) = evict else {
                break;
            };
            self.memos_index.remove(&oldest);
        }
        while self.v3_meta_index.len() > self.v3_meta_index_cap {
            let evict = self
                .v3_meta_index_order
                .pop_front()
                .or_else(|| self.v3_meta_index.keys().next().copied());
            let Some(oldest) = evict else {
                break;
            };
            self.v3_meta_index.remove(&oldest);
        }
    }

    /// `O(1)` indexed disk fallback lookup for a live unspent stealth memo evicted from RAM (`RB1-H4`).
    pub(super) fn lookup_memo_on_disk(&self, addr: &Address) -> Option<Vec<u8>> {
        let &offset = self.memos_index.get(addr)?;
        read_stealth_memo_at_offset(&self.data_dir, offset, addr)
    }

    /// `O(1)` indexed disk fallback lookup for a live unspent V3 `(janus_tag, out_ciphertext)`
    /// entry evicted from hot RAM (`RB1-H4`, `HI-27`). Performs ZERO disk I/O on index miss.
    pub(super) fn lookup_v3_meta_on_disk(
        &self,
        key: &(Address, Hash32),
    ) -> Option<([u8; 16], Vec<u8>)> {
        let &offset = self.v3_meta_index.get(key)?;
        read_stealth_v3_meta_at_offset(&self.data_dir, offset, key)
    }

    fn insert_addr_index(&mut self, addr: Address, seq: u64) {
        if let Some(existing) = self.addr_index.get_mut(&addr) {
            *existing = seq;
            return;
        }
        while self.addr_index.len() >= MAX_STEALTH_ADDR_INDEX {
            let Some(oldest) = self.addr_index_order.pop_front() else {
                break;
            };
            self.addr_index.remove(&oldest);
        }
        self.addr_index.insert(addr, seq);
        self.addr_index_order.push_back(addr);
    }

    /// Streams `[start_seq..self.total_seq)` from `stealth_outputs_v2.bin` into `self.addr_index`
    /// in bounded 256-record chunks (`O(1)` scratch RAM).
    fn index_output_records_from(&mut self, start_seq: u64) -> io::Result<()> {
        if start_seq >= self.total_seq {
            self.indexed_up_to_seq = self.total_seq;
            return Ok(());
        }
        let path = self.data_dir.join(STEALTH_OUTPUTS_FILE);
        let mut f = match xcr_durable_fs::open_regular_nofollow(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.indexed_up_to_seq = self.total_seq;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        f.seek(SeekFrom::Start(start_seq * STEALTH_RECORD_BYTES as u64))?;
        const BATCH_RECS: usize = 256;
        let mut buf = vec![0u8; BATCH_RECS * STEALTH_RECORD_BYTES];
        let mut seq = start_seq;
        while seq < self.total_seq {
            let want = ((self.total_seq - seq) as usize).min(BATCH_RECS);
            let want_bytes = want * STEALTH_RECORD_BYTES;
            if f.read_exact(&mut buf[..want_bytes]).is_err() {
                break;
            }
            for rec in buf[..want_bytes].as_chunks::<STEALTH_RECORD_BYTES>().0 {
                let mut addr_bytes = [0u8; 32];
                addr_bytes.copy_from_slice(&rec[..32]);
                self.insert_addr_index(Address::from_bytes(addr_bytes), seq);
                seq += 1;
            }
        }
        self.indexed_up_to_seq = seq;
        Ok(())
    }

    /// Indexes any out-of-band appends written directly to `stealth_outputs_v2.bin` (e.g., estate
    /// or legacy distributions persisted via `xcr_ledger_executor::append_stealth_announcements_batch_nosync`).
    pub(super) fn sync_out_of_band_appends(&mut self, active_epoch: EpochId) -> io::Result<()> {
        let epoch_hint = active_epoch.0.min(u64::from(u32::MAX)) as u32;
        self.total_seq = sync_stealth_header_index_with_outputs(&self.data_dir, epoch_hint)?;
        if self.indexed_up_to_seq < self.total_seq {
            let from = self
                .indexed_up_to_seq
                .max(self.total_seq.saturating_sub(MAX_STEALTH_ADDR_INDEX as u64));
            self.index_output_records_from(from)?;
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub(super) fn total_seq(&self) -> u64 {
        self.total_seq
    }

    /// Appends one validated stealth announcement to `stealth_outputs_v2.bin` and its 16-byte
    /// compact scan header to `stealth_headers.idx`, returning its monotonic sequence number `seq`.
    pub(super) fn append_record(
        &mut self,
        one_time_address: &Address,
        ephemeral_pub: &[u8; 32],
        view_tag: u8,
        kem_ciphertext: &[u8],
        pq_view_tag: u8,
        epoch_hint: u32,
    ) -> io::Result<u64> {
        // Catch up any out-of-band appends (e.g., estate splits writing directly via
        // `xcr_ledger_executor::append_stealth_announcement`) so seq numbers and `addr_index`
        // stay strictly aligned.
        self.total_seq = sync_stealth_header_index_with_outputs(&self.data_dir, epoch_hint)?;
        if self.indexed_up_to_seq < self.total_seq {
            let from = self
                .indexed_up_to_seq
                .max(self.total_seq.saturating_sub(MAX_STEALTH_ADDR_INDEX as u64));
            let _ = self.index_output_records_from(from);
        }
        xcr_ledger_executor::append_stealth_announcement_nosync(
            &self.data_dir,
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        )?;
        let seq = self.total_seq;
        let hdr = xcr_p2p::rpc::CompactStealthHeaderWire {
            seq,
            view_tag,
            pq_view_tag,
            epoch_hint,
            short_digest: [one_time_address.0[0], one_time_address.0[1]],
        };
        let idx_path = self.data_dir.join(STEALTH_HEADERS_INDEX_FILE);
        let (mut idx_file, _) = open_append_nofollow(&idx_path)?;
        idx_file.write_all(&encode_compact_header(&hdr))?;
        self.total_seq = seq.saturating_add(1);
        self.insert_addr_index(*one_time_address, seq);
        self.indexed_up_to_seq = self.total_seq;
        Ok(seq)
    }

    /// Reads a page of compact 16-byte stealth headers directly from `stealth_headers.idx`
    /// (`GetStealthHeadersSince`, tag 248 -> 151, `[S5-E3]`).
    pub(super) fn headers_since(
        &mut self,
        since_seq: u64,
        limit: u32,
        birthday_epoch: Option<u64>,
        active_epoch: EpochId,
    ) -> io::Result<(Vec<xcr_p2p::rpc::CompactStealthHeaderWire>, u64, u64, bool)> {
        let epoch_hint = active_epoch.0.min(u64::from(u32::MAX)) as u32;
        self.total_seq = sync_stealth_header_index_with_outputs(&self.data_dir, epoch_hint)?;
        let total = self.total_seq;
        let cap = (limit as usize).clamp(1, xcr_p2p::rpc::MAX_STEALTH_HEADERS_PER_PAGE);
        if total == 0 || since_seq >= total {
            return Ok((Vec::new(), total, total, false));
        }

        let mut f =
            xcr_durable_fs::open_regular_nofollow(&self.data_dir.join(STEALTH_HEADERS_INDEX_FILE))?;
        let mut start_seq = since_seq;
        if let Some(b_epoch) = birthday_epoch
            && start_seq == 0
        {
            let target = b_epoch.min(u64::from(u32::MAX)) as u32;
            let mut lo = 0u64;
            let mut hi = total;
            let mut raw = [0u8; STEALTH_HEADER_INDEX_BYTES];
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                f.seek(SeekFrom::Start(mid * STEALTH_HEADER_INDEX_BYTES as u64))?;
                f.read_exact(&mut raw)?;
                let hdr = decode_compact_header(&raw);
                if hdr.epoch_hint < target {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            start_seq = lo;
        }
        if start_seq >= total {
            return Ok((Vec::new(), total, total, false));
        }

        let take = ((total - start_seq) as usize).min(cap);
        let mut buf = vec![0u8; take * STEALTH_HEADER_INDEX_BYTES];
        f.seek(SeekFrom::Start(
            start_seq * STEALTH_HEADER_INDEX_BYTES as u64,
        ))?;
        f.read_exact(&mut buf)?;
        let mut headers = Vec::with_capacity(take);
        for chunk in buf.as_chunks::<STEALTH_HEADER_INDEX_BYTES>().0 {
            headers.push(decode_compact_header(chunk));
        }
        let next_seq = start_seq.saturating_add(take as u64);
        let has_more = next_seq < total;
        Ok((headers, next_seq, total, has_more))
    }

    /// Decoded stealth announcement tuple `(one_time_address, ephemeral_pub, view_tag, kem_ct)`.
    pub(super) fn read_announcement_by_seq(
        &self,
        seq: u64,
    ) -> io::Result<Option<StealthAnnouncementRecord>> {
        let path = self.data_dir.join(STEALTH_OUTPUTS_FILE);
        let mut f = match xcr_durable_fs::open_regular_nofollow(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let len = f.metadata()?.len();
        let Some(offset) = seq.checked_mul(STEALTH_RECORD_BYTES as u64) else {
            return Ok(None);
        };
        if offset.saturating_add(STEALTH_RECORD_BYTES as u64) > len {
            return Ok(None);
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut rec = [0u8; STEALTH_RECORD_BYTES];
        f.read_exact(&mut rec)?;
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&rec[..32]);
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&rec[32..64]);
        let view_tag = rec[64];
        let kem_ct = rec[65..].to_vec();
        if !xcr_ledger_executor::is_valid_stealth_announcement(&eph, &kem_ct) {
            return Ok(None);
        }
        Ok(Some((Address::from_bytes(addr), eph, view_tag, kem_ct)))
    }

    /// `O(1)` indexed disk fallback lookup for a live unspent `target` stealth UTXO whose
    /// announcement was evicted from the bounded `MAX_HOT_STEALTH_CACHE` (`65,536`) RAM cache
    /// (`Item 12`, `RB3-HIGH-03`).
    ///
    /// Performs **ZERO** disk I/O for unannounced UTXOs (`addr_index` miss returns `None` in
    /// `O(1)` RAM) and at most **ONE** direct `O(1)` seek into `stealth_outputs_v2.bin` on hit,
    /// completely eliminating linear `stealth_headers.idx` scans on the main event loop.
    pub(super) fn lookup_announcement_on_disk(
        &self,
        target: &Address,
    ) -> Option<StealthAnnouncement> {
        let &seq = self.addr_index.get(target)?;
        #[cfg(test)]
        self.disk_lookup_count.fetch_add(1, Ordering::Relaxed);
        if let Ok(Some((addr, eph, vt, ct))) = self.read_announcement_by_seq(seq)
            && addr == *target
        {
            return Some((eph, vt, ct));
        }
        None
    }
}

/// Paginated unclaimed V3 stealth outputs emitting `(one_time_address, amount, ephemeral_pub,
/// view_tag, encrypted_memo, kem_ciphertext, janus_tag, out_ciphertext)` for all `1..=4`
/// candidates per funded `one_time_address`, falling back to `O(1)`-indexed `stealth_log` on disk
/// (capped at [`MAX_STEALTH_DISK_LOOKUPS_PER_RPC`] per request, `RB3-HIGH-03`) whenever an
/// unspent UTXO was evicted beyond `MAX_HOT_STEALTH_CACHE` (`Item 12`).
pub(super) fn stealth_output_page_v3_with_candidates_and_disk(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    extra_candidates: &StealthExtraCandidates,
    memos: &BTreeMap<Address, Vec<u8>>,
    v3_meta: &StealthV3Meta,
    stealth_log: Option<&StealthIndexedLog>,
    after: Option<Address>,
) -> Vec<xcr_p2p::StealthOutputRecordV3> {
    use std::ops::Bound;
    let from = after.map_or(Bound::Unbounded, Bound::Excluded);
    let mut out = Vec::with_capacity(xcr_p2p::STEALTH_OUTPUTS_PER_PAGE);
    let mut disk_lookups = 0usize;
    for (&addr, &amt) in ledger.stealth_utxos.range((from, Bound::Unbounded)) {
        if amt.is_zero() {
            continue;
        }
        let disk_fallback;
        let (eph, vt, kem_ct) = if let Some((e, v, ct)) = announcements.get(&addr) {
            (*e, *v, ct.as_slice())
        } else if disk_lookups < MAX_STEALTH_DISK_LOOKUPS_PER_RPC
            && let Some(found) = stealth_log.and_then(|log| log.lookup_announcement_on_disk(&addr))
        {
            disk_lookups += 1;
            disk_fallback = found;
            (disk_fallback.0, disk_fallback.1, disk_fallback.2.as_slice())
        } else {
            continue;
        };
        let extras = extra_candidates.get(&addr).map_or(&[][..], Vec::as_slice);
        let needed = 1 + extras.len().min(MAX_STEALTH_CANDIDATES_PER_UTXO - 1);
        if !out.is_empty() && out.len() + needed > xcr_p2p::STEALTH_OUTPUTS_PER_PAGE {
            break;
        }
        let primary_memo = if let Some(m) = memos.get(&addr) {
            m.clone()
        } else if disk_lookups < MAX_STEALTH_DISK_LOOKUPS_PER_RPC
            && let Some(m) = stealth_log.and_then(|log| log.lookup_memo_on_disk(&addr))
        {
            disk_lookups += 1;
            m
        } else {
            Vec::new()
        };
        let primary_v3_key = (addr, stealth_v3_meta_key(&eph, vt, kem_ct));
        let (janus_tag, out_ct) = if let Some(hit) = v3_meta.get(&primary_v3_key) {
            hit.clone()
        } else if disk_lookups < MAX_STEALTH_DISK_LOOKUPS_PER_RPC
            && let Some(hit) =
                stealth_log.and_then(|log| log.lookup_v3_meta_on_disk(&primary_v3_key))
        {
            disk_lookups += 1;
            hit
        } else {
            ([0u8; 16], Vec::new())
        };
        out.push((
            addr,
            amt,
            eph,
            vt,
            primary_memo,
            kem_ct.to_vec(),
            janus_tag,
            out_ct,
        ));
        for ((ex_eph, ex_vt, ex_ct), ex_memo) in
            extras.iter().take(MAX_STEALTH_CANDIDATES_PER_UTXO - 1)
        {
            let ex_v3_key = (addr, stealth_v3_meta_key(ex_eph, *ex_vt, ex_ct));
            let (ex_janus, ex_out_ct) = if let Some(hit) = v3_meta.get(&ex_v3_key) {
                hit.clone()
            } else if disk_lookups < MAX_STEALTH_DISK_LOOKUPS_PER_RPC
                && let Some(hit) =
                    stealth_log.and_then(|log| log.lookup_v3_meta_on_disk(&ex_v3_key))
            {
                disk_lookups += 1;
                hit
            } else {
                ([0u8; 16], Vec::new())
            };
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

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn stealth_output_page_v3_with_candidates(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    extra_candidates: &StealthExtraCandidates,
    memos: &BTreeMap<Address, Vec<u8>>,
    v3_meta: &StealthV3Meta,
    after: Option<Address>,
) -> Vec<xcr_p2p::StealthOutputRecordV3> {
    stealth_output_page_v3_with_candidates_and_disk(
        ledger,
        announcements,
        extra_candidates,
        memos,
        v3_meta,
        None,
        after,
    )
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
/// funded `one_time_address`, falling back to `stealth_log` on disk past `MAX_HOT_STEALTH_CACHE`
/// (`NODE-03`, `Item 12`).
pub(super) fn stealth_output_page_with_candidates_and_disk(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    extra_candidates: &StealthExtraCandidates,
    memos: &BTreeMap<Address, Vec<u8>>,
    stealth_log: Option<&StealthIndexedLog>,
    after: Option<Address>,
) -> Vec<xcr_p2p::StealthOutputRecordV2> {
    use std::ops::Bound;
    let from = after.map_or(Bound::Unbounded, Bound::Excluded);
    let mut out = Vec::with_capacity(xcr_p2p::STEALTH_OUTPUTS_PER_PAGE);
    let mut disk_lookups = 0usize;
    for (&addr, &amt) in ledger.stealth_utxos.range((from, Bound::Unbounded)) {
        if amt.is_zero() {
            continue;
        }
        let disk_fallback;
        let (eph, vt, kem_ct) = if let Some((e, v, ct)) = announcements.get(&addr) {
            (*e, *v, ct.as_slice())
        } else if disk_lookups < MAX_STEALTH_DISK_LOOKUPS_PER_RPC
            && let Some(found) = stealth_log.and_then(|log| log.lookup_announcement_on_disk(&addr))
        {
            disk_lookups += 1;
            disk_fallback = found;
            (disk_fallback.0, disk_fallback.1, disk_fallback.2.as_slice())
        } else {
            continue;
        };
        let extras = extra_candidates.get(&addr).map_or(&[][..], Vec::as_slice);
        let needed = 1 + extras.len().min(MAX_STEALTH_CANDIDATES_PER_UTXO - 1);
        if !out.is_empty() && out.len() + needed > xcr_p2p::STEALTH_OUTPUTS_PER_PAGE {
            break;
        }
        let primary_memo = if let Some(m) = memos.get(&addr) {
            m.clone()
        } else if disk_lookups < MAX_STEALTH_DISK_LOOKUPS_PER_RPC
            && let Some(m) = stealth_log.and_then(|log| log.lookup_memo_on_disk(&addr))
        {
            disk_lookups += 1;
            m
        } else {
            Vec::new()
        };
        out.push((addr, amt, eph, vt, primary_memo, kem_ct.to_vec()));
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

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn stealth_output_page_with_candidates(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    extra_candidates: &StealthExtraCandidates,
    memos: &BTreeMap<Address, Vec<u8>>,
    after: Option<Address>,
) -> Vec<xcr_p2p::StealthOutputRecordV2> {
    stealth_output_page_with_candidates_and_disk(
        ledger,
        announcements,
        extra_candidates,
        memos,
        None,
        after,
    )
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
    load_stealth_announcements_hot_filtered(data_dir, |_| true)
}

/// Loads up to [`MAX_HOT_STEALTH_CACHE`] (`65,536`) **newest** matching stealth announcements from
/// `stealth_outputs_v2.bin` by scanning backwards in bounded chunks so restarts NEVER wipe recent
/// live outputs by filling RAM with the oldest 32,768 spent entries (`[S2-CRIT-2]`).
pub(super) fn load_stealth_announcements_hot_filtered(
    data_dir: &Path,
    mut keep_addr: impl FnMut(&Address) -> bool,
) -> (
    BTreeMap<Address, StealthAnnouncement>,
    StealthExtraCandidates,
) {
    let mut map: BTreeMap<Address, StealthAnnouncement> = BTreeMap::new();
    let mut extras: StealthExtraCandidates = BTreeMap::new();
    let Ok(records) = truncate_torn_stealth_outputs_tail(data_dir) else {
        return (map, extras);
    };
    if records == 0 {
        return (map, extras);
    }
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    let Ok(mut f) = xcr_durable_fs::open_regular_nofollow(&path) else {
        return (map, extras);
    };
    const CHUNK_RECS: usize = 256;
    let mut buf = vec![0u8; CHUNK_RECS * STEALTH_RECORD_BYTES];
    let mut remaining = records;
    while remaining > 0 {
        let take = (remaining as usize).min(CHUNK_RECS);
        let start_rec = remaining - take as u64;
        let bytes = take * STEALTH_RECORD_BYTES;
        if f.seek(SeekFrom::Start(start_rec * STEALTH_RECORD_BYTES as u64))
            .is_err()
            || f.read_exact(&mut buf[..bytes]).is_err()
        {
            break;
        }
        // Scan newest-to-oldest within each chunk so the hot cache always retains the freshest
        // live outputs even across billions of historical outputs.
        for rec in buf[..bytes]
            .as_chunks::<STEALTH_RECORD_BYTES>()
            .0
            .iter()
            .rev()
        {
            let mut addr_bytes = [0u8; 32];
            addr_bytes.copy_from_slice(&rec[..32]);
            let addr = Address::from_bytes(addr_bytes);
            if !keep_addr(&addr) {
                continue;
            }
            let mut eph = [0u8; 32];
            eph.copy_from_slice(&rec[32..64]);
            let vt = rec[64];
            let ct = rec[65..].to_vec();
            if !xcr_ledger_executor::is_valid_stealth_announcement(&eph, &ct) {
                continue;
            }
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
            } else if map.len() < MAX_HOT_STEALTH_CACHE {
                map.insert(addr, (eph, vt, ct));
            }
        }
        remaining = start_rec;
        if map.len() >= MAX_HOT_STEALTH_CACHE {
            break;
        }
    }
    (map, extras)
}

/// Streams `stealth_directory.bin` in fixed `STEALTH_META_ADDRESS_BYTES` chunks via `BufReader`
/// without loading the entire file into RAM (`DA-C3 F-06`), rejecting symlinks/NTFS reparse
/// points (`DA-C1-5`), truncating any torn tail, and compacting if bloated past 2x live entries.
pub(crate) fn load_stealth_directory(data_dir: &Path) -> BTreeMap<Hash32, Vec<u8>> {
    let path = data_dir.join(STEALTH_DIRECTORY_FILE);
    let Ok(file) = xcr_durable_fs::open_regular_nofollow(&path) else {
        return BTreeMap::new();
    };
    let file_len = file.metadata().map_or(0, |m| m.len());
    let rec_len = STEALTH_META_ADDRESS_BYTES as u64;
    let clean_records = file_len / rec_len;
    let clean_len = clean_records.saturating_mul(rec_len);
    let mut reader = BufReader::new(file);
    let mut map: BTreeMap<Hash32, Vec<u8>> = BTreeMap::new();
    let mut rec = [0u8; STEALTH_META_ADDRESS_BYTES];
    let mut read_clean = 0u64;
    for _ in 0..clean_records {
        if reader.read_exact(&mut rec).is_err() {
            break;
        }
        read_clean = read_clean.saturating_add(rec_len);
        if StealthMetaAddress::from_bytes(&rec).is_some() {
            let id = stealth_address_id(&rec);
            if !map.contains_key(&id)
                && map.len() >= MAX_STEALTH_DIRECTORY
                && let Some(evict) = map.keys().next().copied()
            {
                map.remove(&evict);
            }
            map.insert(id, rec.to_vec());
        }
    }
    drop(reader);

    let effective_clean = read_clean.min(clean_len);
    if effective_clean < file_len
        && let Ok(f) = xcr_durable_fs::open_rw_nofollow(&path)
    {
        let _ = f.set_len(effective_clean);
        let _ = f.sync_data();
    }
    // H-6 / DA-C3 F-06: Compact on load if evicted/duplicate records bloated the file past 2x live.
    let live_bytes = (map.len() as u64).saturating_mul(rec_len);
    if effective_clean > live_bytes.saturating_mul(2) {
        compact_stealth_directory(data_dir, &map);
    }
    map
}

/// Rewrites `stealth_directory.bin` atomically via `replace_file_durably` with only live entries
/// (`H-6`), reclaiming space left by evictions or duplicate records while rejecting symlinks/reparse
/// points (`DA-C1-5`).
pub(crate) fn compact_stealth_directory(data_dir: &Path, directory: &BTreeMap<Hash32, Vec<u8>>) {
    let path = data_dir.join(STEALTH_DIRECTORY_FILE);
    if reject_symlink_or_reparse_target(&path).is_err() {
        return;
    }
    let buf = encode_stealth_directory(directory);
    let _ = xcr_durable_fs::replace_file_durably(&path, &buf);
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
    if let Ok((mut f, _)) = open_append_nofollow(&path) {
        let _ = f.write_all(meta_bytes);
    }
    Some((id, true))
}

/// Flushes pending writes on `stealth_outputs_v2.bin`, `stealth_headers.idx`, `stealth_memos.bin`,
/// `stealth_v3_meta.bin`, and `stealth_directory.bin`, propagating every durability / `sync_data`
/// error fail-closed (`NODE-03`, `NODE-17`, `[HIGH-3]`, `RB3-HIGH-01`, `DA-C1-5`).
pub(super) fn sync_stealth_files(data_dir: &Path) -> io::Result<()> {
    xcr_ledger_executor::sync_stealth_announcements_file(data_dir)?;
    for name in [
        STEALTH_HEADERS_INDEX_FILE,
        STEALTH_DIRECTORY_FILE,
        STEALTH_MEMOS_FILE,
        STEALTH_V3_META_FILE,
    ] {
        match xcr_durable_fs::open_rw_nofollow(&data_dir.join(name)) {
            Ok(f) => f.sync_data()?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Reads one stealth memo record from `stealth_memos.bin` at exact byte `offset` (`RB1-H4`,
/// `DA-C1-5`).
pub(super) fn read_stealth_memo_at_offset(
    data_dir: &Path,
    offset: u64,
    expected_addr: &Address,
) -> Option<Vec<u8>> {
    let mut f = xcr_durable_fs::open_regular_nofollow(&data_dir.join(STEALTH_MEMOS_FILE)).ok()?;
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut hdr = [0u8; STEALTH_MEMO_HEADER_BYTES];
    f.read_exact(&mut hdr).ok()?;
    let mut addr_bytes = [0u8; 32];
    addr_bytes.copy_from_slice(&hdr[..32]);
    if Address::from_bytes(addr_bytes) != *expected_addr {
        return None;
    }
    let len = hdr[32] as usize;
    if len > xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES {
        return None;
    }
    let mut memo = vec![0u8; len];
    f.read_exact(&mut memo).ok()?;
    Some(memo)
}

/// Reads one V3 stealth metadata record (`janus_tag`, `out_ciphertext`) from `stealth_v3_meta.bin`
/// at exact byte `offset` (`RB1-H4`, `HI-27`, `DA-C1-5`).
pub(super) fn read_stealth_v3_meta_at_offset(
    data_dir: &Path,
    offset: u64,
    expected_key: &(Address, Hash32),
) -> Option<([u8; 16], Vec<u8>)> {
    let mut f = xcr_durable_fs::open_regular_nofollow(&data_dir.join(STEALTH_V3_META_FILE)).ok()?;
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut hdr = [0u8; STEALTH_V3_META_HEADER_BYTES];
    f.read_exact(&mut hdr).ok()?;
    let mut addr_bytes = [0u8; 32];
    addr_bytes.copy_from_slice(&hdr[..32]);
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&hdr[32..64]);
    if Address::from_bytes(addr_bytes) != expected_key.0
        || Hash32::from_bytes(key_bytes) != expected_key.1
    {
        return None;
    }
    let mut janus_tag = [0u8; 16];
    janus_tag.copy_from_slice(&hdr[64..80]);
    let out_len = u16::from_le_bytes([hdr[80], hdr[81]]) as usize;
    if out_len > xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
        return None;
    }
    let mut out_ct = vec![0u8; out_len];
    f.read_exact(&mut out_ct).ok()?;
    Some((janus_tag, out_ct))
}

/// Bounded streaming load result for `stealth_memos.bin`: `(hot_map, fifo_order, disk_offset_index)`.
pub(super) type BoundedStealthMemosLoad = (
    BTreeMap<Address, Vec<u8>>,
    VecDeque<Address>,
    BTreeMap<Address, u64>,
);

/// Bounded streaming load result for `stealth_v3_meta.bin`: `(hot_map, fifo_order, disk_offset_index)`.
pub(super) type BoundedStealthV3MetaLoad = (
    StealthV3Meta,
    VecDeque<(Address, Hash32)>,
    BTreeMap<(Address, Hash32), u64>,
);

/// Stream-compacts `stealth_memos.bin` directly from disk into a sibling temp file, preserving
/// ALL live first-wins records (both hot AND evicted-beyond-hot) without requiring them to fit in
/// `hot_map`, atomically swapping via `rename_durably`, and returning `(bounded_disk_index, new_bytes)`
/// (`DA-C3 F-06`, `DA-C1-5`).
pub(super) fn compact_stealth_memos_streaming(
    data_dir: &Path,
    max_disk_index: usize,
    mut keep_addr: impl FnMut(&Address) -> bool,
) -> io::Result<(BTreeMap<Address, u64>, u64)> {
    let path = data_dir.join(STEALTH_MEMOS_FILE);
    reject_symlink_or_reparse_target(&path)?;
    let src = xcr_durable_fs::open_regular_nofollow(&path)?;
    let file_len = src.metadata()?.len();
    let mut reader = BufReader::new(src);
    let (tmp_file, tmp_path) = xcr_durable_fs::open_unique_sibling_tmp(&path)?;
    let mut writer = BufWriter::new(tmp_file);

    let index_cap = max_disk_index.max(1);
    let mut new_index: BTreeMap<Address, u64> = BTreeMap::new();
    let mut new_order: VecDeque<Address> = VecDeque::new();
    let mut seen_live: std::collections::HashSet<Address> = std::collections::HashSet::new();
    let mut read_offset = 0u64;
    let mut write_offset = 0u64;
    let mut hdr = [0u8; STEALTH_MEMO_HEADER_BYTES];
    let mut memo_buf: Vec<u8> = Vec::new();

    let copy_res: io::Result<()> = (|| {
        loop {
            if read_offset.saturating_add(STEALTH_MEMO_HEADER_BYTES as u64) > file_len {
                break;
            }
            if reader.read_exact(&mut hdr).is_err() {
                break;
            }
            let len = hdr[32] as usize;
            let rec_len = (STEALTH_MEMO_HEADER_BYTES + len) as u64;
            if len > xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES
                || read_offset.saturating_add(rec_len) > file_len
            {
                break;
            }
            memo_buf.resize(len, 0);
            if reader.read_exact(&mut memo_buf).is_err() {
                break;
            }
            read_offset = read_offset.saturating_add(rec_len);

            let mut addr_bytes = [0u8; 32];
            addr_bytes.copy_from_slice(&hdr[..32]);
            let addr = Address::from_bytes(addr_bytes);
            if !keep_addr(&addr) || !seen_live.insert(addr) {
                continue;
            }
            let rec_offset = write_offset;
            writer.write_all(&hdr)?;
            writer.write_all(&memo_buf)?;
            write_offset = write_offset.saturating_add(rec_len);
            if new_index.len() >= index_cap
                && let Some(evict) = new_order.pop_front()
            {
                new_index.remove(&evict);
            }
            new_index.insert(addr, rec_offset);
            new_order.push_back(addr);
        }
        writer.flush()?;
        Ok(())
    })();
    drop(reader);
    if let Err(err) = copy_res {
        drop(writer);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    let tmp_file = match writer.into_inner() {
        Ok(f) => f,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into_error());
        }
    };
    if let Err(err) = tmp_file.sync_data() {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(tmp_file);
    if let Err(err) = xcr_durable_fs::rename_durably(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok((new_index, write_offset))
}

/// Streams `stealth_memos.bin` in bounded RAM (`O(max_hot)` hot entries + bounded disk-offset
/// index), truncates any torn trailing record (`[HIGH-3]`), enforces **first-wins** immutability
/// (`RB1-H4`, `HI-27`), rejects symlinks/reparse points (`DA-C1-5`), and stream-compacts directly
/// from disk even when `live > max_hot` (`DA-C3 F-06`).
pub(super) fn load_stealth_memos_bounded(
    data_dir: &Path,
    max_hot: usize,
    keep_addr: impl FnMut(&Address) -> bool,
) -> BoundedStealthMemosLoad {
    load_stealth_memos_bounded_with_index_cap(
        data_dir,
        max_hot,
        MAX_STEALTH_MEMOS_DISK_INDEX,
        keep_addr,
    )
}

pub(super) fn load_stealth_memos_bounded_with_index_cap(
    data_dir: &Path,
    max_hot: usize,
    max_disk_index: usize,
    mut keep_addr: impl FnMut(&Address) -> bool,
) -> BoundedStealthMemosLoad {
    let path = data_dir.join(STEALTH_MEMOS_FILE);
    let Ok(file) = xcr_durable_fs::open_regular_nofollow(&path) else {
        return (BTreeMap::new(), VecDeque::new(), BTreeMap::new());
    };
    let file_len = file.metadata().map_or(0, |m| m.len());
    let mut reader = BufReader::new(file);
    let mut hot_map: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
    let mut hot_order: VecDeque<Address> = VecDeque::new();
    let mut disk_index: BTreeMap<Address, u64> = BTreeMap::new();
    let mut disk_index_order: VecDeque<Address> = VecDeque::new();
    let mut seen_live: std::collections::HashSet<Address> = std::collections::HashSet::new();
    let mut offset = 0u64;
    let mut clean_len = 0u64;
    let mut live_bytes = 0u64;
    let cap = max_hot.max(1);
    let index_cap = max_disk_index.max(1);

    let mut hdr = [0u8; STEALTH_MEMO_HEADER_BYTES];
    loop {
        if offset.saturating_add(STEALTH_MEMO_HEADER_BYTES as u64) > file_len {
            break;
        }
        if reader.read_exact(&mut hdr).is_err() {
            break;
        }
        let len = hdr[32] as usize;
        let rec_len = (STEALTH_MEMO_HEADER_BYTES + len) as u64;
        if len > xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES
            || offset.saturating_add(rec_len) > file_len
        {
            break;
        }
        let mut memo = vec![0u8; len];
        if reader.read_exact(&mut memo).is_err() {
            break;
        }
        let rec_offset = offset;
        offset = offset.saturating_add(rec_len);
        clean_len = offset;

        let mut addr_bytes = [0u8; 32];
        addr_bytes.copy_from_slice(&hdr[..32]);
        let addr = Address::from_bytes(addr_bytes);
        // First-wins replay (`RB1-H4`, `RB3-H2`): check `keep_addr` first so historical spent
        // outputs consume zero RAM, then enforce first-wins via `seen_live`.
        if !keep_addr(&addr) || !seen_live.insert(addr) {
            continue;
        }
        live_bytes = live_bytes.saturating_add(rec_len);
        if disk_index.len() >= index_cap
            && let Some(evict) = disk_index_order.pop_front()
        {
            disk_index.remove(&evict);
        }
        disk_index.insert(addr, rec_offset);
        disk_index_order.push_back(addr);
        if hot_map.len() >= cap
            && let Some(evict) = hot_order.pop_front()
        {
            hot_map.remove(&evict);
        }
        hot_map.insert(addr, memo);
        hot_order.push_back(addr);
    }
    drop(reader);

    if clean_len < file_len
        && let Ok(f) = xcr_durable_fs::open_rw_nofollow(&path)
    {
        let _ = f.set_len(clean_len);
        let _ = f.sync_data();
    }
    // [DA-C3 F-06]: Stream-compact directly from disk whenever bloated past 2x live bytes,
    // preserving ALL live records even when `live_count > max_hot` (fixes `disk_index.len() ==
    // hot_map.len()` compaction deadlock).
    if clean_len > live_bytes.saturating_mul(2)
        && let Ok((refreshed_index, _)) =
            compact_stealth_memos_streaming(data_dir, index_cap, &mut keep_addr)
    {
        disk_index = refreshed_index;
    }
    (hot_map, hot_order, disk_index)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn load_stealth_memos(data_dir: &Path) -> BTreeMap<Address, Vec<u8>> {
    load_stealth_memos_bounded(data_dir, MAX_HOT_STEALTH_CACHE, |_| true).0
}

/// Appends a single framed stealth memo record (`32 B addr || 1 B len || memo`) without rewriting
/// the entire file synchronously (`H-6`, `DA-C1-5`), returning its byte offset for
/// `StealthIndexedLog`'s disk fallback index (`RB1-H4`).
pub(super) fn append_stealth_memo_indexed(
    data_dir: &Path,
    one_time_address: &Address,
    encrypted_memo: &[u8],
) -> Option<u64> {
    let mut rec = Vec::with_capacity(STEALTH_MEMO_HEADER_BYTES + encrypted_memo.len());
    if encode_stealth_memo_record_into(one_time_address, encrypted_memo, &mut rec).is_err() {
        return None;
    }
    let path = data_dir.join(STEALTH_MEMOS_FILE);
    let (mut f, offset) = open_append_nofollow(&path).ok()?;
    f.write_all(&rec).ok()?;
    Some(offset)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn append_stealth_memo(
    data_dir: &Path,
    one_time_address: &Address,
    encrypted_memo: &[u8],
) {
    let _ = append_stealth_memo_indexed(data_dir, one_time_address, encrypted_memo);
}

/// Compacted V3 metadata disk index `(bounded_disk_index, compacted_file_bytes)`.
pub(super) type CompactedV3MetaIndex = (BTreeMap<(Address, Hash32), u64>, u64);

/// Stream-compacts `stealth_v3_meta.bin` directly from disk into a sibling temp file, preserving
/// ALL live first-wins V3 metadata records (both hot AND evicted-beyond-hot) without requiring them
/// to fit in `hot_map`, atomically swapping via `rename_durably`, and returning
/// `(bounded_disk_index, new_bytes)` (`DA-C3 F-06`, `DA-C1-5`).
pub(super) fn compact_stealth_v3_meta_streaming(
    data_dir: &Path,
    max_disk_index: usize,
    mut keep_addr: impl FnMut(&Address) -> bool,
) -> io::Result<CompactedV3MetaIndex> {
    let path = data_dir.join(STEALTH_V3_META_FILE);
    reject_symlink_or_reparse_target(&path)?;
    let src = xcr_durable_fs::open_regular_nofollow(&path)?;
    let file_len = src.metadata()?.len();
    let mut reader = BufReader::new(src);
    let (tmp_file, tmp_path) = xcr_durable_fs::open_unique_sibling_tmp(&path)?;
    let mut writer = BufWriter::new(tmp_file);

    let index_cap = max_disk_index.max(1);
    let mut new_index: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
    let mut new_order: VecDeque<(Address, Hash32)> = VecDeque::new();
    let mut seen_live: std::collections::HashSet<(Address, Hash32)> =
        std::collections::HashSet::new();
    let mut read_offset = 0u64;
    let mut write_offset = 0u64;
    let mut hdr = [0u8; STEALTH_V3_META_HEADER_BYTES];
    let mut out_buf: Vec<u8> = Vec::new();

    let copy_res: io::Result<()> = (|| {
        loop {
            if read_offset.saturating_add(STEALTH_V3_META_HEADER_BYTES as u64) > file_len {
                break;
            }
            if reader.read_exact(&mut hdr).is_err() {
                break;
            }
            let out_len = u16::from_le_bytes([hdr[80], hdr[81]]) as usize;
            let rec_len = (STEALTH_V3_META_HEADER_BYTES + out_len) as u64;
            if out_len > xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES
                || read_offset.saturating_add(rec_len) > file_len
            {
                break;
            }
            out_buf.resize(out_len, 0);
            if reader.read_exact(&mut out_buf).is_err() {
                break;
            }
            read_offset = read_offset.saturating_add(rec_len);

            let mut addr_bytes = [0u8; 32];
            addr_bytes.copy_from_slice(&hdr[..32]);
            let mut key_bytes = [0u8; 32];
            key_bytes.copy_from_slice(&hdr[32..64]);
            let addr = Address::from_bytes(addr_bytes);
            let entry_key = (addr, Hash32::from_bytes(key_bytes));
            if !keep_addr(&addr) || !seen_live.insert(entry_key) {
                continue;
            }
            let rec_offset = write_offset;
            writer.write_all(&hdr)?;
            writer.write_all(&out_buf)?;
            write_offset = write_offset.saturating_add(rec_len);
            if new_index.len() >= index_cap
                && let Some(evict) = new_order.pop_front()
            {
                new_index.remove(&evict);
            }
            new_index.insert(entry_key, rec_offset);
            new_order.push_back(entry_key);
        }
        writer.flush()?;
        Ok(())
    })();
    drop(reader);
    if let Err(err) = copy_res {
        drop(writer);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    let tmp_file = match writer.into_inner() {
        Ok(f) => f,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into_error());
        }
    };
    if let Err(err) = tmp_file.sync_data() {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(tmp_file);
    if let Err(err) = xcr_durable_fs::rename_durably(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok((new_index, write_offset))
}

/// Streams `stealth_v3_meta.bin` in bounded RAM (`O(max_hot)` hot entries + bounded disk-offset
/// index), truncates any torn trailing record (`[HIGH-3]`), enforces **first-wins** (`NODE-H3`,
/// `RB1-H4`, `HI-27`), rejects symlinks/reparse points (`DA-C1-5`), and stream-compacts directly
/// from disk even when `live > max_hot` (`DA-C3 F-06`).
pub(super) fn load_stealth_v3_meta_bounded(
    data_dir: &Path,
    max_hot: usize,
    keep_addr: impl FnMut(&Address) -> bool,
) -> BoundedStealthV3MetaLoad {
    load_stealth_v3_meta_bounded_with_index_cap(
        data_dir,
        max_hot,
        MAX_STEALTH_V3_META_DISK_INDEX,
        keep_addr,
    )
}

pub(super) fn load_stealth_v3_meta_bounded_with_index_cap(
    data_dir: &Path,
    max_hot: usize,
    max_disk_index: usize,
    mut keep_addr: impl FnMut(&Address) -> bool,
) -> BoundedStealthV3MetaLoad {
    let path = data_dir.join(STEALTH_V3_META_FILE);
    let Ok(file) = xcr_durable_fs::open_regular_nofollow(&path) else {
        return (StealthV3Meta::new(), VecDeque::new(), BTreeMap::new());
    };
    let file_len = file.metadata().map_or(0, |m| m.len());
    let mut reader = BufReader::new(file);
    let mut hot_map: StealthV3Meta = StealthV3Meta::new();
    let mut hot_order: VecDeque<(Address, Hash32)> = VecDeque::new();
    let mut disk_index: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
    let mut disk_index_order: VecDeque<(Address, Hash32)> = VecDeque::new();
    let mut seen_live: std::collections::HashSet<(Address, Hash32)> =
        std::collections::HashSet::new();
    let mut offset = 0u64;
    let mut clean_len = 0u64;
    let mut live_bytes = 0u64;
    let cap = max_hot.max(1);
    let index_cap = max_disk_index.max(1);

    let mut hdr = [0u8; STEALTH_V3_META_HEADER_BYTES];
    loop {
        if offset.saturating_add(STEALTH_V3_META_HEADER_BYTES as u64) > file_len {
            break;
        }
        if reader.read_exact(&mut hdr).is_err() {
            break;
        }
        let out_len = u16::from_le_bytes([hdr[80], hdr[81]]) as usize;
        let rec_len = (STEALTH_V3_META_HEADER_BYTES + out_len) as u64;
        if out_len > xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES
            || offset.saturating_add(rec_len) > file_len
        {
            break;
        }
        let mut out_ct = vec![0u8; out_len];
        if reader.read_exact(&mut out_ct).is_err() {
            break;
        }
        let rec_offset = offset;
        offset = offset.saturating_add(rec_len);
        clean_len = offset;

        let mut addr_bytes = [0u8; 32];
        addr_bytes.copy_from_slice(&hdr[..32]);
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&hdr[32..64]);
        let mut janus_tag = [0u8; 16];
        janus_tag.copy_from_slice(&hdr[64..80]);

        let addr = Address::from_bytes(addr_bytes);
        let entry_key = (addr, Hash32::from_bytes(key_bytes));
        // NODE-H3 first-wins replay (`RB1-H4`, `RB3-H2`): check `keep_addr` first so historical
        // spent outputs consume zero RAM, then enforce first-wins via `seen_live`.
        if !keep_addr(&addr) || !seen_live.insert(entry_key) {
            continue;
        }
        live_bytes = live_bytes.saturating_add(rec_len);
        if disk_index.len() >= index_cap
            && let Some(evict) = disk_index_order.pop_front()
        {
            disk_index.remove(&evict);
        }
        disk_index.insert(entry_key, rec_offset);
        disk_index_order.push_back(entry_key);
        if hot_map.len() >= cap
            && let Some(evict) = hot_order.pop_front()
        {
            hot_map.remove(&evict);
        }
        hot_map.insert(entry_key, (janus_tag, out_ct));
        hot_order.push_back(entry_key);
    }
    drop(reader);

    if clean_len < file_len
        && let Ok(f) = xcr_durable_fs::open_rw_nofollow(&path)
    {
        let _ = f.set_len(clean_len);
        let _ = f.sync_data();
    }
    // [DA-C3 F-06]: Stream-compact directly from disk whenever bloated past 2x live bytes,
    // preserving ALL live records even when `live_count > max_hot` (fixes `disk_index.len() ==
    // hot_map.len()` compaction deadlock).
    if clean_len > live_bytes.saturating_mul(2)
        && let Ok((refreshed_index, _)) =
            compact_stealth_v3_meta_streaming(data_dir, index_cap, &mut keep_addr)
    {
        disk_index = refreshed_index;
    }
    (hot_map, hot_order, disk_index)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn load_stealth_v3_meta(data_dir: &Path) -> StealthV3Meta {
    load_stealth_v3_meta_bounded(data_dir, MAX_STEALTH_V3_META_ENTRIES, |_| true).0
}

/// Appends one framed V3 metadata record to `stealth_v3_meta.bin` (`DA-C1-5`) and returns its byte
/// offset for `StealthIndexedLog`'s first-wins disk index (`RB1-H4`, `HI-27`).
pub(super) fn append_stealth_v3_meta_indexed(
    data_dir: &Path,
    one_time_address: &Address,
    key: &Hash32,
    janus_tag: &[u8; 16],
    out_ciphertext: &[u8],
) -> Option<u64> {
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
        return None;
    }
    let path = data_dir.join(STEALTH_V3_META_FILE);
    let (mut f, offset) = open_append_nofollow(&path).ok()?;
    f.write_all(&rec).ok()?;
    Some(offset)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn append_stealth_v3_meta(
    data_dir: &Path,
    one_time_address: &Address,
    key: &Hash32,
    janus_tag: &[u8; 16],
    out_ciphertext: &[u8],
) {
    let _ =
        append_stealth_v3_meta_indexed(data_dir, one_time_address, key, janus_tag, out_ciphertext);
}
