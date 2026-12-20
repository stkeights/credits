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

//! The node's record of the seals it applied, each with what proves it: Epoch 0's seal with its
//! shares, every later seal with its committee's certificate, and each checkpoint seal's
//! handover from the previous checkpoint, backed by [`xcr_wal_store::SegmentedSealChainLog`].
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `seal_chain.bin` (`XCRSCH01`) legacy migration framing and
//!   `seal_chain_root.bin` codecs delegate to `xcr_state::disk_formats`, while pure link/item
//!   conversion and `ConsensusClock` reconstruction delegate to `xcr_epoch_kernel`; this module
//!   retains local segmented file I/O, bounded hot-link caching, Suite-`0x04` recursive
//!   checkpoint anchor management, and store orchestration.
//!
//! A restarted node resumes from the last seal recorded here, and a node serving catch-up hands
//! joiners paginated seal ranges (or a Suite-`0x04` recursive checkpoint anchor) they check from
//! a point they already trust (`xcr_epoch_kernel::seal_chain`). A seal is recorded on disk
//! **before** its effects commit to the ledger WAL, so the chain is never behind the ledger; any
//! uncommitted tail record left ahead of the ledger after a crash is truncated on startup.

use std::sync::Mutex;

use super::*;
use xcr_consensus::HandoverCertificate;
use xcr_epoch_kernel::seal_chain::{
    ChainTip, SealLink, SealProof, checkpoint_interval, is_checkpoint,
};
pub(super) use xcr_epoch_kernel::snapshot_commitment::{bundle_address, item_link, link_item};
pub(super) use xcr_state::disk_formats::SEAL_CHAIN_FILE;
use xcr_state::disk_formats::{
    SEAL_CHAIN_ENTRY_HANDOVER, SEAL_CHAIN_ENTRY_LINK, SEAL_CHAIN_ENTRY_NONE, SEAL_CHAIN_MAGIC,
    SEAL_CHAIN_ROOT_FILE, decode_seal_chain_record, decode_seal_chain_root, encode_seal_chain_root,
};
use xcr_wal_store::{
    RecursiveCheckpointAnchorRecord, SEAL_INDEX_FILE_NAME, SealChainRecordKind,
    SegmentedSealChainConfig, SegmentedSealChainLog, SegmentedSealChainStats,
};

/// Subdirectory holding the append-only, segmented, indexed seal-chain store (`[S2-EXIST-5]`).
pub(super) const SEAL_CHAIN_SEG_DIR: &str = "seal_chain_seg";
/// Validator key-bundle sidecar file inside [`SEAL_CHAIN_SEG_DIR`].
const VALIDATOR_BUNDLES_FILE: &str = "validator_bundles.bin";
const VALIDATOR_BUNDLES_MAGIC: [u8; 8] = *b"XCRSCB01";

/// Segmented record payload flag: record payload ends with an attached pending `HandoverCertificate`
/// (used only during the short `RECENT_SEALS_KEPT` window before the checkpoint's proof upgrades
/// to `SealProof::Handover`).
const FLAG_HAS_PENDING_HANDOVER: u8 = 0x01;

/// Seals after the last fully handed-over checkpoint that are always kept whole: the seals the
/// snapshots a node serves were taken after, and the one after each.
const RECENT_SEALS_KEPT: u64 = 3;

/// Maximum number of recent [`SealLink`]s kept hot in RAM (Epoch 0 is always held separately in
/// `genesis_link`, and older checkpoints are read directly from [`SegmentedSealChainLog`] in `O(1)`).
const HOT_SEAL_LINKS_KEPT: usize = 64;

/// Maximum number of hybrid validator key bundles kept in `SealChainStore::bundles` so Year-1,000
/// RAM stays strictly bounded while covering all active & recent committees.
const MAX_STORED_VALIDATOR_BUNDLES: usize = 4_096;

/// One paginated range slice decoded directly from [`SegmentedSealChainLog`] without cloning the
/// entire seal chain (`[S2-EXIST-5]`).
#[allow(dead_code)]
pub(super) struct SealChainLinkPage {
    pub(super) links: Vec<SealLink>,
    pub(super) next_epoch: Option<u64>,
    pub(super) has_more: bool,
    pub(super) total_entries: u64,
}

/// The chain of seals this node has applied, backed by [`SegmentedSealChainLog`] with bounded hot
/// caching, zero 2× handover duplication, `O(1)` appends, and Suite-`0x04` recursive anchors.
pub(super) struct SealChainStore {
    seg_dir: PathBuf,
    chain: ChainDomain,
    network: NetworkProfile,
    /// Append-only, segmented, offset-indexed on-disk store (`[S2-EXIST-5]`).
    seg_log: Mutex<SegmentedSealChainLog>,
    /// Epoch 0's seal, always held hot if recorded.
    genesis_link: Option<SealLink>,
    /// Bounded hot cache of recent seals (plus the latest seal and any un-handed-over checkpoints),
    /// keyed by epoch. Historical handed-over checkpoints live only on disk in `seg_log`.
    hot_links: BTreeMap<u64, SealLink>,
    /// Checkpoint epochs that have a recorded handover (either embedded in `SealProof::Handover`
    /// or attached as a pending handover while within `RECENT_SEALS_KEPT`).
    handover_epochs: BTreeSet<u64>,
    /// Hybrid validator key bundles for active/recent committees.
    pub(super) bundles: BTreeMap<Address, HybridKeyBundle>,
    /// The commitment this node attested for the state it held right after the last seal.
    last_commitment: xcr_primitives::StateCommitment,
}

/// Legacy `seal_chain.bin` record classification (used only for one-time read migration).
enum LegacyEntry {
    None,
    Link(Box<SealLink>),
    Handover(HandoverCertificate),
}

/// Reads one legacy `seal_chain.bin` record at `pos`; `None` at EOF or a torn/corrupt record.
fn decode_legacy_record(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<(LegacyEntry, Vec<HybridKeyBundle>)> {
    let mut next_pos = *pos;
    let body = decode_seal_chain_record(bytes, &mut next_pos)?;
    let mut at = 1;
    let entry = match *body.first()? {
        SEAL_CHAIN_ENTRY_LINK => {
            LegacyEntry::Link(Box::new(item_link(SyncItem::decode_from(body, &mut at)?)?))
        }
        SEAL_CHAIN_ENTRY_HANDOVER => {
            LegacyEntry::Handover(HandoverCertificate::decode_from(body, &mut at)?)
        }
        SEAL_CHAIN_ENTRY_NONE => LegacyEntry::None,
        _ => return None,
    };
    let count = u32::from_le_bytes(body.get(at..at + 4)?.try_into().ok()?) as usize;
    at += 4;
    if count > COMMITTEE_DECODE_BOUND {
        return None;
    }
    let mut bundles = Vec::with_capacity(count);
    for _ in 0..count {
        let SyncItem::ValidatorKeyBundle(bundle) = SyncItem::decode_from(body, &mut at)? else {
            return None;
        };
        bundles.push(bundle);
    }
    if at != body.len() {
        return None;
    }
    *pos = next_pos;
    Some((entry, bundles))
}

fn record_kind_for_link(link: &SealLink) -> SealChainRecordKind {
    match &link.proof {
        SealProof::Genesis(_) => SealChainRecordKind::GenesisLink,
        SealProof::Certified(_) => SealChainRecordKind::CertifiedLink,
        SealProof::Handover(_) => SealChainRecordKind::HandoverLink,
    }
}

fn encode_seg_link_payload(
    link: &SealLink,
    pending_handover: Option<&HandoverCertificate>,
) -> (u8, Vec<u8>) {
    let mut out = Vec::with_capacity(256);
    link_item(link).encode_into(&mut out);
    let flags = if let Some(ho) = pending_handover {
        ho.encode_into(&mut out);
        FLAG_HAS_PENDING_HANDOVER
    } else {
        0
    };
    (flags, out)
}

fn decode_seg_link_payload(
    flags: u8,
    payload: &[u8],
) -> Option<(SealLink, Option<HandoverCertificate>)> {
    let mut at = 0usize;
    let link = item_link(SyncItem::decode_from(payload, &mut at)?)?;
    let pending_handover = if (flags & FLAG_HAS_PENDING_HANDOVER) != 0 {
        Some(HandoverCertificate::decode_from(payload, &mut at)?)
    } else {
        None
    };
    if at != payload.len() {
        return None;
    }
    Some((link, pending_handover))
}

fn encode_bundles_file(bundles: &BTreeMap<Address, HybridKeyBundle>) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + bundles.len() * 256);
    out.extend_from_slice(&VALIDATOR_BUNDLES_MAGIC);
    out.extend_from_slice(&(bundles.len() as u32).to_le_bytes());
    for bundle in bundles.values() {
        SyncItem::ValidatorKeyBundle(bundle.clone()).encode_into(&mut out);
    }
    let checksum = xcr_crypto::sha3_256(&out);
    out.extend_from_slice(&checksum);
    out
}

fn decode_bundles_file(bytes: &[u8]) -> Option<BTreeMap<Address, HybridKeyBundle>> {
    if bytes.len() < 8 + 4 + 32 {
        return None;
    }
    let body_len = bytes.len() - 32;
    if bytes[body_len..] != xcr_crypto::sha3_256(&bytes[..body_len]) {
        return None;
    }
    let body = &bytes[..body_len];
    if body.get(..8) != Some(&VALIDATOR_BUNDLES_MAGIC) {
        return None;
    }
    let count = u32::from_le_bytes(body[8..12].try_into().ok()?) as usize;
    if count > MAX_STORED_VALIDATOR_BUNDLES.saturating_mul(4) {
        return None;
    }
    let mut at = 12usize;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let SyncItem::ValidatorKeyBundle(bundle) = SyncItem::decode_from(body, &mut at)? else {
            return None;
        };
        map.insert(bundle_address(&bundle), bundle);
    }
    if at != body.len() {
        return None;
    }
    Some(map)
}

/// Epochs whose seals `data_dir`'s seal-chain store still holds, in ascending order.
///
/// Reads from the segmented store (`seal_chain_seg/`) when present, falling back to legacy
/// `seal_chain.bin`. Interior seals of a handed-over checkpoint interval are absent once
/// [`SealChainStore::prune`] has dropped them.
pub fn retained_seal_epochs(data_dir: &Path) -> Vec<u64> {
    let seg_dir = data_dir.join(SEAL_CHAIN_SEG_DIR);
    if seg_dir.join(SEAL_INDEX_FILE_NAME).exists()
        && let Ok(log) = SegmentedSealChainLog::open(&seg_dir, SegmentedSealChainConfig::default())
    {
        return log.retained_epochs();
    }
    let bytes = match fs::read(data_dir.join(SEAL_CHAIN_FILE)) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    if bytes.get(..SEAL_CHAIN_MAGIC.len()) != Some(&SEAL_CHAIN_MAGIC[..]) {
        return Vec::new();
    }
    let mut pos = SEAL_CHAIN_MAGIC.len();
    let mut epochs = Vec::new();
    while let Some((entry, _)) = decode_legacy_record(&bytes, &mut pos) {
        if let LegacyEntry::Link(link) = entry {
            epochs.push(link.header.epoch.0);
        }
    }
    epochs
}

impl SealChainStore {
    /// Opens the segmented seal-chain store in `data_dir`, keeping only seals strictly before
    /// `active_epoch` (the epoch the ledger resumes in): an uncommitted tail seal written before
    /// a crash ahead of `ledger.commit_group()` is cleanly truncated (`[CRIT-3]`).
    pub(super) fn open(
        data_dir: &Path,
        chain: ChainDomain,
        network: NetworkProfile,
        active_epoch: EpochId,
    ) -> io::Result<Self> {
        // Fail closed if legacy `seal_chain.bin` exists as an unreadable path (e.g. a directory
        // or permission-denied file) instead of silently ignoring it.
        let legacy_path = data_dir.join(SEAL_CHAIN_FILE);
        let legacy_bytes = match fs::read(&legacy_path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };

        let seg_dir = data_dir.join(SEAL_CHAIN_SEG_DIR);
        let mut seg_log =
            SegmentedSealChainLog::open(&seg_dir, SegmentedSealChainConfig::default())?;

        let mut bundles = match fs::read(seg_dir.join(VALIDATOR_BUNDLES_FILE)) {
            Ok(raw) => decode_bundles_file(&raw).unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        };

        // One-time transparent migration from legacy monolithic `seal_chain.bin` when opening an
        // existing data directory for the first time with the segmented store.
        if seg_log.is_empty()
            && let Some(bytes) = legacy_bytes.as_ref()
            && bytes.get(..SEAL_CHAIN_MAGIC.len()) == Some(&SEAL_CHAIN_MAGIC[..])
        {
            let mut pos = SEAL_CHAIN_MAGIC.len();
            let mut mig_links: BTreeMap<u64, SealLink> = BTreeMap::new();
            let mut mig_handovers: BTreeMap<u64, HandoverCertificate> = BTreeMap::new();
            while let Some((entry, rec_bundles)) = decode_legacy_record(bytes, &mut pos) {
                match entry {
                    LegacyEntry::Link(link) => {
                        let link = *link;
                        let epoch = link.header.epoch.0;
                        let follows = match mig_links.last_key_value() {
                            None => epoch == 0,
                            Some((&last, _)) => epoch > last,
                        };
                        if link.header.epoch >= active_epoch || !follows {
                            break;
                        }
                        if let SealProof::Handover(ho) = &link.proof {
                            mig_handovers.insert(epoch, ho.clone());
                        }
                        mig_links.insert(epoch, link);
                    }
                    LegacyEntry::Handover(ho) => {
                        mig_handovers.insert(ho.to_epoch.0, ho);
                    }
                    LegacyEntry::None => {}
                }
                for b in rec_bundles {
                    bundles.insert(bundle_address(&b), b);
                }
            }
            for (ep, link) in &mig_links {
                let pending = if matches!(link.proof, SealProof::Handover(_)) {
                    None
                } else {
                    mig_handovers
                        .get(ep)
                        .filter(|ho| ho.to_seal_id == link.seal_id(&chain))
                };
                let (flags, payload) = encode_seg_link_payload(link, pending);
                seg_log.append_record(*ep, record_kind_for_link(link), flags, &payload)?;
            }
            if !bundles.is_empty() {
                let encoded = encode_bundles_file(&bundles);
                let _ = xcr_durable_fs::replace_file_durably(
                    &seg_dir.join(VALIDATOR_BUNDLES_FILE),
                    &encoded,
                );
            }
        }

        // Crash-recovery (`[CRIT-3]`): truncate any tail link written before a crash ahead of
        // `ledger.commit_group()`.
        if seg_log
            .last_epoch()
            .is_some_and(|last| last >= active_epoch.0)
        {
            seg_log.truncate_from_epoch(active_epoch.0)?;
        }

        // Populate bounded hot cache: Epoch 0 (`genesis_link`), the newest `HOT_SEAL_LINKS_KEPT`
        // entries, and `handover_epochs` metadata (zero 2× HandoverCertificate duplication!).
        let retained = seg_log.retained_epochs();
        let mut genesis_link = None;
        let mut hot_links = BTreeMap::new();
        let mut handover_epochs = BTreeSet::new();

        // Check `handover_epochs` directly from the compact index without reading old payloads!
        let hot_start_idx = retained.len().saturating_sub(HOT_SEAL_LINKS_KEPT);
        for (idx, &ep) in retained.iter().enumerate() {
            let kind = seg_log.kind_of(ep);
            if kind == Some(SealChainRecordKind::HandoverLink) {
                handover_epochs.insert(ep);
            }
            if (ep == 0 || idx >= hot_start_idx)
                && let Some(rec) = seg_log.get_record(ep)?
                && let Some((link, pending_ho)) = decode_seg_link_payload(rec.flags, &rec.payload)
            {
                if matches!(link.proof, SealProof::Handover(_)) || pending_ho.is_some() {
                    handover_epochs.insert(ep);
                }
                if ep == 0 {
                    genesis_link = Some(link.clone());
                }
                if idx >= hot_start_idx {
                    hot_links.insert(ep, link);
                }
            }
        }

        let mut store = Self {
            seg_dir,
            chain,
            network,
            seg_log: Mutex::new(seg_log),
            genesis_link,
            hot_links,
            handover_epochs,
            bundles,
            last_commitment: xcr_primitives::StateCommitment::v1(Hash32::ZERO),
        };
        if let Some((epoch, commitment)) = load_last_commitment(data_dir)
            && store.last().is_some_and(|l| l.header.epoch == epoch)
        {
            store.last_commitment = commitment;
        }
        Ok(store)
    }

    fn interval(&self) -> u64 {
        checkpoint_interval(self.network)
    }

    fn trim_hot_links(&mut self) {
        while self.hot_links.len() > HOT_SEAL_LINKS_KEPT {
            let Some(&oldest) = self.hot_links.keys().next() else {
                break;
            };
            self.hot_links.remove(&oldest);
        }
    }

    fn persist_bundles(&self) -> io::Result<()> {
        let encoded = encode_bundles_file(&self.bundles);
        xcr_durable_fs::replace_file_durably(&self.seg_dir.join(VALIDATOR_BUNDLES_FILE), &encoded)
    }

    fn load_record_from_seg(&self, epoch: u64) -> Option<(SealLink, Option<HandoverCertificate>)> {
        let mut guard = self.seg_log.lock().ok()?;
        let rec = guard.get_record(epoch).ok()??;
        decode_seg_link_payload(rec.flags, &rec.payload)
    }

    /// The last seal recorded.
    pub(super) fn last(&self) -> Option<&SealLink> {
        self.hot_links
            .last_key_value()
            .map(|(_, link)| link)
            .or(self.genesis_link.as_ref())
    }

    /// Epoch 0's seal, if recorded.
    pub(super) fn genesis(&self) -> Option<&SealLink> {
        self.genesis_link.as_ref()
    }

    /// The seal of `epoch`, if retained (reads hot cache first, falling back to `O(1)` indexed
    /// segment seek on disk).
    pub(super) fn get(&self, epoch: EpochId) -> Option<SealLink> {
        if epoch.0 == 0
            && let Some(g) = &self.genesis_link
        {
            return Some(g.clone());
        }
        if let Some(link) = self.hot_links.get(&epoch.0) {
            return Some(link.clone());
        }
        self.load_record_from_seg(epoch.0).map(|(link, _)| link)
    }

    /// Returns whether `epoch` is retained in the segmented index (`O(log N)`, zero disk I/O).
    #[allow(dead_code)]
    pub(super) fn contains_epoch(&self, epoch: EpochId) -> bool {
        self.seg_log.lock().is_ok_and(|g| g.contains_epoch(epoch.0))
    }

    /// Returns all currently retained epoch numbers in ascending order.
    #[allow(dead_code)]
    pub(super) fn retained_epochs(&self) -> Vec<u64> {
        self.seg_log
            .lock()
            .map(|g| g.retained_epochs())
            .unwrap_or_default()
    }

    /// Returns point-in-time segmented storage and cache metrics (`[S2-EXIST-5]`).
    #[allow(dead_code)]
    pub(super) fn storage_stats(&self) -> SegmentedSealChainStats {
        self.seg_log.lock().map(|g| g.stats()).unwrap_or_default()
    }

    /// Serves a bounded slice of seal links in `[start_epoch, end_epoch_inclusive]` directly from
    /// [`SegmentedSealChainLog`] up to `max_bytes` / `max_items` (`O(page)` RAM, ZERO full-chain
    /// clone per sync packet `[S2-EXIST-5]`).
    #[allow(dead_code)]
    pub(super) fn read_chain_range_page(
        &self,
        start_epoch: u64,
        end_epoch_inclusive: u64,
        max_bytes: usize,
        max_items: usize,
    ) -> io::Result<SealChainLinkPage> {
        let page = {
            let mut guard = self
                .seg_log
                .lock()
                .map_err(|_| io::Error::other("seal_chain seg_log lock poisoned"))?;
            guard.read_range_page(start_epoch, end_epoch_inclusive, max_bytes, max_items)?
        };
        let mut links = Vec::with_capacity(page.items.len());
        for rec in page.items {
            if let Some((link, _)) = decode_seg_link_payload(rec.flags, &rec.payload) {
                links.push(link);
            }
        }
        Ok(SealChainLinkPage {
            links,
            next_epoch: page.next_epoch,
            has_more: page.has_more,
            total_entries: page.total_entries,
        })
    }

    /// The last seal recorded, as the point a chain from a peer must lead from.
    pub(super) fn tip(&self, chain: &ChainDomain, epoch0_seed: Hash32) -> ChainTip {
        match self.last() {
            Some(link) => ChainTip::after(chain, link),
            None => ChainTip::genesis(epoch0_seed),
        }
    }

    /// The points this node trusts, latest first, for `xcr_epoch_kernel::seal_chain::check_seal_chain`:
    /// its last seal, its last checkpoint seal, and Epoch 0.
    pub(super) fn trusted_tips(&self, chain: &ChainDomain, epoch0_seed: Hash32) -> Vec<ChainTip> {
        let mut tips = Vec::with_capacity(3);
        if let Some(last) = self.last() {
            tips.push(ChainTip::after(chain, last));
        }
        let last_cp_epoch = self.seg_log.lock().ok().and_then(|g| {
            g.retained_epochs()
                .into_iter()
                .rev()
                .find(|&ep| is_checkpoint(self.network, EpochId(ep)))
        });
        if let Some(cp_ep) = last_cp_epoch
            && self.last().map(|l| l.header.epoch) != Some(EpochId(cp_ep))
            && let Some(checkpoint) = self.get(EpochId(cp_ep))
        {
            tips.push(ChainTip::after(chain, &checkpoint));
        }
        tips.push(ChainTip::genesis(epoch0_seed));
        tips
    }

    /// The point a node checks a link proving the seal of `epoch` from (`proof_of`): right
    /// after its last seal for a link of the next epoch, or right after the checkpoint seal a
    /// handover link starts from.
    pub(super) fn tip_before(&self, link: &SealLink) -> Option<ChainTip> {
        let from = match link.proof {
            SealProof::Handover(_) => link.header.epoch.0.checked_sub(self.interval())?,
            _ => link.header.epoch.0.checked_sub(1)?,
        };
        let prev = self.get(EpochId(from))?;
        Some(ChainTip::after(&self.chain, &prev))
    }

    /// The id of the last seal recorded (zero before Epoch 0 is sealed).
    pub(super) fn last_seal_id(&self, chain: &ChainDomain) -> Hash32 {
        self.last().map_or(Hash32::ZERO, |link| link.seal_id(chain))
    }

    /// The 256-bit root projection this node attested for the state it held right after the last
    /// seal (zero if unknown).
    pub(super) fn last_root(&self) -> Hash32 {
        snapshot_server::commitment_root_prefix(&self.last_commitment)
    }

    /// The versioned [`xcr_primitives::StateCommitment`] this node attested for the state it held
    /// right after the last seal.
    pub(super) fn last_commitment(&self) -> xcr_primitives::StateCommitment {
        self.last_commitment
    }

    /// Reconstructs the [`xcr_consensus::bft_median_clock::ConsensusClock`] and latest certified
    /// median-time-past (`prev_cert_mtp_unix`) from the kept hot links in this chain.
    pub(super) fn reconstruct_consensus_clock(
        &self,
        fallback_last_seal_time_unix: u64,
        active_epoch: EpochId,
        epoch_interval: Duration,
    ) -> (xcr_consensus::bft_median_clock::ConsensusClock, Option<u64>) {
        let mut links: Vec<&SealLink> = Vec::with_capacity(self.hot_links.len() + 1);
        if let Some(g) = &self.genesis_link
            && !self.hot_links.contains_key(&0)
        {
            links.push(g);
        }
        links.extend(self.hot_links.values());
        xcr_epoch_kernel::seal_apply_plan::reconstruct_consensus_clock(
            &links,
            fallback_last_seal_time_unix,
            active_epoch,
            seal_agreement::epoch_interval_ms(epoch_interval),
        )
    }

    /// Whether a handover to the checkpoint seal of `epoch` is held (`O(log N)`, zero disk I/O).
    pub(super) fn has_handover(&self, epoch: EpochId) -> bool {
        self.handover_epochs.contains(&epoch.0)
    }

    /// The handover to the checkpoint seal of `epoch`, if this node holds it.
    pub(super) fn handover(&self, epoch: EpochId) -> Option<HandoverCertificate> {
        if !self.handover_epochs.contains(&epoch.0) {
            return None;
        }
        let (link, pending) = self.load_record_from_seg(epoch.0)?;
        if let SealProof::Handover(ho) = link.proof {
            Some(ho)
        } else {
            pending
        }
    }

    /// Resolves the canonical link at checkpoint `next_cp` with handover preference when
    /// `prefer_handover` is true.
    fn link_at_checkpoint(&self, next_cp: u64, prefer_handover: bool) -> Option<SealLink> {
        let (mut link, pending) = self.load_record_from_seg(next_cp)?;
        if prefer_handover
            && !matches!(link.proof, SealProof::Handover(_))
            && let Some(ho) = pending
        {
            link.proof = SealProof::Handover(ho);
        }
        Some(link)
    }

    /// The chain a joiner needs to check a snapshot taken right after the seal of `at`: Epoch 0's
    /// seal, segmented checkpoint skip links (`SealProof::Handover`) across every checkpoint
    /// interval `[c, c + interval]` that holds a handover, individual `Certified` seals across any
    /// un-handed-over gap interval, and every seal after the last checkpoint through `at + 1`.
    #[allow(dead_code)]
    pub(super) fn chain_for(&self, at: EpochId) -> Option<Vec<SealLink>> {
        let interval = self.interval();
        let mut out = vec![self.get(EpochId(0))?];
        let mut cur = 0u64;
        while cur + interval <= at.0 {
            let next_cp = cur + interval;
            let has_full_certified_interval = {
                let guard = self.seg_log.lock().ok()?;
                (cur + 1..=next_cp).all(|e| {
                    guard
                        .kind_of(e)
                        .is_some_and(|k| k != SealChainRecordKind::HandoverLink)
                })
            };
            let can_handover = next_cp < at.0.saturating_sub(1) || !has_full_certified_interval;
            if can_handover && self.handover_epochs.contains(&next_cp) {
                let link = self.link_at_checkpoint(next_cp, true)?;
                out.push(link);
            } else {
                for epoch in cur + 1..=next_cp {
                    out.push(self.get(EpochId(epoch))?);
                }
            }
            cur = next_cp;
        }
        for epoch in cur + 1..=at.0 + 1 {
            out.push(self.get(EpochId(epoch))?);
        }
        Some(out)
    }

    /// Streams the chain for `at` page-by-page straight into `emit` without cloning all links
    /// into a single `Vec<SealLink>` upfront (`[S2-EXIST-5]`).
    pub(super) fn stream_chain_for(
        &self,
        at: EpochId,
        mut emit: impl FnMut(&SealLink) -> io::Result<()>,
    ) -> io::Result<bool> {
        let interval = self.interval();
        let Some(genesis) = self.get(EpochId(0)) else {
            return Ok(false);
        };
        emit(&genesis)?;
        let mut cur = 0u64;
        while cur + interval <= at.0 {
            let next_cp = cur + interval;
            let has_full_certified_interval = {
                let Ok(guard) = self.seg_log.lock() else {
                    return Ok(false);
                };
                (cur + 1..=next_cp).all(|e| {
                    guard
                        .kind_of(e)
                        .is_some_and(|k| k != SealChainRecordKind::HandoverLink)
                })
            };
            let can_handover = next_cp < at.0.saturating_sub(1) || !has_full_certified_interval;
            if can_handover && self.handover_epochs.contains(&next_cp) {
                let Some(link) = self.link_at_checkpoint(next_cp, true) else {
                    return Ok(false);
                };
                emit(&link)?;
            } else {
                for epoch in cur + 1..=next_cp {
                    let Some(link) = self.get(EpochId(epoch)) else {
                        return Ok(false);
                    };
                    emit(&link)?;
                }
            }
            cur = next_cp;
        }
        for epoch in cur + 1..=at.0 + 1 {
            let Some(link) = self.get(EpochId(epoch)) else {
                return Ok(false);
            };
            emit(&link)?;
        }
        Ok(true)
    }

    /// Returns a compact cache key identifying the chain shape for `at` without cloning links.
    pub(super) fn chain_shape_key(&self, at: EpochId) -> Option<(u64, usize)> {
        let guard = self.seg_log.lock().ok()?;
        if !guard.contains_epoch(0) || !guard.contains_epoch(at.0.saturating_add(1)) {
            return None;
        }
        Some((at.0, guard.len().saturating_add(self.handover_epochs.len())))
    }

    /// One link that proves the seal of `epoch` has been decided, checkable by a node whose
    /// last seal is the one before it: that seal itself, or, if it is no longer kept whole, the
    /// handover to the next checkpoint seal, which a node checks from its own last checkpoint.
    pub(super) fn proof_of(&self, epoch: EpochId) -> Option<SealLink> {
        if let Some(link) = self.get(epoch)
            && !matches!(link.proof, SealProof::Handover(_))
        {
            return Some(link);
        }
        let interval = self.interval();
        let next = epoch.0.checked_sub(1)? / interval * interval + interval;
        if !self.handover_epochs.contains(&next) {
            return None;
        }
        let link = self.link_at_checkpoint(next, true)?;
        matches!(link.proof, SealProof::Handover(_)).then_some(link)
    }

    /// Records the seal this node is about to apply, with the key bundles of the committee it
    /// elects that the chain does not hold yet, in `O(1)` via [`SegmentedSealChainLog`].
    ///
    /// Preserves `self.last_commitment` rather than zeroing it (`[CRIT-4]`); the caller updates
    /// `note_commitment()` with the newly computed state commitment BEFORE WAL checkpoint
    /// compaction.
    pub(super) fn append(
        &mut self,
        link: SealLink,
        validator_bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> io::Result<()> {
        let expected = self.last().map_or(0, |l| l.header.epoch.0 + 1);
        if link.header.epoch.0 != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a seal recorded out of order",
            ));
        }
        let epoch = link.header.epoch.0;
        let kind = record_kind_for_link(&link);
        let (flags, payload) = encode_seg_link_payload(&link, None);
        {
            let mut guard = self
                .seg_log
                .lock()
                .map_err(|_| io::Error::other("seal_chain seg_log lock poisoned"))?;
            guard.append_record(epoch, kind, flags, &payload)?;
        }

        let mut bundles_changed = false;
        for (address, _, _) in &link.next_committee {
            if !self.bundles.contains_key(address)
                && let Some(bundle) = validator_bundles.get(address)
            {
                self.bundles.insert(*address, bundle.clone());
                bundles_changed = true;
            }
        }
        if bundles_changed {
            self.bound_validator_bundles();
            let _ = self.persist_bundles();
        }

        if matches!(link.proof, SealProof::Handover(_)) {
            self.handover_epochs.insert(epoch);
        }
        if epoch == 0 {
            self.genesis_link = Some(link.clone());
        }
        self.hot_links.insert(epoch, link);
        self.trim_hot_links();
        self.prune();
        Ok(())
    }

    /// Crash-recovery rollback (`[CRIT-3]`): drops every link with `epoch >= active_epoch` if
    /// `ledger.commit_group()` fails after `seal_chain.append()` already wrote the link.
    pub(super) fn truncate_from_epoch(&mut self, active_epoch: EpochId) -> io::Result<usize> {
        let dropped = {
            let mut guard = self
                .seg_log
                .lock()
                .map_err(|_| io::Error::other("seal_chain seg_log lock poisoned"))?;
            guard.truncate_from_epoch(active_epoch.0)?
        };
        if active_epoch.0 == 0 {
            self.genesis_link = None;
        }
        self.hot_links.retain(|&ep, _| ep < active_epoch.0);
        self.handover_epochs.retain(|&ep| ep < active_epoch.0);
        if self.hot_links.is_empty()
            && let Some(last_ep) = self.seg_log.lock().ok().and_then(|g| g.last_epoch())
            && let Some((link, _)) = self.load_record_from_seg(last_ep)
        {
            self.hot_links.insert(last_ep, link);
        }
        Ok(dropped)
    }

    /// Records `handover`, which the caller has checked against the committee the previous
    /// checkpoint seal elected. `false` if it is not for two checkpoint seals this node holds,
    /// or this node already holds one.
    pub(super) fn add_handover(
        &mut self,
        chain: &ChainDomain,
        handover: HandoverCertificate,
    ) -> io::Result<bool> {
        let to = handover.to_epoch.0;
        let Some(to_link) = self.get(handover.to_epoch) else {
            return Ok(false);
        };
        let Some(from_link) = self.get(handover.from_epoch) else {
            return Ok(false);
        };
        let fits = is_checkpoint(self.network, handover.to_epoch)
            && handover.from_epoch.0.checked_add(self.interval()) == Some(to)
            && !self.handover_epochs.contains(&to)
            && to_link.seal_id(chain) == handover.to_seal_id
            && from_link.seal_id(chain) == handover.from_seal_id;
        if !fits {
            return Ok(false);
        }
        let last = self.last().map_or(to, |l| l.header.epoch.0);
        let prunable_limit = last.saturating_sub(RECENT_SEALS_KEPT);
        let mut updated_link = to_link;
        let (kind, flags, payload) = if to <= prunable_limit {
            updated_link.proof = SealProof::Handover(handover);
            let (f, p) = encode_seg_link_payload(&updated_link, None);
            (SealChainRecordKind::HandoverLink, f, p)
        } else {
            let (f, p) = encode_seg_link_payload(&updated_link, Some(&handover));
            (record_kind_for_link(&updated_link), f, p)
        };
        {
            let mut guard = self
                .seg_log
                .lock()
                .map_err(|_| io::Error::other("seal_chain seg_log lock poisoned"))?;
            guard.append_record(to, kind, flags, &payload)?;
        }
        self.handover_epochs.insert(to);
        if self.hot_links.contains_key(&to) {
            self.hot_links.insert(to, updated_link);
        }
        self.prune();
        Ok(true)
    }

    /// All checkpoint intervals `(from, to)` currently awaiting a handover, newest first, so an
    /// older permanently un-handed-over day never blocks live daily handovers.
    pub(super) fn checkpoints_awaiting_handover(&self) -> Vec<(SealLink, SealLink)> {
        let interval = self.interval();
        let retained = self.retained_epochs();
        retained
            .into_iter()
            .rev()
            .filter_map(|epoch| {
                if epoch == 0
                    || !is_checkpoint(self.network, EpochId(epoch))
                    || self.handover_epochs.contains(&epoch)
                {
                    return None;
                }
                let prev_ep = epoch.checked_sub(interval)?;
                let from = self.get(EpochId(prev_ep))?;
                let to = self.get(EpochId(epoch))?;
                Some((from, to))
            })
            .collect()
    }

    /// The latest checkpoint seal this node holds without a handover, with the seal of the
    /// checkpoint before it (the one whose committee signs the handover).
    #[cfg(test)]
    pub(super) fn checkpoint_awaiting_handover(&self) -> Option<(SealLink, SealLink)> {
        self.checkpoints_awaiting_handover().into_iter().next()
    }

    /// Drops interior seals of every handed-over checkpoint segment `[c, c + interval]` at least
    /// `RECENT_SEALS_KEPT` behind `last` via `O(interval)` index updates on
    /// [`SegmentedSealChainLog`] — **ZERO** daily full-file rewrites (`[S2-EXIST-5]`).
    fn prune(&mut self) {
        let Some(last) = self.last().map(|l| l.header.epoch.0) else {
            return;
        };
        let prunable_limit = last.saturating_sub(RECENT_SEALS_KEPT);
        let interval = self.interval();
        let handovers_ready: Vec<u64> = self
            .handover_epochs
            .range(..=prunable_limit)
            .copied()
            .filter(|&cp| cp >= interval)
            .collect();

        let mut pruned_any = false;
        for next_cp in handovers_ready {
            // Upgrade the checkpoint's stored record from `Certified + pending_handover` to
            // standalone `SealProof::Handover` once it crosses behind `prunable_limit`.
            let needs_upgrade = self.seg_log.lock().is_ok_and(|g| {
                g.kind_of(next_cp)
                    .is_some_and(|k| k != SealChainRecordKind::HandoverLink)
            });
            if needs_upgrade && let Some((mut link, Some(ho))) = self.load_record_from_seg(next_cp)
            {
                link.proof = SealProof::Handover(ho);
                let (flags, payload) = encode_seg_link_payload(&link, None);
                if let Ok(mut guard) = self.seg_log.lock()
                    && guard
                        .append_record(next_cp, SealChainRecordKind::HandoverLink, flags, &payload)
                        .is_ok()
                {
                    if self.hot_links.contains_key(&next_cp) {
                        self.hot_links.insert(next_cp, link);
                    }
                    pruned_any = true;
                }
            }
            let prev_cp = next_cp - interval;
            if let Ok(mut guard) = self.seg_log.lock()
                && let Ok(removed) = guard.prune_interior_range(prev_cp, next_cp)
                && removed > 0
            {
                self.hot_links
                    .retain(|&ep, _| ep <= prev_cp || ep >= next_cp);
                pruned_any = true;
            }
        }
        if pruned_any {
            self.bound_validator_bundles();
            let _ = self.persist_bundles();
        }
    }

    fn bound_validator_bundles(&mut self) {
        if self.bundles.len() <= MAX_STORED_VALIDATOR_BUNDLES {
            return;
        }
        let mut keep: BTreeSet<Address> = BTreeSet::new();
        if let Some(g) = &self.genesis_link {
            for (addr, _, _) in &g.next_committee {
                keep.insert(*addr);
            }
        }
        for link in self.hot_links.values() {
            for (addr, _, _) in &link.next_committee {
                keep.insert(*addr);
            }
        }
        self.bundles.retain(|addr, _| keep.contains(addr));
    }

    /// Keeps `bundle` if it belongs to a member of a hot/recent committee in the chain whose key
    /// the chain lacks (learnt after the seal that elected the member was recorded).
    pub(super) fn learn_bundle(&mut self, bundle: &HybridKeyBundle) {
        let address = bundle_address(bundle);
        if self.bundles.contains_key(&address) {
            return;
        }
        let in_recent = self
            .hot_links
            .values()
            .rev()
            .chain(self.genesis_link.iter())
            .any(|link| {
                link.next_committee
                    .iter()
                    .any(|(member, _, _)| *member == address)
            });
        if !in_recent {
            return;
        }
        self.bundles.insert(address, bundle.clone());
        self.bound_validator_bundles();
        let _ = self.persist_bundles();
    }

    /// Durably stores a verified Suite-`0x04` recursive light-client checkpoint anchor
    /// (`[S2-EXIST-5]`, `[S5-E6]`).
    #[allow(dead_code)]
    pub(super) fn store_recursive_checkpoint_anchor(
        &self,
        anchor: RecursiveCheckpointAnchorRecord,
    ) -> io::Result<()> {
        let mut guard = self
            .seg_log
            .lock()
            .map_err(|_| io::Error::other("seal_chain seg_log lock poisoned"))?;
        guard.store_recursive_checkpoint_anchor(anchor)
    }

    /// Returns the highest-epoch verified Suite-`0x04` recursive checkpoint anchor stored.
    #[allow(dead_code)]
    pub(super) fn latest_recursive_checkpoint_anchor(
        &self,
    ) -> Option<RecursiveCheckpointAnchorRecord> {
        let guard = self.seg_log.lock().ok()?;
        guard.latest_recursive_checkpoint_anchor().cloned()
    }

    /// Resolves the best verified Suite-`0x04` recursive checkpoint anchor covering `from_epoch`
    /// through `to_epoch` (backs `NodeRpcRequest::GetRecursiveCheckpoint`, tag `253`).
    pub(super) fn find_recursive_checkpoint_anchor(
        &self,
        from_epoch: u64,
        to_epoch: Option<u64>,
    ) -> Option<RecursiveCheckpointAnchorRecord> {
        let guard = self.seg_log.lock().ok()?;
        guard
            .find_recursive_checkpoint_anchor(from_epoch, to_epoch)
            .cloned()
    }

    /// Compacts historical seal/handover entries strictly behind a verified Suite-`0x04`
    /// recursive checkpoint anchor so Year-1,000 chain sync stays `< 1 MB` (`[S2-EXIST-5]`).
    #[allow(dead_code)]
    pub(super) fn compact_behind_recursive_anchor(
        &mut self,
        anchor_to_epoch: u64,
        keep_genesis: bool,
    ) -> io::Result<u64> {
        let removed = {
            let mut guard = self
                .seg_log
                .lock()
                .map_err(|_| io::Error::other("seal_chain seg_log lock poisoned"))?;
            guard.compact_behind_recursive_anchor(anchor_to_epoch, keep_genesis)?
        };
        self.hot_links
            .retain(|&ep, _| (keep_genesis && ep == 0) || ep >= anchor_to_epoch);
        self.handover_epochs
            .retain(|&ep| (keep_genesis && ep == 0) || ep >= anchor_to_epoch);
        if !keep_genesis && anchor_to_epoch > 0 {
            self.genesis_link = None;
        }
        Ok(removed)
    }

    /// Replaces the chain with `links` (checked by the caller from a point this node trusted)
    /// once the node adopted the state taken right after the last of them, whose attested
    /// commitment is `commitment`.
    pub(super) fn adopt(
        &mut self,
        data_dir: &Path,
        links: Vec<SealLink>,
        commitment: xcr_primitives::StateCommitment,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> io::Result<()> {
        let first_adopted = links.first().map_or(0, |l| l.header.epoch.0);
        if first_adopted == 0 {
            // Replacing from Epoch 0 (e.g. rival genesis convergence `[LB-2]`): truncate all
            // prior provisional epochs so the adopted chain is cleanly canonical.
            self.truncate_from_epoch(EpochId(0))?;
        } else if let Some(last_adopted) = links.last().map(|l| l.header.epoch.0) {
            self.truncate_from_epoch(EpochId(last_adopted))?;
        }
        for link in links {
            let epoch = link.header.epoch.0;
            let kind = record_kind_for_link(&link);
            let (flags, payload) = encode_seg_link_payload(&link, None);
            {
                let mut guard = self
                    .seg_log
                    .lock()
                    .map_err(|_| io::Error::other("seal_chain seg_log lock poisoned"))?;
                guard.append_record(epoch, kind, flags, &payload)?;
            }
            if matches!(link.proof, SealProof::Handover(_)) {
                self.handover_epochs.insert(epoch);
            }
            if epoch == 0 {
                self.genesis_link = Some(link.clone());
            }
            self.hot_links.insert(epoch, link);
        }
        self.trim_hot_links();
        for (address, bundle) in bundles {
            self.bundles
                .entry(*address)
                .or_insert_with(|| bundle.clone());
        }
        self.bound_validator_bundles();
        self.persist_bundles()?;
        self.prune();
        self.note_commitment(data_dir, commitment);
        Ok(())
    }

    /// Notes the commitment this node attested for the state it held right after applying the last
    /// seal, durably on disk, so a restarted validator still attests it.
    pub(super) fn note_commitment(
        &mut self,
        data_dir: &Path,
        commitment: xcr_primitives::StateCommitment,
    ) {
        self.last_commitment = commitment;
        if let Some(link) = self.last() {
            save_last_commitment(data_dir, link.header.epoch, commitment);
        }
    }
}

/// Persists `commitment` to `seal_chain_root.bin` (`40B`, `57B`, or `73B`).
fn save_last_commitment(
    data_dir: &Path,
    epoch: EpochId,
    commitment: xcr_primitives::StateCommitment,
) {
    let out = encode_seal_chain_root(epoch, commitment);
    let _ = xcr_durable_fs::replace_file_durably(&data_dir.join(SEAL_CHAIN_ROOT_FILE), &out);
}

fn load_last_commitment(data_dir: &Path) -> Option<(EpochId, xcr_primitives::StateCommitment)> {
    let bytes = fs::read(data_dir.join(SEAL_CHAIN_ROOT_FILE)).ok()?;
    decode_seal_chain_root(&bytes)
}
