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
    ChainTip, EpochWorkWitness, SealLink, SealProof, checkpoint_interval, is_checkpoint,
};
pub(super) use xcr_epoch_kernel::snapshot_commitment::{bundle_address, item_link, link_item};
pub(super) use xcr_state::disk_formats::SEAL_CHAIN_FILE;
use xcr_state::disk_formats::{
    SEAL_CHAIN_ENTRY_HANDOVER, SEAL_CHAIN_ENTRY_LINK, SEAL_CHAIN_ENTRY_NONE, SEAL_CHAIN_MAGIC,
    SEAL_CHAIN_ROOT_FILE, VALIDATOR_BUNDLES_FILE, decode_seal_chain_record, decode_seal_chain_root,
    decode_validator_bundles_envelope, encode_seal_chain_root, encode_validator_bundles_envelope,
};
use xcr_wal_store::{
    RecursiveCheckpointAnchorRecord, SEAL_INDEX_FILE_NAME, SealChainRecordKind,
    SegmentedSealChainConfig, SegmentedSealChainLog, SegmentedSealChainStats,
};
use xcr_wire_protocol::release_wire::{
    CHECKPOINT_SEAL_EXT_MAGIC, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS, PRE_SUNSET_ROTATION_EXT_MAGIC,
    PreSunsetAnchor, ReleaseAuthorityCheckpoint,
};
use xcr_wire_protocol::{
    SyncEpochWorkWitness, decode_convergence_witnesses as wire_decode_convergence_witnesses,
    decode_release_authority_anchors as wire_decode_release_authority_anchors,
    encode_convergence_witnesses as wire_encode_convergence_witnesses,
    encode_release_authority_anchors as wire_encode_release_authority_anchors,
};

/// Durable sidecar inside `seal_chain_seg/` preserving BFT-certified `(prev_link, anchor_link)`
/// pairs whose headers commit to a pre-sunset founder rotation (`XCRP`) or compacted release
/// authority checkpoint (`XCRC`), surviving Year-10+ interior seal pruning (`RB3-HIGH-05`).
const RELEASE_AUTHORITY_ANCHORS_FILE: &str = "release_authority_anchors.bin";
const MAX_PRESERVED_RELEASE_ANCHORS: usize = 16;

/// Durable bounded sidecar inside `seal_chain_seg/` persisting verified Genesis Convergence Window
/// [`EpochWorkWitness`] entries across node restarts (`RB5-HIGH-01`). Automatically pruned and
/// deleted once `active_epoch > genesis_convergence_epochs`.
const CONVERGENCE_WITNESSES_FILE: &str = "convergence_witnesses.bin";

/// Durable bounded sidecar inside `seal_chain_seg/` persisting each sealed epoch's true
/// `LedgerState::state_merkle_root()` distinctly from `SealSnapshot.root`
/// (`attested_snapshot_commitment`, `CR-13`).
const SEALED_STATE_ROOTS_FILE: &str = "sealed_state_roots.bin";
const SEALED_STATE_ROOTS_MAGIC: [u8; 8] = *b"XCRSSR01";
const MAX_SEALED_STATE_ROOTS: usize = 256;

/// Subdirectory holding the append-only, segmented, indexed seal-chain store (`[S2-EXIST-5]`).
pub(super) const SEAL_CHAIN_SEG_DIR: &str = "seal_chain_seg";

/// Segmented record payload flag: record payload ends with an attached pending `HandoverCertificate`
/// (used only during the short `RECENT_SEALS_KEPT` window before the checkpoint's proof upgrades
/// to `SealProof::Handover`).
const FLAG_HAS_PENDING_HANDOVER: u8 = 0x01;

/// Seals after the last fully handed-over checkpoint that are always kept whole: the seals the
/// snapshots a node serves were taken after, and the one after each.
pub(super) const RECENT_SEALS_KEPT: u64 = 3;

/// Maximum number of recent [`SealLink`]s kept hot in RAM (Epoch 0 is always held separately in
/// `genesis_link`, and older checkpoints are read directly from [`SegmentedSealChainLog`] in `O(1)`).
const HOT_SEAL_LINKS_KEPT: usize = 64;

/// Maximum number of hybrid validator key bundles kept hot in `SealChainStore::bundles` RAM
/// (`DA-C3 F-05`); historical checkpoint validator bundles evicted past this cap remain
/// immediately retrievable in `O(1)` from `validator_bundles/` on disk without exclusive lock
/// contention.
const MAX_STORED_VALIDATOR_BUNDLES: usize = 4_096;

/// Subdirectory inside `seal_chain_seg/` holding the lock-free 256-bucket sharded validator
/// bundle archive (`validator_bundles/<aa>/<hex>.bin`, `DA-C3 F-05`) so 1,000 years of historical
/// checkpoint validator bundles never pin unbounded RAM, never do `O(years)` disk seeks, and
/// allow concurrent read-only `SealChainStore::open` checks.
const VALIDATOR_BUNDLES_ARCHIVE_DIR: &str = "validator_bundles";
const MAX_SINGLE_BUNDLE_FILE_BYTES: u64 = 64 * 1024;

/// Durable bounded sidecar inside `seal_chain_seg/` persisting consensus-committed RPO-256
/// committee roots across restarts (`DA-C3 F-05`).
pub(super) const TRUSTED_RPO_ROOTS_FILE: &str = "trusted_rpo_roots.bin";

fn collect_link_bundle_addrs(
    link: &SealLink,
    pending_ho: Option<&HandoverCertificate>,
    out: &mut BTreeSet<Address>,
) {
    for (addr, _, _) in &link.next_committee {
        out.insert(*addr);
    }
    match &link.proof {
        SealProof::Certified(cert) => {
            for p in &cert.precommits {
                out.insert(p.validator);
            }
        }
        SealProof::Handover(ho) => {
            for s in &ho.signatures {
                out.insert(s.validator);
            }
        }
        SealProof::Genesis(_) => {}
    }
    if let Some(ho) = pending_ho {
        for s in &ho.signatures {
            out.insert(s.validator);
        }
    }
}

fn bundle_archive_path(seg_dir: &Path, addr: &Address) -> PathBuf {
    let bytes = addr.as_bytes();
    let bucket = format!("{:02x}", bytes[0]);
    let mut name = String::with_capacity(68);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut name, "{b:02x}");
    }
    name.push_str(".bin");
    seg_dir
        .join(VALIDATOR_BUNDLES_ARCHIVE_DIR)
        .join(bucket)
        .join(name)
}

fn parse_archive_bundle_filename(name: &str) -> Option<Address> {
    let hex = name.strip_suffix(".bin")?;
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Address::from_bytes(bytes))
}

fn persist_single_bundle_to_archive(
    seg_dir: &Path,
    addr: &Address,
    bundle: &HybridKeyBundle,
) -> io::Result<()> {
    // [RC-CORE-2-10]: Verify `bundle_address(bundle) == *addr` BEFORE writing so mismatched or
    // forged entries can never pollute the disk archive!
    if bundle_address(bundle) != *addr {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "validator bundle address mismatch",
        ));
    }
    let bytes = addr.as_bytes();
    let bucket = format!("{:02x}", bytes[0]);
    let archive_root = seg_dir.join(VALIDATOR_BUNDLES_ARCHIVE_DIR);
    let bucket_dir = archive_root.join(&bucket);
    let path = bundle_archive_path(seg_dir, addr);
    // [RC-CORE-2-10]: Refuse symlinks/reparse points on BOTH parent directories (`validator_bundles`
    // and `validator_bundles/<aa>`) AND target file BEFORE `create_dir_all` / `replace_file_durably`!
    for check in [&archive_root, &bucket_dir, &path] {
        if matches!(xcr_durable_fs::is_symlink_or_reparse(check), Ok(true)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to follow symlink or reparse point in validator_bundles archive: {}",
                    check.display()
                ),
            ));
        }
    }
    if archive_root.exists() && !archive_root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "validator_bundles archive root is not a directory",
        ));
    }
    if bucket_dir.exists() && !bucket_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "validator_bundles bucket path is not a directory",
        ));
    }
    if path.exists() {
        return Ok(());
    }
    fs::create_dir_all(&bucket_dir)?;
    // Re-check bucket dir after creation against concurrent swap before writing.
    if matches!(xcr_durable_fs::is_symlink_or_reparse(&bucket_dir), Ok(true)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to follow symlinked validator_bundles bucket directory",
        ));
    }
    let encoded = encode_single_bundle(bundle)?;
    xcr_durable_fs::replace_file_durably(&path, &encoded)
}

fn read_single_bundle_from_archive(seg_dir: &Path, addr: &Address) -> Option<HybridKeyBundle> {
    let path = bundle_archive_path(seg_dir, addr);
    let raw = xcr_durable_fs::read_regular_nofollow(&path, MAX_SINGLE_BUNDLE_FILE_BYTES).ok()?;
    let bundle = decode_single_bundle(&raw)?;
    (bundle_address(&bundle) == *addr).then_some(bundle)
}

fn encode_single_bundle(bundle: &HybridKeyBundle) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(2_048);
    SyncItem::ValidatorKeyBundle(bundle.clone())
        .try_encode_into(&mut buf)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("encode validator bundle: {e:?}"),
            )
        })?;
    Ok(buf)
}

fn decode_single_bundle(bytes: &[u8]) -> Option<HybridKeyBundle> {
    let mut at = 0usize;
    let SyncItem::ValidatorKeyBundle(bundle) = SyncItem::decode_from(bytes, &mut at)? else {
        return None;
    };
    (at == bytes.len()).then_some(bundle)
}

/// Extracts a consensus-committed non-zero 32-byte RPO-256 committee root from
/// `header.extensions` using the canonical structured TLV walker in `xcr-wire-protocol`
/// (`DA-C3 F-05`).
pub(super) fn extract_rpo_committee_root_ext(header: &SealHeader) -> Option<Hash32> {
    xcr_wire_protocol::p2p::extract_rpo_committee_root_ext(header)
}

/// Encodes a canonical 40-byte structured TLV `XCRR` extension entry for `SealHeader.extensions`
/// via `xcr-wire-protocol` (`DA-C3 F-05`).
#[cfg(test)]
pub(super) fn encode_rpo_committee_root_ext(root: Hash32) -> [u8; 40] {
    xcr_wire_protocol::p2p::encode_rpo_committee_root_ext_tlv(root)
}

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
    /// Bounded hot RAM cache of hybrid validator key bundles (`<= max_hot_bundles`, `DA-C3 F-05`).
    /// Evicted historical checkpoint bundles remain permanently indexed on disk in
    /// `validator_bundles/<aa>/<hex>.bin` and are retrieved via [`Self::get_bundle`].
    pub(super) bundles: BTreeMap<Address, HybridKeyBundle>,
    /// FIFO arrival order for bounding hot RAM `bundles`.
    bundles_order: VecDeque<Address>,
    /// Strictly enforced RAM cap on `bundles` (defaults to [`MAX_STORED_VALIDATOR_BUNDLES`]).
    max_hot_bundles: usize,
    /// The commitment this node attested for the state it held right after the last seal.
    last_commitment: xcr_primitives::StateCommitment,
    /// Verified [`EpochWorkWitness`] entries retained for certified epochs inside the Genesis
    /// Convergence Window (`1..=genesis_convergence_epochs`, at most 60 entries) so
    /// `replace_chain_if_better_with_witnesses_at` scores true cumulative witnessed PoNC work
    /// (`RB3-CRIT-05`).
    convergence_witnesses: BTreeMap<EpochId, EpochWorkWitness>,
    /// Preserved `(prev_link, anchor_link)` pairs carrying `XCRP` (`PreSunsetAnchor`) or `XCRC`
    /// (`ReleaseAuthorityCheckpoint`) extensions so Year-10+ restarts retain rotated release
    /// authority even after interior seals behind handovers are pruned (`RB3-HIGH-05`).
    preserved_release_anchors: Vec<(SealLink, SealLink)>,
    /// True `LedgerState::state_merkle_root()` captured immediately after each sealed epoch
    /// (`CR-13`), persisted separately from `attested_snapshot_commitment` (`seal_chain_root.bin`).
    sealed_state_roots: BTreeMap<EpochId, Hash32>,
}

fn link_has_release_authority_ext(link: &SealLink) -> bool {
    matches!(link.proof, SealProof::Certified(_))
        && link
            .header
            .extensions
            .windows(36)
            .any(|w| w[..4] == PRE_SUNSET_ROTATION_EXT_MAGIC || w[..4] == CHECKPOINT_SEAL_EXT_MAGIC)
}

fn epoch_witness_to_wire(w: &EpochWorkWitness) -> SyncEpochWorkWitness {
    SyncEpochWorkWitness {
        ops: w.ops.clone(),
        reserves: w.reserves.clone(),
        settled_fees: w.settled_fees,
        shares: w.shares.clone(),
        trailing_fee_ems_after_bits: w.trailing_fee_ems_after_bits,
        prev_difficulty_q8: w.prev_difficulty_q8,
        prev_seal_shares: w.prev_seal_shares.clone(),
        silent_intervals: w.silent_intervals,
    }
}

fn wire_to_epoch_witness(w: SyncEpochWorkWitness) -> EpochWorkWitness {
    EpochWorkWitness {
        ops: w.ops,
        reserves: w.reserves,
        settled_fees: w.settled_fees,
        shares: w.shares,
        trailing_fee_ems_after_bits: w.trailing_fee_ems_after_bits,
        prev_difficulty_q8: w.prev_difficulty_q8,
        prev_seal_shares: w.prev_seal_shares,
        silent_intervals: w.silent_intervals,
    }
}

fn encode_preserved_release_anchors(pairs: &[(SealLink, SealLink)]) -> Option<Vec<u8>> {
    let wire_pairs: Vec<(SyncItem, SyncItem)> = pairs
        .iter()
        .take(MAX_PRESERVED_RELEASE_ANCHORS)
        .map(|(prev, anchor)| (link_item(prev), link_item(anchor)))
        .collect();
    wire_encode_release_authority_anchors(&wire_pairs).ok()
}

fn decode_preserved_release_anchors(bytes: &[u8]) -> Option<Vec<(SealLink, SealLink)>> {
    let wire_pairs = wire_decode_release_authority_anchors(bytes).ok()?;
    let mut pairs = Vec::with_capacity(wire_pairs.len());
    for (prev_item, anchor_item) in wire_pairs {
        let prev = item_link(prev_item)?;
        let anchor = item_link(anchor_item)?;
        if prev.header.epoch.0.checked_add(1) == Some(anchor.header.epoch.0)
            && link_has_release_authority_ext(&anchor)
        {
            pairs.push((prev, anchor));
        }
    }
    Some(pairs)
}

fn encode_convergence_witnesses(
    witnesses: &BTreeMap<EpochId, EpochWorkWitness>,
    max_window_epochs: u64,
) -> Option<Vec<u8>> {
    let wire_map: BTreeMap<EpochId, SyncEpochWorkWitness> = witnesses
        .iter()
        .map(|(&ep, w)| (ep, epoch_witness_to_wire(w)))
        .collect();
    wire_encode_convergence_witnesses(&wire_map, max_window_epochs).ok()
}

fn decode_convergence_witnesses(
    bytes: &[u8],
    max_window_epochs: u64,
) -> Option<BTreeMap<EpochId, EpochWorkWitness>> {
    let wire_map = wire_decode_convergence_witnesses(bytes, max_window_epochs).ok()?;
    Some(
        wire_map
            .into_iter()
            .filter(|(ep, _)| *ep > EpochId(0) && ep.0 <= max_window_epochs)
            .map(|(ep, w)| (ep, wire_to_epoch_witness(w)))
            .collect(),
    )
}

fn encode_sealed_state_roots(roots: &BTreeMap<EpochId, Hash32>) -> Vec<u8> {
    let count = roots.len().min(MAX_SEALED_STATE_ROOTS);
    let mut out = Vec::with_capacity(12 + count * 40 + 32);
    out.extend_from_slice(&SEALED_STATE_ROOTS_MAGIC);
    out.extend_from_slice(&(count as u32).to_le_bytes());
    for (&ep, root) in roots.iter().rev().take(MAX_SEALED_STATE_ROOTS).rev() {
        out.extend_from_slice(&ep.0.to_le_bytes());
        out.extend_from_slice(root.as_bytes());
    }
    let checksum = xcr_crypto::sha3_256(&out);
    out.extend_from_slice(&checksum);
    out
}

fn decode_sealed_state_roots(bytes: &[u8]) -> Option<BTreeMap<EpochId, Hash32>> {
    if bytes.len() < 12 + 32 || bytes[..8] != SEALED_STATE_ROOTS_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let body_len = 12usize.checked_add(count.checked_mul(40)?)?;
    if count > MAX_SEALED_STATE_ROOTS || bytes.len() != body_len.checked_add(32)? {
        return None;
    }
    let expected_checksum = xcr_crypto::sha3_256(&bytes[..body_len]);
    if bytes[body_len..] != expected_checksum {
        return None;
    }
    let mut out = BTreeMap::new();
    let mut at = 12usize;
    for _ in 0..count {
        let ep = u64::from_le_bytes(bytes[at..at + 8].try_into().ok()?);
        let root: [u8; 32] = bytes[at + 8..at + 40].try_into().ok()?;
        at += 40;
        let h = Hash32::from_bytes(root);
        if h != Hash32::ZERO {
            out.insert(EpochId(ep), h);
        }
    }
    Some(out)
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
) -> io::Result<(u8, Vec<u8>)> {
    let mut out = Vec::with_capacity(256);
    link_item(link).try_encode_into(&mut out).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("encode seal link: {e:?}"),
        )
    })?;
    let flags = if let Some(ho) = pending_handover {
        ho.encode_into(&mut out);
        FLAG_HAS_PENDING_HANDOVER
    } else {
        0
    };
    Ok((flags, out))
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

fn encode_bundles_file(bundles: &BTreeMap<Address, HybridKeyBundle>) -> io::Result<Vec<u8>> {
    let mut encoded_bundles = Vec::with_capacity(bundles.len() * 256);
    for bundle in bundles.values() {
        SyncItem::ValidatorKeyBundle(bundle.clone())
            .try_encode_into(&mut encoded_bundles)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("encode validator bundle: {e:?}"),
                )
            })?;
    }
    Ok(encode_validator_bundles_envelope(
        bundles.len() as u32,
        &encoded_bundles,
    ))
}

fn decode_bundles_file(bytes: &[u8]) -> Option<BTreeMap<Address, HybridKeyBundle>> {
    let (count_u32, body) = decode_validator_bundles_envelope(bytes).ok()?;
    let count = count_u32 as usize;
    if count > MAX_STORED_VALIDATOR_BUNDLES.saturating_mul(4) {
        return None;
    }
    let mut at = 0usize;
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
/// `SealChainStore::prune` has dropped them.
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
                let (flags, payload) = encode_seg_link_payload(link, pending)?;
                seg_log.append_record(*ep, record_kind_for_link(link), flags, &payload)?;
            }
            if !bundles.is_empty() {
                let encoded = encode_bundles_file(&bundles)?;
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

        let preserved_release_anchors = match fs::read(seg_dir.join(RELEASE_AUTHORITY_ANCHORS_FILE))
        {
            Ok(raw) => decode_preserved_release_anchors(&raw).unwrap_or_default(),
            Err(_) => Vec::new(),
        };

        // [RB5-HIGH-01]: Load persisted Genesis Convergence Window `EpochWorkWitness`es when still
        // inside the convergence window, truncating any tail `>= active_epoch`; delete the sidecar
        // once `active_epoch > genesis_convergence_epochs`.
        let conv_window = network.genesis_convergence_epochs();
        let conv_path = seg_dir.join(CONVERGENCE_WITNESSES_FILE);
        let mut convergence_witnesses = BTreeMap::new();
        let mut conv_dirty = false;
        if conv_window == 0 || active_epoch.0 > conv_window {
            let _ = fs::remove_file(&conv_path);
        } else if let Ok(raw) = fs::read(&conv_path)
            && let Some(mut loaded) = decode_convergence_witnesses(&raw, conv_window)
        {
            let before = loaded.len();
            loaded.retain(|&ep, _| ep > EpochId(0) && ep < active_epoch && ep.0 <= conv_window);
            if loaded.len() != before {
                conv_dirty = true;
            }
            convergence_witnesses = loaded;
        }

        let mut ssr_dirty = false;
        let mut sealed_state_roots = match fs::read(seg_dir.join(SEALED_STATE_ROOTS_FILE)) {
            Ok(raw) => match decode_sealed_state_roots(&raw) {
                Some(loaded) => loaded,
                None => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "seal_chain",
                        "discarding corrupted/checksum-mismatched sealed_state_roots.bin",
                    );
                    ssr_dirty = true;
                    BTreeMap::new()
                }
            },
            Err(_) => BTreeMap::new(),
        };
        let ssr_before = sealed_state_roots.len();
        sealed_state_roots.retain(|&ep, _| ep < active_epoch);
        if sealed_state_roots.len() != ssr_before {
            ssr_dirty = true;
        }

        // Seed sharded `validator_bundles/` archive with any loaded/migrated bundles so historical
        // lookups always work even after hot RAM eviction (`DA-C3 F-05`).
        for (addr, bundle) in &bundles {
            persist_single_bundle_to_archive(&seg_dir, addr, bundle)?;
        }
        let bundles_order: VecDeque<Address> = bundles.keys().copied().collect();

        let mut store = Self {
            seg_dir,
            chain,
            network,
            seg_log: Mutex::new(seg_log),
            genesis_link,
            hot_links,
            handover_epochs,
            bundles,
            bundles_order,
            max_hot_bundles: MAX_STORED_VALIDATOR_BUNDLES,
            last_commitment: xcr_primitives::StateCommitment::v1(Hash32::ZERO),
            convergence_witnesses,
            preserved_release_anchors,
            sealed_state_roots,
        };
        store.bound_validator_bundles();
        if conv_dirty {
            store.persist_convergence_witnesses();
        }
        if ssr_dirty {
            store.persist_sealed_state_roots();
        }
        if let Some((epoch, commitment)) = load_last_commitment(data_dir)
            && store.last().is_some_and(|l| l.header.epoch == epoch)
        {
            store.last_commitment = commitment;
        }
        Ok(store)
    }

    fn persist_convergence_witnesses(&self) {
        let path = self.seg_dir.join(CONVERGENCE_WITNESSES_FILE);
        if self.convergence_witnesses.is_empty() {
            let _ = fs::remove_file(&path);
            return;
        }
        let max_window = self.network.genesis_convergence_epochs().max(1);
        if let Some(encoded) = encode_convergence_witnesses(&self.convergence_witnesses, max_window)
        {
            let _ = xcr_durable_fs::replace_file_durably(&path, &encoded);
        }
    }

    fn persist_sealed_state_roots(&self) {
        let path = self.seg_dir.join(SEALED_STATE_ROOTS_FILE);
        if self.sealed_state_roots.is_empty() {
            let _ = fs::remove_file(&path);
            return;
        }
        let encoded = encode_sealed_state_roots(&self.sealed_state_roots);
        if let Err(err) = xcr_durable_fs::replace_file_durably(&path, &encoded) {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "seal_chain",
                &format!("failed to persist sealed_state_roots.bin: {err}"),
            );
        }
    }

    /// Persists the real `LedgerState::state_merkle_root()` immediately after sealing `epoch`
    /// (`CR-13`), kept strictly distinct from `SealSnapshot.root` (`attested_snapshot_commitment`).
    pub(super) fn note_sealed_state_root(&mut self, epoch: EpochId, state_root: Hash32) {
        if state_root == Hash32::ZERO {
            return;
        }
        self.sealed_state_roots.insert(epoch, state_root);
        while self.sealed_state_roots.len() > MAX_SEALED_STATE_ROOTS {
            let Some(&oldest) = self.sealed_state_roots.keys().next() else {
                break;
            };
            self.sealed_state_roots.remove(&oldest);
        }
        self.persist_sealed_state_roots();
    }

    /// Returns the persisted true `LedgerState::state_merkle_root()` for sealed `epoch` (`CR-13`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn sealed_state_root(&self, epoch: EpochId) -> Option<Hash32> {
        self.sealed_state_roots.get(&epoch).copied()
    }

    /// Returns the chain domain bound to this store.
    pub(super) fn chain_domain(&self) -> ChainDomain {
        self.chain
    }

    /// Returns the network profile bound to this store (`RB1-E1`).
    pub(super) fn network(&self) -> NetworkProfile {
        self.network
    }

    /// Records a verified [`EpochWorkWitness`] for a certified epoch inside the Genesis
    /// Convergence Window and persists it durably so restarts keep convergence-window proof
    /// of cumulative PoNC work (`RB3-CRIT-05`, `RB5-HIGH-01`).
    pub(super) fn record_convergence_witness(&mut self, epoch: EpochId, witness: EpochWorkWitness) {
        let window = self.network.genesis_convergence_epochs();
        if epoch == EpochId(0) || window == 0 || epoch.0 > window {
            return;
        }
        self.convergence_witnesses.insert(epoch, witness);
        while self.convergence_witnesses.len() > window as usize {
            let Some(&oldest) = self.convergence_witnesses.keys().next() else {
                break;
            };
            self.convergence_witnesses.remove(&oldest);
        }
        self.persist_convergence_witnesses();
    }

    /// Borrows retained verified [`EpochWorkWitness`] entries for convergence-window certified
    /// epochs (`RB3-CRIT-05`).
    pub(super) fn convergence_witnesses(&self) -> &BTreeMap<EpochId, EpochWorkWitness> {
        &self.convergence_witnesses
    }

    /// Persists a verified `(prev_link, anchor_link)` pair carrying `XCRP` / `XCRC` release
    /// authority extensions so Year-10+ restarts survive interior seal pruning (`RB3-HIGH-05`).
    fn preserve_release_authority_anchor(&mut self, prev: SealLink, anchor: SealLink) {
        if prev.header.epoch.0.checked_add(1) != Some(anchor.header.epoch.0)
            || !link_has_release_authority_ext(&anchor)
        {
            return;
        }
        if self
            .preserved_release_anchors
            .iter()
            .any(|(_, existing)| existing.header.epoch == anchor.header.epoch)
        {
            return;
        }
        if self.preserved_release_anchors.len() >= MAX_PRESERVED_RELEASE_ANCHORS {
            self.preserved_release_anchors.remove(0);
        }
        self.preserved_release_anchors.push((prev, anchor));
        if let Some(encoded) = encode_preserved_release_anchors(&self.preserved_release_anchors) {
            let _ = xcr_durable_fs::replace_file_durably(
                &self.seg_dir.join(RELEASE_AUTHORITY_ANCHORS_FILE),
                &encoded,
            );
        }
    }

    fn committee_with_bundles(
        &self,
        prev_link: &SealLink,
        extra_bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> QuorumCommittee {
        let mut committee = prev_link.elected_committee();
        for member in committee.members_missing_key_bundles() {
            if let Some(bundle) = self
                .get_bundle(&member)
                .or_else(|| extra_bundles.get(&member).cloned())
            {
                committee.attach_key_bundle(&bundle);
            }
        }
        committee
    }

    /// Locates the latest BFT-certified pre-sunset [`PreSunsetAnchor`] (`XCRP` extension at
    /// `epoch < FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`) and its certifying [`QuorumCommittee`] from
    /// retained `seal_chain` links or preserved Year-10+ anchor pairs (`RB3-HIGH-05`).
    pub(super) fn find_pre_sunset_anchor(
        &self,
        extra_bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Option<(PreSunsetAnchor, QuorumCommittee)> {
        let check_pair =
            |prev: &SealLink, link: &SealLink| -> Option<(PreSunsetAnchor, QuorumCommittee)> {
                if link.header.epoch.0 == 0
                    || link.header.epoch.0 >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
                    || prev.header.epoch.0.checked_add(1) != Some(link.header.epoch.0)
                {
                    return None;
                }
                let SealProof::Certified(cert) = &link.proof else {
                    return None;
                };
                if !link
                    .header
                    .extensions
                    .windows(36)
                    .any(|w| w[..4] == PRE_SUNSET_ROTATION_EXT_MAGIC)
                {
                    return None;
                }
                let committee = self.committee_with_bundles(prev, extra_bundles);
                let seal_id = PreSunsetAnchor::seal_header_id(&self.chain, &link.header);
                if cert.epoch == link.header.epoch
                    && cert.seal_id == seal_id
                    && cert.verify(&self.chain, &committee)
                {
                    Some((
                        PreSunsetAnchor {
                            header: link.header.clone(),
                            certificate: cert.clone(),
                        },
                        committee,
                    ))
                } else {
                    None
                }
            };

        // 1. Check live retained links first (anchored directly in `seal_chain`).
        for ep in self.retained_epochs().into_iter().rev() {
            if ep == 0 || ep >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS {
                continue;
            }
            if let (Some(link), Some(prev)) = (self.get(EpochId(ep)), self.get(EpochId(ep - 1)))
                && let Some(found) = check_pair(&prev, &link)
            {
                return Some(found);
            }
        }
        // 2. Fallback to preserved certified pairs captured before interior seal pruning.
        for (prev, link) in self.preserved_release_anchors.iter().rev() {
            if let Some(found) = check_pair(prev, link) {
                return Some(found);
            }
        }
        None
    }

    /// Locates the BFT-certified `(SealHeader, SealCertificate, QuorumCommittee)` committing to
    /// `checkpoint_digest` (`XCRC` extension) for `NodeSwarmUpdater::open_with_sealed_checkpoint`
    /// (`RB3-HIGH-05`).
    pub(super) fn find_sealed_authority_checkpoint(
        &self,
        extra_bundles: &BTreeMap<Address, HybridKeyBundle>,
        checkpoint_digest: &Hash32,
    ) -> Option<(SealHeader, xcr_consensus::SealCertificate, QuorumCommittee)> {
        let check_pair = |prev: &SealLink, link: &SealLink| {
            if prev.header.epoch.0.checked_add(1) != Some(link.header.epoch.0) {
                return None;
            }
            let SealProof::Certified(cert) = &link.proof else {
                return None;
            };
            if !ReleaseAuthorityCheckpoint::header_commits_checkpoint(
                &link.header,
                checkpoint_digest,
            ) {
                return None;
            }
            let committee = self.committee_with_bundles(prev, extra_bundles);
            let seal_id = PreSunsetAnchor::seal_header_id(&self.chain, &link.header);
            if cert.epoch == link.header.epoch
                && cert.seal_id == seal_id
                && cert.verify(&self.chain, &committee)
            {
                Some((link.header.clone(), cert.clone(), committee))
            } else {
                None
            }
        };

        for ep in self.retained_epochs().into_iter().rev() {
            if ep == 0 {
                continue;
            }
            if let (Some(link), Some(prev)) = (self.get(EpochId(ep)), self.get(EpochId(ep - 1)))
                && let Some(found) = check_pair(&prev, &link)
            {
                return Some(found);
            }
        }
        for (prev, link) in self.preserved_release_anchors.iter().rev() {
            if let Some(found) = check_pair(prev, link) {
                return Some(found);
            }
        }
        None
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

    /// Returns `seg_dir` for companion durability sidecars (`trusted_rpo_roots.bin`).
    pub(super) fn seg_dir(&self) -> &Path {
        &self.seg_dir
    }

    /// Looks up a validator's [`HybridKeyBundle`] in `O(1)` hot RAM first, falling back to `O(1)`
    /// sharded file lookup in `validator_bundles/<aa>/<hex>.bin` on disk so historical checkpoint
    /// bundles evicted past `MAX_STORED_VALIDATOR_BUNDLES` remain permanently readable (`DA-C3 F-05`).
    pub(super) fn get_bundle(&self, address: &Address) -> Option<HybridKeyBundle> {
        if let Some(bundle) = self.bundles.get(address) {
            return Some(bundle.clone());
        }
        read_single_bundle_from_archive(&self.seg_dir, address)
    }

    /// Collects all [`HybridKeyBundle`]s referenced by `links` (checking hot RAM first, then
    /// `validator_bundles_db` on disk) without cloning unbounded bundle maps (`DA-C3 F-05`).
    pub(super) fn bundles_for_links<'a>(
        &self,
        links: impl IntoIterator<Item = &'a SealLink>,
    ) -> BTreeMap<Address, HybridKeyBundle> {
        let mut addrs = BTreeSet::new();
        for link in links {
            collect_link_bundle_addrs(link, None, &mut addrs);
        }
        let mut out = BTreeMap::new();
        for addr in addrs {
            if let Some(b) = self.get_bundle(&addr) {
                out.insert(addr, b);
            }
        }
        out
    }

    /// Persists a batch of newly seen validator bundles to `validator_bundles/` on disk and
    /// caches them in the bounded hot `self.bundles` window (`DA-C3 F-05`).
    fn store_bundles_batch(&mut self, incoming: &[(Address, HybridKeyBundle)]) -> io::Result<bool> {
        if incoming.is_empty() {
            return Ok(false);
        }
        let mut changed = false;
        for (address, bundle) in incoming {
            if !self.bundles.contains_key(address) {
                persist_single_bundle_to_archive(&self.seg_dir, address, bundle)?;
                self.bundles.insert(*address, bundle.clone());
                self.bundles_order.push_back(*address);
                changed = true;
            }
        }
        Ok(changed)
    }

    #[cfg(test)]
    pub(super) fn set_max_hot_bundles_for_test(&mut self, cap: usize) {
        self.max_hot_bundles = cap.max(1);
        self.bound_validator_bundles();
    }

    /// Returns `true` iff any retained epoch strictly between `0` (when `keep_genesis`) and
    /// `anchor_to_epoch` can be compacted out of `seg_log` (`DA-C3 F-05`).
    pub(super) fn has_compactable_links_before(
        &self,
        anchor_to_epoch: u64,
        keep_genesis: bool,
    ) -> bool {
        self.retained_epochs()
            .into_iter()
            .any(|ep| ep < anchor_to_epoch && !(keep_genesis && ep == 0))
    }

    #[cfg(test)]
    pub(super) fn store_bundles_for_test(
        &mut self,
        incoming: &[(Address, HybridKeyBundle)],
    ) -> io::Result<()> {
        if self.store_bundles_batch(incoming)? {
            self.bound_validator_bundles();
            self.persist_bundles()?;
        }
        Ok(())
    }

    pub(super) fn persist_bundles(&self) -> io::Result<()> {
        let encoded = encode_bundles_file(&self.bundles)?;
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

    /// Trusted points strictly before `before_epoch`, latest first: the retained seal for
    /// `before_epoch - 1`, the latest retained checkpoint strictly below `before_epoch`, and
    /// Epoch 0. Used by same-epoch divergence healing (`C1`) so `check_certified_snapshot_commitment`
    /// verifies both the opening seal and the attesting certificate of the diverged epoch.
    pub(super) fn trusted_tips_before(
        &self,
        chain: &ChainDomain,
        epoch0_seed: Hash32,
        before_epoch: EpochId,
    ) -> Vec<ChainTip> {
        let mut tips = Vec::with_capacity(3);
        let mut pushed_epoch: Option<u64> = None;
        if let Some(prev_ep) = before_epoch.0.checked_sub(1)
            && let Some(prev) = self.get(EpochId(prev_ep))
        {
            tips.push(ChainTip::after(chain, &prev));
            pushed_epoch = Some(prev_ep);
        }
        let last_cp_epoch = self.seg_log.lock().ok().and_then(|g| {
            g.retained_epochs()
                .into_iter()
                .rev()
                .find(|&ep| ep < before_epoch.0 && is_checkpoint(self.network, EpochId(ep)))
        });
        if let Some(cp_ep) = last_cp_epoch
            && pushed_epoch != Some(cp_ep)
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

    /// Computes the canonical seal ID of `link` under this store's [`ChainDomain`].
    pub(super) fn last_seal_id_raw(&self, link: &SealLink) -> Hash32 {
        link.seal_id(&self.chain)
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
        let (flags, payload) = encode_seg_link_payload(&link, None)?;
        {
            let mut guard = self
                .seg_log
                .lock()
                .map_err(|_| io::Error::other("seal_chain seg_log lock poisoned"))?;
            guard.append_record(epoch, kind, flags, &payload)?;
        }

        let mut to_store: Vec<(Address, HybridKeyBundle)> = Vec::new();
        // [RB5-HIGH-02]: Preserve any `XCRP`/`XCRC` certified release authority anchor AND capture
        // all certifying `prev.next_committee` validator bundles BEFORE `bound_validator_bundles()`
        // runs so Year-10+ validator churn can never evict the certifying committee's bundles!
        if epoch > 0
            && link_has_release_authority_ext(&link)
            && let Some(prev) = self.get(EpochId(epoch - 1))
        {
            for (address, _, _) in &prev.next_committee {
                if !self.bundles.contains_key(address)
                    && let Some(bundle) = validator_bundles.get(address)
                {
                    to_store.push((*address, bundle.clone()));
                }
            }
            self.preserve_release_authority_anchor(prev, link.clone());
        }
        for (address, _, _) in &link.next_committee {
            if !self.bundles.contains_key(address)
                && let Some(bundle) = validator_bundles.get(address)
            {
                to_store.push((*address, bundle.clone()));
            }
        }
        let bundles_changed = self.store_bundles_batch(&to_store)?;
        if bundles_changed {
            self.bound_validator_bundles();
            // [HI-29]: Propagate `persist_bundles()` errors instead of discarding them!
            self.persist_bundles()?;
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
        // [RB5-HIGH-01]: Prune/delete convergence witnesses once `active_epoch` (`epoch + 1`)
        // leaves the Genesis Convergence Window.
        let conv_window = self.network.genesis_convergence_epochs();
        if conv_window > 0 && epoch.saturating_add(1) > conv_window {
            if !self.convergence_witnesses.is_empty() {
                self.convergence_witnesses.clear();
            }
            let _ = fs::remove_file(self.seg_dir.join(CONVERGENCE_WITNESSES_FILE));
        }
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
        let before_cw = self.convergence_witnesses.len();
        self.convergence_witnesses
            .retain(|&ep, _| ep < active_epoch);
        if self.convergence_witnesses.len() != before_cw {
            self.persist_convergence_witnesses();
        }
        let before_ssr = self.sealed_state_roots.len();
        self.sealed_state_roots.retain(|&ep, _| ep < active_epoch);
        if self.sealed_state_roots.len() != before_ssr {
            self.persist_sealed_state_roots();
        }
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
            let (f, p) = encode_seg_link_payload(&updated_link, None)?;
            (SealChainRecordKind::HandoverLink, f, p)
        } else {
            let (f, p) = encode_seg_link_payload(&updated_link, Some(&handover))?;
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
                if let Ok((flags, payload)) = encode_seg_link_payload(&link, None)
                    && let Ok(mut guard) = self.seg_log.lock()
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
            if let Err(err) = self.persist_bundles() {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "seal_chain",
                    &format!("failed to persist validator bundles after prune: {err}"),
                );
            }
        }
    }

    /// Strictly bounds hot RAM `self.bundles` to `<= self.max_hot_bundles` in
    /// `O(|hot_links| + |preserved_release_anchors|)` with **ZERO** `O(years)` disk seeks across
    /// historical checkpoints (`DA-C3 F-05`). Evicted historical checkpoint validator bundles
    /// remain durably indexed on disk in `validator_bundles_db` and served in `O(1)` by
    /// [`Self::get_bundle`].
    pub(super) fn bound_validator_bundles(&mut self) {
        let cap = self.max_hot_bundles.max(1);
        if self.bundles.len() <= cap {
            return;
        }
        let mut pinned: BTreeSet<Address> = BTreeSet::new();
        if let Some(g) = &self.genesis_link {
            for (addr, _, _) in &g.next_committee {
                pinned.insert(*addr);
            }
        }
        for link in self.hot_links.values() {
            for (addr, _, _) in &link.next_committee {
                pinned.insert(*addr);
            }
        }
        // [RB5-HIGH-02]: Keep certifying committee members for preserved Year-10+ release
        // authority anchors pinned hot in RAM (and also backed on disk in `bundles_db`).
        for (prev, _) in &self.preserved_release_anchors {
            for (addr, _, _) in &prev.next_committee {
                pinned.insert(*addr);
            }
        }
        while self.bundles.len() > cap {
            let victim_pos = self
                .bundles_order
                .iter()
                .position(|addr| !pinned.contains(addr));
            let victim = if let Some(pos) = victim_pos {
                self.bundles_order.remove(pos)
            } else {
                self.bundles
                    .keys()
                    .copied()
                    .find(|addr| !pinned.contains(addr))
            };
            let Some(addr) = victim else {
                break;
            };
            self.bundles.remove(&addr);
        }
        if self.bundles.is_empty() {
            self.bundles_order.clear();
        } else if self.bundles_order.len() > self.bundles.len().saturating_mul(2) {
            let live = &self.bundles;
            self.bundles_order.retain(|addr| live.contains_key(addr));
        }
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
        if let Err(err) = self.store_bundles_batch(&[(address, bundle.clone())]) {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "seal_chain",
                &format!("failed to store learned validator bundle: {err}"),
            );
            return;
        }
        self.bound_validator_bundles();
        if let Err(err) = self.persist_bundles() {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "seal_chain",
                &format!("failed to persist learned validator bundle: {err}"),
            );
        }
    }

    /// Durably stores a verified Suite-`0x04` recursive light-client checkpoint anchor
    /// (`[S2-EXIST-5]`, `[S5-E6]`).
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
    /// recursive checkpoint anchor so Year-1,000 chain sync stays `< 1 MB` (`[S2-EXIST-5]`),
    /// and garbage-collects unreferenced on-disk `validator_bundles/<aa>/<hex>.bin` archive files
    /// so 1,000 years of validator churn stays bounded on disk (`RC-CORE-2-10`).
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
        // [RC-CORE-2-10]: Collect every validator address referenced by surviving hot links,
        // genesis link, surviving on-disk `seg_log` records, and preserved release anchors, then
        // GC obsolete bundles from both RAM (`bundles`) and `validator_bundles/<aa>/<hex>.bin`.
        let referenced = self.collect_referenced_bundle_addresses();
        self.bundles.retain(|addr, _| referenced.contains(addr));
        self.bundles_order
            .retain(|addr| self.bundles.contains_key(addr));
        self.bound_validator_bundles();
        let _ = self.persist_bundles();
        let _ = self.gc_unreferenced_bundle_archive_files(&referenced);
        Ok(removed)
    }

    fn collect_referenced_bundle_addresses(&self) -> BTreeSet<Address> {
        let mut referenced = BTreeSet::new();
        if let Some(g) = &self.genesis_link {
            collect_link_bundle_addrs(g, None, &mut referenced);
        }
        for link in self.hot_links.values() {
            collect_link_bundle_addrs(link, None, &mut referenced);
        }
        for (prev, anchor) in &self.preserved_release_anchors {
            collect_link_bundle_addrs(prev, None, &mut referenced);
            collect_link_bundle_addrs(anchor, None, &mut referenced);
        }
        for ep in self.retained_epochs() {
            if let Some((link, pending_ho)) = self.load_record_from_seg(ep) {
                collect_link_bundle_addrs(&link, pending_ho.as_ref(), &mut referenced);
            }
        }
        referenced
    }

    fn gc_unreferenced_bundle_archive_files(
        &self,
        referenced: &BTreeSet<Address>,
    ) -> io::Result<usize> {
        let archive_root = self.seg_dir.join(VALIDATOR_BUNDLES_ARCHIVE_DIR);
        if matches!(
            xcr_durable_fs::is_symlink_or_reparse(&archive_root),
            Ok(true)
        ) {
            return Ok(0);
        }
        let entries = match fs::read_dir(&archive_root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let mut removed = 0usize;
        for bucket_entry in entries.flatten() {
            let bucket_path = bucket_entry.path();
            if matches!(
                xcr_durable_fs::is_symlink_or_reparse(&bucket_path),
                Ok(true)
            ) || !bucket_path.is_dir()
            {
                continue;
            }
            let Ok(files) = fs::read_dir(&bucket_path) else {
                continue;
            };
            let mut remaining_in_bucket = 0usize;
            for file_entry in files.flatten() {
                let file_path = file_entry.path();
                if matches!(xcr_durable_fs::is_symlink_or_reparse(&file_path), Ok(true)) {
                    remaining_in_bucket += 1;
                    continue;
                }
                let Some(name) = file_entry.file_name().to_str().map(str::to_owned) else {
                    remaining_in_bucket += 1;
                    continue;
                };
                if let Some(addr) = parse_archive_bundle_filename(&name)
                    && !referenced.contains(&addr)
                {
                    if fs::remove_file(&file_path).is_ok() {
                        removed = removed.saturating_add(1);
                    } else {
                        remaining_in_bucket += 1;
                    }
                } else {
                    remaining_in_bucket += 1;
                }
            }
            if remaining_in_bucket == 0 {
                let _ = fs::remove_dir(&bucket_path);
            }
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
            let (flags, payload) = encode_seg_link_payload(&link, None)?;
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
        let incoming: Vec<(Address, HybridKeyBundle)> =
            bundles.iter().map(|(&addr, b)| (addr, b.clone())).collect();
        self.store_bundles_batch(&incoming)?;
        // [RB3-HIGH-05] / [RB5-HIGH-02]: Preserve any `XCRP`/`XCRC` certified release authority
        // anchor links adopted via sync BEFORE `bound_validator_bundles()` and `prune()` run so
        // their certifying committee bundles are pinned and never evicted!
        let anchor_epochs: Vec<u64> = self
            .hot_links
            .iter()
            .filter(|&(&ep, link)| ep > 0 && link_has_release_authority_ext(link))
            .map(|(&ep, _)| ep)
            .collect();
        for ep in anchor_epochs {
            if let (Some(prev), Some(anchor)) = (self.get(EpochId(ep - 1)), self.get(EpochId(ep))) {
                self.preserve_release_authority_anchor(prev, anchor);
            }
        }
        self.bound_validator_bundles();
        self.persist_bundles()?;
        self.prune();
        let conv_window = self.network.genesis_convergence_epochs();
        if conv_window > 0
            && self
                .last()
                .is_some_and(|l| l.header.epoch.0.saturating_add(1) > conv_window)
        {
            if !self.convergence_witnesses.is_empty() {
                self.convergence_witnesses.clear();
            }
            let _ = fs::remove_file(self.seg_dir.join(CONVERGENCE_WITNESSES_FILE));
        }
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
