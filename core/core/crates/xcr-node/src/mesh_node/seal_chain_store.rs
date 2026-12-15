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
//! handover from the previous checkpoint (`seal_chain.bin`).
//!
//! A restarted node resumes from the last seal recorded here, and a node serving catch-up hands
//! joiners a chain of seals they check from a point they already trust
//! (`xcr_epoch_kernel::seal_chain`). A seal is recorded, on disk, before its effects reach the ledger,
//! so the record is never behind the ledger; a record ahead of it after a crash is dropped on
//! the next start.
//!
//! **What is kept.** Once the checkpoints up to some checkpoint seal `F` all have their
//! handovers, the seals between them are no longer needed by anyone: a joiner goes from
//! checkpoint to checkpoint, and from `F` on seal by seal. The store keeps Epoch 0's seal, each
//! checkpoint seal (with its handover in place of its certificate once it has one), and every
//! seal after `F`, where `F` is the latest such checkpoint at least a few seals behind the last
//! one. Memory and disk grow by one checkpoint link per checkpoint interval (a day on the
//! public networks) instead of by one certificate per epoch.

use super::*;
use xcr_consensus::HandoverCertificate;
use xcr_epoch_kernel::seal_chain::{
    ChainTip, SealLink, SealProof, checkpoint_interval, is_checkpoint,
};

/// The file holding the chain of applied seals.
pub(super) const SEAL_CHAIN_FILE: &str = "seal_chain.bin";
const SEAL_CHAIN_MAGIC: [u8; 8] = *b"XCRSCH01";
/// Longest record accepted: a link with Epoch 0's shares or a full certificate, a root and the
/// key bundles of a whole committee.
const MAX_RECORD_BYTES: usize = 512 * 1024;
/// Seals after the last fully handed-over checkpoint that are always kept whole: the seals the
/// snapshots a node serves were taken after, and the one after each.
const RECENT_SEALS_KEPT: u64 = 3;

/// The chain of seals this node has applied, as kept on disk and in memory.
pub(super) struct SealChainStore {
    path: PathBuf,
    chain: ChainDomain,
    network: NetworkProfile,
    /// The seals kept (see the module documentation), by epoch.
    links: BTreeMap<u64, SealLink>,
    /// Handovers to checkpoint seals, by the checkpoint's epoch.
    handovers: BTreeMap<u64, HandoverCertificate>,
    /// Hybrid validator key bundles of every committee the kept seals elect, so their
    /// certificates and handovers can be checked again by anyone this node hands them to.
    pub(super) bundles: BTreeMap<Address, HybridKeyBundle>,
    /// The commitment this node attested for the state it held right after the last seal
    /// (`V1_256(Hash32::ZERO)` if unknown).
    last_commitment: xcr_primitives::StateCommitment,
}

/// One link as a sync item: the same bytes it travels in.
pub(super) fn link_item(link: &SealLink) -> SyncItem {
    match &link.proof {
        SealProof::Genesis(shares) => SyncItem::GenesisSealLink {
            header: link.header.clone(),
            shares: shares.clone(),
            next_committee: link.next_committee.clone(),
        },
        SealProof::Certified(certificate) => SyncItem::SealLink {
            header: link.header.clone(),
            certificate: certificate.clone(),
            next_committee: link.next_committee.clone(),
        },
        SealProof::Handover(handover) => SyncItem::HandoverSealLink {
            header: link.header.clone(),
            handover: handover.clone(),
            next_committee: link.next_committee.clone(),
        },
    }
}

/// The link a sync item holds, if it is one.
pub(super) fn item_link(item: SyncItem) -> Option<SealLink> {
    match item {
        SyncItem::GenesisSealLink {
            header,
            shares,
            next_committee,
        } => Some(SealLink {
            header,
            proof: SealProof::Genesis(shares),
            next_committee,
        }),
        SyncItem::SealLink {
            header,
            certificate,
            next_committee,
        } => Some(SealLink {
            header,
            proof: SealProof::Certified(certificate),
            next_committee,
        }),
        SyncItem::HandoverSealLink {
            header,
            handover,
            next_committee,
        } => Some(SealLink {
            header,
            proof: SealProof::Handover(handover),
            next_committee,
        }),
        _ => None,
    }
}

/// What a record holds besides key bundles.
enum Entry {
    None,
    Link(Box<SealLink>),
    Handover(HandoverCertificate),
}

/// A record: a seal, a handover or nothing (for bundles learnt later), then key bundles, with a
/// checksum.
fn encode_record(entry: &Entry, bundles: &[HybridKeyBundle]) -> Vec<u8> {
    let mut body = Vec::new();
    match entry {
        Entry::Link(link) => {
            body.push(1);
            link_item(link).encode_into(&mut body);
        }
        Entry::Handover(handover) => {
            body.push(2);
            handover.encode_into(&mut body);
        }
        Entry::None => body.push(0),
    }
    body.extend_from_slice(&(bundles.len() as u32).to_le_bytes());
    for bundle in bundles {
        SyncItem::ValidatorKeyBundle(bundle.clone()).encode_into(&mut body);
    }
    let check = domain_hash("XCR.NODE.SEAL_CHAIN.V1", &[&body]);
    let mut out = Vec::with_capacity(4 + body.len() + 32);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(check.as_bytes());
    out
}

/// Reads one record at `pos`; `None` at the end of the file or at a torn or corrupt record.
fn decode_record(bytes: &[u8], pos: &mut usize) -> Option<(Entry, Vec<HybridKeyBundle>)> {
    let len = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
    if len > MAX_RECORD_BYTES {
        return None;
    }
    let body = bytes.get(*pos + 4..(*pos + 4).checked_add(len)?)?;
    let check = bytes.get(*pos + 4 + len..*pos + 4 + len + 32)?;
    if domain_hash("XCR.NODE.SEAL_CHAIN.V1", &[body]).as_bytes() != check {
        return None;
    }
    let mut at = 1;
    let entry = match body.first()? {
        1 => Entry::Link(Box::new(item_link(SyncItem::decode_from(body, &mut at)?)?)),
        2 => Entry::Handover(HandoverCertificate::decode_from(body, &mut at)?),
        0 => Entry::None,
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
    *pos += 4 + len + 32;
    Some((entry, bundles))
}

/// Epochs whose seals `data_dir`'s `seal_chain.bin` still holds, in file order.
///
/// Interior seals of a handed-over checkpoint interval are absent once [`SealChainStore::prune`]
/// has rewritten the file.
pub fn retained_seal_epochs(data_dir: &Path) -> Vec<u64> {
    let bytes = match fs::read(data_dir.join(SEAL_CHAIN_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(_) => return Vec::new(),
    };
    if bytes.get(..SEAL_CHAIN_MAGIC.len()) != Some(&SEAL_CHAIN_MAGIC[..]) {
        return Vec::new();
    }
    let mut pos = SEAL_CHAIN_MAGIC.len();
    let mut epochs = Vec::new();
    while let Some((entry, _)) = decode_record(&bytes, &mut pos) {
        if let Entry::Link(link) = entry {
            epochs.push(link.header.epoch.0);
        }
    }
    epochs
}

impl SealChainStore {
    /// Opens the chain in `data_dir`, keeping only seals before `active_epoch` (the epoch the
    /// ledger resumes in): a seal recorded just before a crash that kept it from the ledger is
    /// dropped, and is applied again when it arrives again. A torn last record is dropped too.
    pub(super) fn open(
        data_dir: &Path,
        chain: ChainDomain,
        network: NetworkProfile,
        active_epoch: EpochId,
    ) -> io::Result<Self> {
        let mut store = Self {
            path: data_dir.join(SEAL_CHAIN_FILE),
            chain,
            network,
            links: BTreeMap::new(),
            handovers: BTreeMap::new(),
            bundles: BTreeMap::new(),
            last_commitment: xcr_primitives::StateCommitment::v1(Hash32::ZERO),
        };
        let bytes = match fs::read(&store.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let mut pos = SEAL_CHAIN_MAGIC.len();
        let mut kept = pos;
        if bytes.get(..pos) == Some(&SEAL_CHAIN_MAGIC[..]) {
            while let Some((entry, bundles)) = decode_record(&bytes, &mut pos) {
                match entry {
                    Entry::Link(link) => {
                        let link = *link;
                        let epoch = link.header.epoch.0;
                        let follows = match store.links.last_key_value() {
                            None => epoch == 0,
                            Some((&last, _)) => epoch > last,
                        };
                        if link.header.epoch >= active_epoch || !follows {
                            break;
                        }
                        if let SealProof::Handover(handover) = &link.proof {
                            store.handovers.insert(epoch, handover.clone());
                        }
                        store.links.insert(epoch, link);
                    }
                    Entry::Handover(handover) => {
                        store.handovers.insert(handover.to_epoch.0, handover);
                    }
                    Entry::None => {}
                }
                for bundle in bundles {
                    store.bundles.insert(bundle_address(&bundle), bundle);
                }
                kept = pos;
            }
        }
        store.drop_stray_handovers();
        if bytes.len() != kept || bytes.is_empty() {
            let _ = store.rewrite();
        }
        if let Some((epoch, commitment)) = load_last_commitment(data_dir)
            && store.last().is_some_and(|l| l.header.epoch == epoch)
        {
            store.last_commitment = commitment;
        }
        Ok(store)
    }

    /// Forgets handovers to checkpoint seals this node does not hold.
    fn drop_stray_handovers(&mut self) {
        let ids: BTreeMap<u64, Hash32> = self
            .links
            .iter()
            .map(|(&epoch, link)| (epoch, link.seal_id(&self.chain)))
            .collect();
        self.handovers
            .retain(|epoch, handover| ids.get(epoch) == Some(&handover.to_seal_id));
    }

    fn interval(&self) -> u64 {
        checkpoint_interval(self.network)
    }

    /// The last seal recorded.
    pub(super) fn last(&self) -> Option<&SealLink> {
        self.links.last_key_value().map(|(_, link)| link)
    }

    /// Epoch 0's seal, if recorded.
    pub(super) fn genesis(&self) -> Option<&SealLink> {
        self.links.get(&0)
    }

    /// The seal of `epoch`, if it is kept.
    pub(super) fn get(&self, epoch: EpochId) -> Option<&SealLink> {
        self.links.get(&epoch.0)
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
        if let Some((_, checkpoint)) = self
            .links
            .iter()
            .rev()
            .find(|(epoch, _)| is_checkpoint(self.network, EpochId(**epoch)))
            && self.last().map(|l| l.header.epoch) != Some(checkpoint.header.epoch)
        {
            tips.push(ChainTip::after(chain, checkpoint));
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
        Some(ChainTip::after(&self.chain, self.links.get(&from)?))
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
    /// right after the last seal (`CLAIM-SAFE-14`).
    pub(super) fn last_commitment(&self) -> xcr_primitives::StateCommitment {
        self.last_commitment
    }

    /// Reconstructs the [`xcr_consensus::bft_median_clock::ConsensusClock`] and latest certified
    /// median-time-past (`prev_cert_mtp_unix`) from the kept links in this chain (`CLAIM-SAFE-10b`).
    pub(super) fn reconstruct_consensus_clock(
        &self,
        fallback_last_seal_time_unix: u64,
        active_epoch: EpochId,
        epoch_interval: Duration,
    ) -> (xcr_consensus::bft_median_clock::ConsensusClock, Option<u64>) {
        if self.links.is_empty() {
            let mut clk =
                xcr_consensus::bft_median_clock::ConsensusClock::new(fallback_last_seal_time_unix);
            if active_epoch.0 > 0 {
                clk.last_epoch = EpochId(active_epoch.0 - 1);
            }
            return (clk, None);
        }
        let interval_ms = seal_agreement::epoch_interval_ms(epoch_interval);
        let floor_secs = xcr_epoch_kernel::seal::seal_time_floor_secs(interval_ms);
        let cap_secs = xcr_epoch_kernel::seal::seal_time_cap_secs(interval_ms);
        let mut clk = xcr_consensus::bft_median_clock::ConsensusClock::new(0);
        let mut prev_cert_mtp: Option<u64> = None;
        let mut prev_link: Option<&SealLink> = None;

        for link in self.links.values() {
            let mut updated_from_cert = false;
            if let SealProof::Certified(cert) = &link.proof
                && let Some(prev) = prev_link
                && prev.header.epoch.0.checked_add(1) == Some(link.header.epoch.0)
            {
                let comm = prev.elected_committee();
                let samples: Vec<xcr_consensus::bft_median_clock::ValidatorTimeSample> = cert
                    .precommits
                    .iter()
                    .filter_map(|p| {
                        let reported_unix = p.reported_unix?;
                        let member = comm.get_member(&p.validator)?;
                        Some(xcr_consensus::bft_median_clock::ValidatorTimeSample {
                            validator: p.validator,
                            weight: member.weight,
                            reported_unix,
                        })
                    })
                    .collect();
                if !samples.is_empty() {
                    if clk.current_mtp_unix == 0 {
                        if let Some(raw_mtp) = xcr_consensus::bft_median_clock::weighted_median_unix(
                            &samples,
                            u128::from(comm.quorum_threshold()),
                        ) {
                            clk = xcr_consensus::bft_median_clock::ConsensusClock {
                                current_mtp_unix: raw_mtp,
                                last_epoch: link.header.epoch,
                            };
                            prev_cert_mtp = Some(raw_mtp);
                            updated_from_cert = true;
                        }
                    } else if let Some(mtp) = clk.advance_from_quorum_bounded(
                        link.header.epoch,
                        &samples,
                        u128::from(comm.quorum_threshold()),
                        floor_secs,
                        cap_secs,
                    ) {
                        prev_cert_mtp = Some(mtp);
                        updated_from_cert = true;
                    }
                }
            }
            if !updated_from_cert {
                prev_cert_mtp = None;
                clk.current_mtp_unix = clk.current_mtp_unix.max(link.header.time_unix);
                clk.last_epoch = link.header.epoch;
            }
            prev_link = Some(link);
        }
        if prev_cert_mtp.is_none() && fallback_last_seal_time_unix > clk.current_mtp_unix {
            clk.current_mtp_unix = fallback_last_seal_time_unix;
        }
        (clk, prev_cert_mtp)
    }

    /// The handover to the checkpoint seal of `epoch`, if this node holds it.
    pub(super) fn handover(&self, epoch: EpochId) -> Option<&HandoverCertificate> {
        self.handovers.get(&epoch.0)
    }

    /// The chain a joiner needs to check a snapshot taken right after the seal of `at`
    /// (`docs/SELF_REGULATION.md` §2.2 `SR-04`): Epoch 0's seal, segmented checkpoint skip links
    /// (`SealProof::Handover`) across every checkpoint interval `[c, c + interval]` that holds a
    /// handover, individual `Certified` seals across any un-handed-over gap interval, and every
    /// seal after the last checkpoint through `at + 1`. `None` if a seal it needs is not kept.
    pub(super) fn chain_for(&self, at: EpochId) -> Option<Vec<SealLink>> {
        let interval = self.interval();
        let mut out = vec![self.links.get(&0)?.clone()];
        let mut cur = 0u64;
        while cur + interval <= at.0 {
            let next_cp = cur + interval;
            // CLAIM-SAFE-10b: Keep `at` and `at - 1` as `Certified` whenever retained so synced
            // joiners always have `prev_cert` (precommit clock samples) + `prev_committee`.
            let can_handover = next_cp < at.0.saturating_sub(1)
                || !(cur + 1..=next_cp).all(|e| {
                    self.links
                        .get(&e)
                        .is_some_and(|l| !matches!(l.proof, SealProof::Handover(_)))
                });
            if can_handover && let Some(handover) = self.handovers.get(&next_cp) {
                let mut link = self.links.get(&next_cp)?.clone();
                link.proof = SealProof::Handover(handover.clone());
                out.push(link);
            } else {
                for epoch in cur + 1..=next_cp {
                    out.push(self.links.get(&epoch)?.clone());
                }
            }
            cur = next_cp;
        }
        for epoch in cur + 1..=at.0 + 1 {
            out.push(self.links.get(&epoch)?.clone());
        }
        Some(out)
    }

    /// One link that proves the seal of `epoch` has been decided, checkable by a node whose
    /// last seal is the one before it: that seal itself, or, if it is no longer kept whole, the
    /// handover to the next checkpoint seal, which a node checks from its own last checkpoint.
    pub(super) fn proof_of(&self, epoch: EpochId) -> Option<SealLink> {
        if let Some(link) = self.links.get(&epoch.0)
            && !matches!(link.proof, SealProof::Handover(_))
        {
            return Some(link.clone());
        }
        let interval = self.interval();
        let next = epoch.0.checked_sub(1)? / interval * interval + interval;
        let mut link = self.links.get(&next)?.clone();
        link.proof = SealProof::Handover(self.handovers.get(&next)?.clone());
        Some(link)
    }

    /// Records the seal this node is about to apply, with the key bundles of the committee it
    /// elects that the chain does not hold yet, and puts it on disk.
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
        let new_bundles: Vec<HybridKeyBundle> = link
            .next_committee
            .iter()
            .filter(|(address, _, _)| !self.bundles.contains_key(address))
            .filter_map(|(address, _, _)| validator_bundles.get(address).cloned())
            .collect();
        self.append_record(&encode_record(
            &Entry::Link(Box::new(link.clone())),
            &new_bundles,
        ))?;
        for bundle in new_bundles {
            self.bundles.insert(bundle_address(&bundle), bundle);
        }
        self.links.insert(link.header.epoch.0, link);
        self.last_commitment = xcr_primitives::StateCommitment::v1(Hash32::ZERO);
        self.prune();
        Ok(())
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
        let fits = is_checkpoint(self.network, handover.to_epoch)
            && handover.from_epoch.0.checked_add(self.interval()) == Some(to)
            && !self.handovers.contains_key(&to)
            && self
                .links
                .get(&to)
                .is_some_and(|l| l.seal_id(chain) == handover.to_seal_id)
            && self
                .links
                .get(&handover.from_epoch.0)
                .is_some_and(|l| l.seal_id(chain) == handover.from_seal_id);
        if !fits {
            return Ok(false);
        }
        self.append_record(&encode_record(&Entry::Handover(handover.clone()), &[]))?;
        self.handovers.insert(to, handover);
        self.prune();
        Ok(true)
    }

    /// All checkpoint intervals `(from, to)` currently awaiting a handover, newest first, so an
    /// older permanently un-handed-over day never blocks live daily handovers (`SR-04`).
    pub(super) fn checkpoints_awaiting_handover(&self) -> Vec<(&SealLink, &SealLink)> {
        let interval = self.interval();
        self.links
            .iter()
            .rev()
            .filter_map(|(epoch, to)| {
                if *epoch == 0
                    || !is_checkpoint(self.network, EpochId(*epoch))
                    || self.handovers.contains_key(epoch)
                {
                    return None;
                }
                let from = self.links.get(&epoch.checked_sub(interval)?)?;
                Some((from, to))
            })
            .collect()
    }

    /// The latest checkpoint seal this node holds without a handover, with the seal of the
    /// checkpoint before it (the one whose committee signs the handover).
    #[cfg(test)]
    pub(super) fn checkpoint_awaiting_handover(&self) -> Option<(&SealLink, &SealLink)> {
        self.checkpoints_awaiting_handover().into_iter().next()
    }

    fn append_record(&self, record: &[u8]) -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        if file.metadata()?.len() == 0 {
            file.write_all(&SEAL_CHAIN_MAGIC)?;
        }
        file.write_all(record)?;
        file.sync_data()?;
        // The file may have just been created. Sync its folder too, or a power cut can
        // lose the chain while the log of the seal it names survives.
        xcr_durable_fs::sync_parent_dir(&self.path)
    }

    /// Drops interior seals of every handed-over checkpoint segment `[c, c + interval]` at least
    /// `RECENT_SEALS_KEPT` behind `last` (`SR-04` segmented pruning), even if an earlier gap
    /// interval lacked a handover.
    fn prune(&mut self) {
        let Some(last) = self.last().map(|l| l.header.epoch.0) else {
            return;
        };
        let prunable_limit = last.saturating_sub(RECENT_SEALS_KEPT);
        let interval = self.interval();
        let network = self.network;
        let handovers = &self.handovers;
        let before = self.links.len();
        self.links.retain(|&epoch, _| {
            if epoch == 0 || is_checkpoint(network, EpochId(epoch)) || epoch > prunable_limit {
                return true;
            }
            let next_cp = (epoch / interval) * interval + interval;
            !(next_cp <= prunable_limit && handovers.contains_key(&next_cp))
        });
        // A handed-over checkpoint travels with its handover; its own certificate is not needed.
        let mut proof_upgraded = false;
        for (epoch, handover) in &self.handovers {
            if *epoch <= prunable_limit
                && let Some(link) = self.links.get_mut(epoch)
                && !matches!(link.proof, SealProof::Handover(_))
            {
                link.proof = SealProof::Handover(handover.clone());
                proof_upgraded = true;
            }
        }
        if self.links.len() == before && !proof_upgraded {
            return;
        }
        let named: BTreeSet<Address> = self
            .links
            .values()
            .flat_map(|link| link.next_committee.iter().map(|(address, _, _)| *address))
            .collect();
        self.bundles.retain(|address, _| named.contains(address));
        if let Err(e) = self.rewrite() {
            eprintln!("[seal] could not rewrite {SEAL_CHAIN_FILE} after pruning it ({e})");
        }
    }

    /// Keeps `bundle` if it belongs to a member of a committee in the chain whose key the chain
    /// lacks (learnt after the seal that elected the member was recorded).
    pub(super) fn learn_bundle(&mut self, bundle: &HybridKeyBundle) {
        let address = bundle_address(bundle);
        if self.bundles.contains_key(&address)
            || !self.links.values().rev().any(|link| {
                link.next_committee
                    .iter()
                    .any(|(member, _, _)| *member == address)
            })
            || self
                .append_record(&encode_record(&Entry::None, std::slice::from_ref(bundle)))
                .is_err()
        {
            return;
        }
        self.bundles.insert(address, bundle.clone());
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
        // Seals this node kept from before that the chain skips stay: they are its own.
        let last_adopted = links.last().map_or(0, |l| l.header.epoch.0);
        self.links.retain(|&epoch, _| epoch < last_adopted);
        for link in links {
            if let SealProof::Handover(handover) = &link.proof {
                self.handovers.insert(link.header.epoch.0, handover.clone());
            }
            self.links.insert(link.header.epoch.0, link);
        }
        self.drop_stray_handovers();
        for (address, bundle) in bundles {
            self.bundles
                .entry(*address)
                .or_insert_with(|| bundle.clone());
        }
        self.rewrite()?;
        self.prune();
        self.note_commitment(data_dir, commitment);
        Ok(())
    }

    /// Notes the commitment this node attested for the state it held right after applying the last
    /// seal, on disk, so a restarted validator still attests it (`CLAIM-SAFE-14`).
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

    /// Writes the whole chain to the file again.
    fn rewrite(&self) -> io::Result<()> {
        let mut out = SEAL_CHAIN_MAGIC.to_vec();
        let mut written: BTreeSet<Address> = BTreeSet::new();
        for link in self.links.values() {
            let bundles: Vec<HybridKeyBundle> = link
                .next_committee
                .iter()
                .filter(|(address, _, _)| written.insert(*address))
                .filter_map(|(address, _, _)| self.bundles.get(address).cloned())
                .collect();
            out.extend_from_slice(&encode_record(
                &Entry::Link(Box::new(link.clone())),
                &bundles,
            ));
        }
        for (epoch, handover) in &self.handovers {
            if self
                .links
                .get(epoch)
                .is_some_and(|l| !matches!(l.proof, SealProof::Handover(_)))
            {
                out.extend_from_slice(&encode_record(&Entry::Handover(handover.clone()), &[]));
            }
        }
        xcr_durable_fs::replace_file_durably(&self.path, &out)
    }
}

const LAST_ROOT_FILE: &str = "seal_chain_root.bin";

/// Persists `commitment` to `seal_chain_root.bin`:
/// - `V1_256(h)`: legacy 40-byte layout `epoch (8B) || hash32 (32B)`;
/// - `V2_384`: self-identifying 57-byte layout `epoch (8B) || tag=2 (1B) || digest (48B)`;
/// - `V3_512`: self-identifying 73-byte layout `epoch (8B) || tag=3 (1B) || digest (64B)`.
fn save_last_commitment(
    data_dir: &Path,
    epoch: EpochId,
    commitment: xcr_primitives::StateCommitment,
) {
    let out = match commitment {
        xcr_primitives::StateCommitment::V1_256(root) => {
            let mut buf = Vec::with_capacity(40);
            buf.extend_from_slice(&epoch.0.to_le_bytes());
            buf.extend_from_slice(root.as_bytes());
            buf
        }
        wide => {
            let sc = wide.to_bytes();
            let mut buf = Vec::with_capacity(8 + sc.len());
            buf.extend_from_slice(&epoch.0.to_le_bytes());
            buf.extend_from_slice(&sc);
            buf
        }
    };
    let _ = xcr_durable_fs::replace_file_durably(&data_dir.join(LAST_ROOT_FILE), &out);
}

fn load_last_commitment(data_dir: &Path) -> Option<(EpochId, xcr_primitives::StateCommitment)> {
    let bytes = fs::read(data_dir.join(LAST_ROOT_FILE)).ok()?;
    let epoch = EpochId(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?));
    match bytes.len() {
        40 => Some((
            epoch,
            xcr_primitives::StateCommitment::v1(Hash32::from_bytes(bytes[8..].try_into().ok()?)),
        )),
        57 | 73 => {
            let sc = xcr_primitives::StateCommitment::from_bytes(&bytes[8..])?;
            (!matches!(sc, xcr_primitives::StateCommitment::V1_256(_))).then_some((epoch, sc))
        }
        _ => None,
    }
}

/// The address of the validator whose hybrid key bundle this is.
pub(super) fn bundle_address(bundle: &HybridKeyBundle) -> Address {
    PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: bundle.commitment(),
    }
    .to_address()
}
