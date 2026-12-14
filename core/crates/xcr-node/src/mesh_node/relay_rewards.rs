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

//! Live verified forwarding / relay rewards (`CLAIM-MINE-02`, `docs/CONSENSUS_PONC.md` §2.3).
//!
//! When `ProtocolRules::edge_relay_rewards` is active for an epoch:
//! - Eligible receiver nodes issue signed [`SignedRelayReceipt`] acknowledgements back to the
//!   established peer that forwarded valid sender-motivated traffic (`FastPayment`, `PoolSpend`,
//!   `ContractOp`, `SealConsensus`), deduplicated per packet and bounded per peer per epoch.
//! - Relay nodes collect verified receipts across distinct receivers, publish an `EdgeRelay`
//!   commitment share whose `receipt_root` commits to their canonical receipt bundle, and gossip
//!   their `RelayReceiptBundle` (sized to fit safely inside `MAX_FRAGMENTED_PACKET_BYTES`).
//! - Seal proposers and validators bind the epoch's verified relay bundles and observed median
//!   confirmation latency (`confirm_ms`) into `SealReserves::relay` ([`SealRelayRef`]), verify
//!   that every `EdgeRelay` commitment in the seal has matching verified receipts locally (fetching
//!   missing bundles via `RequestRelayReceipts`), and settle rewards via
//!   `seal_outcome_with_relay_context` + `WalRecord::SetForwardingPhi`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_epoch_kernel::seal::{RelaySealContext, Verdict};
use xcr_p2p::p2p::SealRelayRef;
use xcr_ponc::{
    ComputeShare, EpochShareDag, MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH,
    MAX_RELAY_RECEIPTS_PER_BUNDLE, MIN_DISTINCT_RELAY_PEERS_DEVNET,
    MIN_DISTINCT_RELAY_PEERS_MAINNET, RELAY_RECEIPT_DOMAIN, RelayTrafficKind, SignedRelayReceipt,
    TARGET_GENESIS_MS, TARGET_MAX_MS, WorkProof, compute_receipt_root,
};

use super::*;

/// Wire-safe byte budget for one locally published `RelayReceiptBundle` packet (leaves ample
/// headroom under `MAX_FRAGMENTED_PACKET_BYTES = 128 KiB` for Noise AEAD and framing overhead).
const MAX_LOCAL_RELAY_BUNDLE_WIRE_BYTES: usize = 96 * 1024;
/// Maximum number of receipts published in one node's local `RelayReceiptBundle`.
const MAX_LOCAL_RELAY_BUNDLE_RECEIPTS: usize = 24;
/// Maximum verified relay bundles cached per epoch across distinct `(relay_node, receipt_root)`.
const MAX_BUNDLES_PER_EPOCH: usize = 256;
/// Maximum unverified bundles buffered while waiting for receiver `ValidatorKeyBundle`s.
const MAX_PENDING_BUNDLES: usize = 32;
/// Maximum confirmation latency samples kept per epoch for median `confirm_ms`.
const MAX_CONFIRM_SAMPLES_PER_EPOCH: usize = 512;
/// Maximum distinct `(peer, kind, digest)` inbound packet acks tracked per epoch.
const MAX_SEEN_INBOUND_PACKETS: usize = 8_192;
/// Recent sealed epochs whose relay bundles are retained to answer `RequestRelayReceipts`.
const RETAINED_SEAL_BUNDLE_EPOCHS: usize = 8;
/// Shortest interval between `RequestRelayReceipts` retries for the same digest.
const RELAY_REQUEST_COOLDOWN: Duration = Duration::from_millis(250);
/// Minimum interval between local `RelayReceiptBundle` / `EdgeRelay` share re-publications.
const RELAY_PUBLISH_INTERVAL: Duration = Duration::from_millis(350);

/// Canonical share-author address derived from a share's public key (used solely to identify
/// `EdgeRelay` share authors and match `keys_named`, never to authorize account spends).
#[inline]
fn relay_author_address(pubkey: &PublicKey) -> Address {
    pubkey.to_address()
}

/// Canonical domain-separated commitment over the sorted `(relay_node, receipt_root)` pairs of
/// every `EdgeRelay` commitment share included in a seal (`CLAIM-MINE-02`).
///
/// Returns `Hash32::ZERO` when `commitments` is empty so a seal with zero active relays still
/// carries a canonical `SealRelayRef { receipt_bundle_digest: Hash32::ZERO, confirm_ms, relay_count: 0 }`.
pub(super) fn compute_seal_relay_bundle_digest(
    epoch: EpochId,
    commitments: &[(Address, u32, Hash32)],
) -> Hash32 {
    if commitments.is_empty() {
        return Hash32::ZERO;
    }
    let mut pairs: Vec<(Address, Hash32)> = commitments
        .iter()
        .map(|&(relay, _, root)| (relay, root))
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    let count_le = (pairs.len() as u32).to_le_bytes();
    let epoch_le = epoch.0.to_le_bytes();
    let mut payload = Vec::with_capacity(pairs.len().saturating_mul(64));
    for (relay, root) in &pairs {
        payload.extend_from_slice(relay.as_bytes());
        payload.extend_from_slice(root.as_bytes());
    }
    domain_hash(
        "XCR.SEAL.RELAY_BUNDLE.V1",
        &[&epoch_le, &count_le, &payload],
    )
}

/// Computes the domain-separated packet digest attested by a [`SignedRelayReceipt`].
pub(super) fn relay_packet_digest(tag_byte: u8, item_digest: &Hash32) -> Hash32 {
    domain_hash(
        RELAY_RECEIPT_DOMAIN,
        &[b"pkt", &[tag_byte], item_digest.as_bytes()],
    )
}

/// Minimum distinct eligible PoNC receivers required for a relay to earn forwarding credit on `net`.
pub(super) const fn min_distinct_relay_peers(net: NetworkProfile) -> usize {
    match net {
        NetworkProfile::LocalDevnet => MIN_DISTINCT_RELAY_PEERS_DEVNET,
        NetworkProfile::Mainnet | NetworkProfile::TestnetBeta => MIN_DISTINCT_RELAY_PEERS_MAINNET,
    }
}

/// Selects a deterministic, wire-budgeted subset of `earned` receipts that maximizes distinct
/// receivers first (round-robin across receivers, up to `MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH`
/// per receiver) while staying within `MAX_LOCAL_RELAY_BUNDLE_RECEIPTS` and
/// `MAX_LOCAL_RELAY_BUNDLE_WIRE_BYTES`.
pub(super) fn select_publishable_bundle(
    epoch: EpochId,
    relay_node: Address,
    earned: &[SignedRelayReceipt],
) -> Vec<SignedRelayReceipt> {
    let mut by_receiver: BTreeMap<Address, Vec<SignedRelayReceipt>> = BTreeMap::new();
    let mut seen_packets: BTreeSet<(Address, RelayTrafficKind, Hash32)> = BTreeSet::new();
    for receipt in earned {
        if receipt.epoch != epoch
            || receipt.relay_node != relay_node
            || receipt.receiver_node == relay_node
        {
            continue;
        }
        let dedup = (
            receipt.receiver_node,
            receipt.traffic_kind,
            receipt.packet_digest,
        );
        if !seen_packets.insert(dedup) {
            continue;
        }
        let slot = by_receiver.entry(receipt.receiver_node).or_default();
        if (slot.len() as u64) < MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH {
            slot.push(receipt.clone());
        }
    }
    for list in by_receiver.values_mut() {
        list.sort_by_key(SignedRelayReceipt::receipt_digest);
    }

    let mut selected = Vec::new();
    let mut approx_bytes = 64usize;
    let mut depth = 0usize;
    while selected.len() < MAX_LOCAL_RELAY_BUNDLE_RECEIPTS {
        let mut added_this_round = false;
        for list in by_receiver.values() {
            if let Some(receipt) = list.get(depth) {
                let item_bytes = 128usize.saturating_add(receipt.signature.len());
                if approx_bytes.saturating_add(item_bytes) <= MAX_LOCAL_RELAY_BUNDLE_WIRE_BYTES {
                    approx_bytes = approx_bytes.saturating_add(item_bytes);
                    selected.push(receipt.clone());
                    added_this_round = true;
                    if selected.len() >= MAX_LOCAL_RELAY_BUNDLE_RECEIPTS {
                        break;
                    }
                }
            }
        }
        if !added_this_round {
            break;
        }
        depth += 1;
    }
    selected
}

/// One relay node's verified forwarding receipt bundle.
type RelayBundleEntry = (Address, Vec<SignedRelayReceipt>);

/// Epoch-scoped relay forwarding book held on [`NodeState`].
pub(super) struct RelayBook {
    pub(super) epoch: EpochId,
    /// Verified receipts earned by THIS node (`receipt.relay_node == local_relay_addr`) in `epoch`.
    pub(super) earned_receipts: Vec<SignedRelayReceipt>,
    /// Deduplication keys for `earned_receipts`: `(receiver_node, traffic_kind, packet_digest)`.
    earned_keys: BTreeSet<(Address, RelayTrafficKind, Hash32)>,
    /// Verified bundles heard for `epoch`, indexed by `(relay_node, receipt_root)`.
    bundles_by_root: BTreeMap<(Address, Hash32), Vec<SignedRelayReceipt>>,
    /// Latest verified bundle root heard per `relay_node` in `epoch`.
    latest_root_by_relay: BTreeMap<Address, Hash32>,
    /// Unverified bundles waiting for a missing receiver `ValidatorKeyBundle`.
    pending_bundles: VecDeque<(EpochId, Address, Vec<SignedRelayReceipt>)>,
    /// Inbound packets we already issued a `RelayAckReceipt` for in `epoch`:
    /// `(peer_relay_addr, traffic_kind_u8, packet_digest)`.
    seen_inbound_packets: BTreeSet<(Address, u8, Hash32)>,
    /// Number of `RelayAckReceipt`s we have signed per `peer_relay_addr` in `epoch`
    /// (bounded to `MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH` to prevent ML-DSA signing DoS).
    outbound_ack_counts: BTreeMap<Address, u64>,
    /// Observed confirmation latencies (ms) recorded during `epoch`.
    confirm_samples_ms: Vec<u64>,
    /// Maps a peer's validator address (`session.address`) -> its reward address (`rew_pk.to_address()`),
    /// populated from `GossipShare` and `last_seal_shares` so receivers credit the peer's exact
    /// `EdgeRelay` author address without colliding with its CPU share's `keys_named` entry.
    peer_reward_addrs: BTreeMap<Address, Address>,
    /// Accepted `EdgeRelay` share `(author -> author_pubkey)` in `epoch`, so `share_meta` keeps
    /// zero-weight relay authors even when `take_peer_share` prunes zero-weight entries on CPU upgrades.
    relay_share_keys: BTreeMap<Address, PublicKey>,
    /// Last `receipt_root` published locally as an `EdgeRelay` share & `RelayReceiptBundle` in `epoch`.
    last_published_root: Option<Hash32>,
    /// Last time this node published/re-gossiped its local relay bundle in `epoch`.
    last_published_at: Option<Instant>,
    /// Recent sealed epochs' relay bundles keyed by `(epoch, receipt_bundle_digest)` for catch-up.
    seal_bundles: BTreeMap<(EpochId, Hash32), Vec<RelayBundleEntry>>,
    seal_bundle_order: VecDeque<(EpochId, Hash32)>,
    /// Last time we sent `RequestRelayReceipts` for `(epoch, digest)`.
    last_requested: BTreeMap<(EpochId, Hash32), Instant>,
}

impl RelayBook {
    pub(super) fn new(epoch: EpochId) -> Self {
        Self {
            epoch,
            earned_receipts: Vec::new(),
            earned_keys: BTreeSet::new(),
            bundles_by_root: BTreeMap::new(),
            latest_root_by_relay: BTreeMap::new(),
            pending_bundles: VecDeque::new(),
            seen_inbound_packets: BTreeSet::new(),
            outbound_ack_counts: BTreeMap::new(),
            confirm_samples_ms: Vec::new(),
            peer_reward_addrs: BTreeMap::new(),
            relay_share_keys: BTreeMap::new(),
            last_published_root: None,
            last_published_at: None,
            seal_bundles: BTreeMap::new(),
            seal_bundle_order: VecDeque::new(),
            last_requested: BTreeMap::new(),
        }
    }

    /// Resets epoch-scoped relay state when advancing to `new_epoch`, retaining `peer_reward_addrs`
    /// and recent `seal_bundles` (for peers catching up to the previous seal).
    pub(super) fn reset_for_epoch(&mut self, new_epoch: EpochId) {
        self.epoch = new_epoch;
        self.earned_receipts.clear();
        self.earned_keys.clear();
        self.bundles_by_root.clear();
        self.latest_root_by_relay.clear();
        self.pending_bundles.clear();
        self.seen_inbound_packets.clear();
        self.outbound_ack_counts.clear();
        self.confirm_samples_ms.clear();
        self.relay_share_keys.clear();
        self.last_published_root = None;
        self.last_published_at = None;
        self.last_requested.clear();
    }

    /// Seeds `peer_reward_addrs` from a seal's share list (`last_seal_shares`).
    pub(super) fn seed_peer_reward_addrs(
        &mut self,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
    ) {
        for (share, _, reward_pk) in shares {
            if !matches!(share.work, WorkProof::EdgeRelay { .. }) {
                self.peer_reward_addrs
                    .insert(share.author, relay_author_address(reward_pk));
            }
        }
    }

    /// Records a peer's validator -> reward address mapping from a verified non-relay share.
    pub(super) fn note_peer_reward_addr(&mut self, author: Address, reward_pk: PublicKey) {
        if self.peer_reward_addrs.len() >= 4_096 && !self.peer_reward_addrs.contains_key(&author) {
            return;
        }
        self.peer_reward_addrs
            .insert(author, relay_author_address(&reward_pk));
    }

    /// Records an accepted `EdgeRelay` share's `(author, author_pubkey)` for `self.epoch`.
    pub(super) fn note_relay_share_key(&mut self, author: Address, author_pk: PublicKey) {
        if self.relay_share_keys.len() < MAX_BUNDLES_PER_EPOCH {
            self.relay_share_keys.insert(author, author_pk);
        }
    }

    /// Re-inserts active `EdgeRelay` authors into `share_meta` after `take_peer_share` (which
    /// prunes zero-weight authors when a CPU share sharing the same beneficiary arrives).
    pub(super) fn restore_relay_share_meta(
        &self,
        share_dag: &EpochShareDag,
        share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    ) {
        for (author, _, _) in share_dag.edge_relay_commitments() {
            if let Some(&pk) = self.relay_share_keys.get(&author) {
                share_meta.entry(author).or_insert((pk, pk));
            }
        }
    }

    /// Records one measured confirmation latency sample (in ms) for `self.epoch`.
    pub(super) fn record_confirm_ms(&mut self, latency_ms: u64) {
        if self.confirm_samples_ms.len() < MAX_CONFIRM_SAMPLES_PER_EPOCH {
            self.confirm_samples_ms
                .push(latency_ms.clamp(1, TARGET_MAX_MS));
        }
    }

    /// Canonical median confirmation latency (ms) observed during `self.epoch`, defaulting to
    /// `TARGET_GENESIS_MS` (`1_000`) when no samples were recorded, clamped to `[1, TARGET_MAX_MS]`.
    pub(super) fn epoch_confirm_ms(&self) -> u64 {
        if self.confirm_samples_ms.is_empty() {
            return TARGET_GENESIS_MS;
        }
        let mut sorted = self.confirm_samples_ms.clone();
        sorted.sort_unstable();
        sorted[sorted.len() / 2].clamp(1, TARGET_MAX_MS)
    }

    /// Checks and marks whether we may sign a new `RelayAckReceipt` for `(peer_relay_addr, kind, packet_digest)`.
    pub(super) fn claim_outbound_ack_slot(
        &mut self,
        peer_relay_addr: Address,
        traffic_kind: RelayTrafficKind,
        packet_digest: Hash32,
    ) -> bool {
        let count = self
            .outbound_ack_counts
            .get(&peer_relay_addr)
            .copied()
            .unwrap_or(0);
        if count >= MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH {
            return false;
        }
        if self.seen_inbound_packets.len() >= MAX_SEEN_INBOUND_PACKETS {
            return false;
        }
        let key = (peer_relay_addr, traffic_kind.as_u8(), packet_digest);
        if !self.seen_inbound_packets.insert(key) {
            return false;
        }
        self.outbound_ack_counts.insert(peer_relay_addr, count + 1);
        true
    }

    /// Inserts an already-verified [`SignedRelayReceipt`] earned by this node in `self.epoch`.
    pub(super) fn record_earned_receipt(&mut self, receipt: SignedRelayReceipt) -> bool {
        if receipt.epoch != self.epoch
            || receipt.relay_node == receipt.receiver_node
            || self.earned_receipts.len() >= MAX_RELAY_RECEIPTS_PER_BUNDLE
        {
            return false;
        }
        let key = (
            receipt.receiver_node,
            receipt.traffic_kind,
            receipt.packet_digest,
        );
        if !self.earned_keys.insert(key) {
            return false;
        }
        self.earned_receipts.push(receipt);
        true
    }

    /// Verifies and stores a `RelayReceiptBundle` for `(epoch, relay_node)` using `bundles` to
    /// authenticate every `receiver_node`.
    ///
    /// Returns:
    /// - `Ok(Some(root))` if newly stored (new `(relay_node, root)`),
    /// - `Ok(None)` if valid and already stored,
    /// - `Err(true)` if at least one receipt's `receiver_node` bundle is missing (caller may queue
    ///   for retry once `ValidatorKeyBundle` arrives),
    /// - `Err(false)` if invalid (forged, self-signed, wrong epoch/chain/relay, or empty/over cap).
    pub(super) fn ingest_verified_bundle(
        &mut self,
        chain: &ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        receipts: Vec<SignedRelayReceipt>,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Result<Option<Hash32>, bool> {
        if epoch != self.epoch
            || receipts.is_empty()
            || receipts.len() > MAX_RELAY_RECEIPTS_PER_BUNDLE
        {
            return Err(false);
        }
        for receipt in &receipts {
            if &receipt.chain != chain
                || receipt.epoch != epoch
                || receipt.relay_node != relay_node
                || receipt.receiver_node == relay_node
            {
                return Err(false);
            }
            let Some(bundle) = bundles.get(&receipt.receiver_node) else {
                return Err(true);
            };
            if !receipt.verify_with_bundle(chain, epoch, bundle) {
                return Err(false);
            }
        }
        let root = compute_receipt_root(epoch, relay_node, &receipts);
        if root == Hash32::ZERO {
            return Err(false);
        }
        if self.bundles_by_root.contains_key(&(relay_node, root)) {
            return Ok(None);
        }
        if self.bundles_by_root.len() >= MAX_BUNDLES_PER_EPOCH {
            return Err(false);
        }
        self.bundles_by_root.insert((relay_node, root), receipts);
        self.latest_root_by_relay.insert(relay_node, root);
        Ok(Some(root))
    }

    /// Buffers a bundle that could not yet be verified because a receiver's key bundle is missing.
    pub(super) fn buffer_pending_bundle(
        &mut self,
        epoch: EpochId,
        relay_node: Address,
        receipts: Vec<SignedRelayReceipt>,
    ) {
        if epoch != self.epoch || receipts.is_empty() {
            return;
        }
        if self.pending_bundles.len() >= MAX_PENDING_BUNDLES {
            self.pending_bundles.pop_front();
        }
        self.pending_bundles
            .push_back((epoch, relay_node, receipts));
    }

    /// Returns the verified receipts matching `(relay_node, receipt_root)` in `self.epoch`, if held.
    pub(super) fn bundle_for(
        &self,
        relay_node: Address,
        receipt_root: Hash32,
    ) -> Option<&[SignedRelayReceipt]> {
        self.bundles_by_root
            .get(&(relay_node, receipt_root))
            .map(Vec::as_slice)
    }

    /// Collects all verified receipts required by `commitments` (`(relay_node, packets, root)`).
    /// Returns `None` if any commitment's verified bundle is not currently held locally.
    pub(super) fn collect_receipts_for_commitments(
        &self,
        commitments: &[(Address, u32, Hash32)],
    ) -> Option<Vec<SignedRelayReceipt>> {
        let mut out = Vec::new();
        for &(relay_node, _, receipt_root) in commitments {
            if receipt_root == Hash32::ZERO {
                return None;
            }
            let bundle = self.bundle_for(relay_node, receipt_root)?;
            out.extend(bundle.iter().cloned());
        }
        Some(out)
    }

    /// Stores the exact relay bundles for `(epoch, digest)` so peers catching up can fetch them
    /// via `RequestRelayReceipts`.
    pub(super) fn remember_seal_bundles(
        &mut self,
        epoch: EpochId,
        digest: Hash32,
        bundles: Vec<(Address, Vec<SignedRelayReceipt>)>,
    ) {
        if digest == Hash32::ZERO || bundles.is_empty() {
            return;
        }
        let key = (epoch, digest);
        if self.seal_bundles.insert(key, bundles).is_none() {
            self.seal_bundle_order.push_back(key);
            while self.seal_bundle_order.len() > RETAINED_SEAL_BUNDLE_EPOCHS * 4 {
                if let Some(old) = self.seal_bundle_order.pop_front() {
                    self.seal_bundles.remove(&old);
                }
            }
        }
    }
}

impl NodeState {
    /// Whether `ProtocolRules::edge_relay_rewards` is active in `self.active_epoch`.
    pub(super) fn edge_relay_rewards_active(&self) -> bool {
        self.rules.rules_at(self.active_epoch).edge_relay_rewards
    }

    /// This node's canonical `EdgeRelay` share author & public key (`(author, author_pk)`).
    ///
    /// Uses `local_reward_pk` when it differs from `local_val_pk` so the node's `EdgeRelay` share
    /// (`reward: None`, `author_pk == reward_pk`) never collides with its CPU share
    /// (`author = local_address`, `reward_pk = local_reward_pk`) in `keys_named`, while both
    /// payouts land in the same `local_reward_pk.to_address()` reward account.
    pub(super) fn local_relay_identity(&self) -> (Address, PublicKey) {
        if self.local_reward_pk != self.local_val_pk {
            (
                relay_author_address(&self.local_reward_pk),
                self.local_reward_pk,
            )
        } else {
            (self.local_address, self.local_val_pk)
        }
    }

    /// Resolves the `EdgeRelay` author address for established peer `src` (`peer_val_addr`).
    fn resolve_peer_relay_addr(&self, peer_val_addr: Address) -> Address {
        if let Some(&(_, rew_pk)) = self.share_meta.get(&peer_val_addr) {
            return relay_author_address(&rew_pk);
        }
        if let Some(&rew_addr) = self.relay_book.peer_reward_addrs.get(&peer_val_addr) {
            return rew_addr;
        }
        if let Some((_, _, rew_pk)) = self
            .last_seal_shares
            .iter()
            .find(|(sh, _, _)| sh.author == peer_val_addr)
        {
            return relay_author_address(rew_pk);
        }
        peer_val_addr
    }

    /// Looks up a validator's [`HybridKeyBundle`] across live `validator_bundles`, `committee`,
    /// `committee_history`, and `seal_chain`.
    fn lookup_receiver_bundle(&self, receiver: &Address) -> Option<HybridKeyBundle> {
        if let Some(b) = self.validator_bundles.get(receiver) {
            return Some(b.clone());
        }
        if let Some(b) = self.committee.as_ref().and_then(|c| c.key_bundle(receiver)) {
            return Some(b.clone());
        }
        for c in &self.committee_history {
            if let Some(b) = c.key_bundle(receiver) {
                return Some(b.clone());
            }
        }
        self.seal_chain.bundles.get(receiver).cloned()
    }

    /// Builds a merged map of all known receiver `HybridKeyBundle`s for receipt verification and
    /// [`RelaySealContext`].
    pub(super) fn known_receiver_bundles(&self) -> BTreeMap<Address, HybridKeyBundle> {
        let mut out = self.validator_bundles.clone();
        for (addr, bundle) in &self.seal_chain.bundles {
            out.entry(*addr).or_insert_with(|| bundle.clone());
        }
        if let Some(c) = &self.committee {
            for m in c.members() {
                if let Some(b) = c.key_bundle(&m.address) {
                    out.entry(m.address).or_insert_with(|| b.clone());
                }
            }
        }
        out
    }

    /// Signs and sends a [`P2pMessage::RelayAckReceipt`] back to `src` after this node verified
    /// an eligible sender-motivated packet forwarded by `src` (`CLAIM-MINE-02`).
    pub(super) fn maybe_issue_relay_ack(
        &mut self,
        src: SocketAddr,
        traffic_kind: RelayTrafficKind,
        tag_byte: u8,
        item_digest: &Hash32,
    ) {
        if self.standby_locked
            || self.active_epoch == EpochId(0)
            || !self.edge_relay_rewards_active()
        {
            return;
        }
        let Some(comm) = &self.committee else {
            return;
        };
        if comm.get_member(&self.local_address).is_none() {
            return;
        }
        let Some(peer_val_addr) = self
            .sessions
            .get(&src)
            .filter(|p| p.hello.is_some())
            .map(|p| p.address)
        else {
            return;
        };
        if peer_val_addr == self.local_address {
            return;
        }
        let peer_relay_addr = self.resolve_peer_relay_addr(peer_val_addr);
        let (local_relay_addr, _) = self.local_relay_identity();
        if peer_relay_addr == self.local_address || peer_relay_addr == local_relay_addr {
            return;
        }
        let packet_digest = relay_packet_digest(tag_byte, item_digest);
        if !self
            .relay_book
            .claim_outbound_ack_slot(peer_relay_addr, traffic_kind, packet_digest)
        {
            return;
        }
        let chain = self.chain;
        let epoch = self.active_epoch;
        let Some(receipt) = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            peer_relay_addr,
            traffic_kind,
            packet_digest,
            self.identity.validator_keypair_mut(),
        ) else {
            return;
        };
        let _ = send_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            src,
            &P2pMessage::RelayAckReceipt { receipt },
        );
    }

    /// Handles an incoming [`P2pMessage::RelayAckReceipt`] from a receiver node we forwarded
    /// traffic to.
    pub(super) fn on_relay_ack_receipt(
        &mut self,
        _src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RelayAckReceipt { receipt } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || self.active_epoch == EpochId(0)
            || !self.edge_relay_rewards_active()
            || receipt.epoch != self.active_epoch
        {
            return Ok(Flow::Continue);
        }
        let (local_relay_addr, _) = self.local_relay_identity();
        if receipt.relay_node != local_relay_addr || receipt.receiver_node == local_relay_addr {
            return Ok(Flow::Continue);
        }
        // Only credit receipts from current committee members (guaranteed eligible PoNC receivers
        // on every validator, preventing non-mining Sybils from poisoning our `receipt_root`).
        let is_eligible_receiver = self
            .committee
            .as_ref()
            .is_some_and(|c| c.get_member(&receipt.receiver_node).is_some());
        if !is_eligible_receiver {
            return Ok(Flow::Continue);
        }
        let Some(bundle) = self.lookup_receiver_bundle(&receipt.receiver_node) else {
            return Ok(Flow::Continue);
        };
        if !receipt.verify_with_bundle(&self.chain, self.active_epoch, &bundle) {
            return Ok(Flow::Continue);
        }
        if self.relay_book.record_earned_receipt(receipt) {
            self.maybe_publish_local_relay_bundle(false);
        }
        Ok(Flow::Continue)
    }

    /// Handles an incoming [`P2pMessage::RelayReceiptBundle`] from a peer, verifies every receipt
    /// signature against known receiver [`HybridKeyBundle`]s, caches it by `(relay_node, root)`,
    /// and re-gossips newly accepted bundles once.
    pub(super) fn on_relay_receipt_bundle(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RelayReceiptBundle {
            epoch,
            relay_node,
            receipts,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || !self.rules.rules_at(epoch).edge_relay_rewards
            || epoch != self.active_epoch
        {
            return Ok(Flow::Continue);
        }
        let bundles = self.known_receiver_bundles();
        match self.relay_book.ingest_verified_bundle(
            &self.chain,
            epoch,
            relay_node,
            receipts.clone(),
            &bundles,
        ) {
            Ok(Some(_root)) => {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    Some(src),
                    &P2pMessage::RelayReceiptBundle {
                        epoch,
                        relay_node,
                        receipts,
                    },
                );
            }
            Ok(None) => {}
            Err(true) => {
                self.relay_book
                    .buffer_pending_bundle(epoch, relay_node, receipts);
            }
            Err(false) => {}
        }
        Ok(Flow::Continue)
    }

    /// Handles an incoming [`P2pMessage::RequestRelayReceipts`], sending any matching cached
    /// `RelayReceiptBundle`s (preceded by any needed receiver `ValidatorKeyBundle`s).
    pub(super) fn on_request_relay_receipts(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestRelayReceipts {
            epoch,
            receipt_bundle_digest,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked || !self.rules.rules_at(epoch).edge_relay_rewards {
            return Ok(Flow::Continue);
        }
        let to_send: Vec<(Address, Vec<SignedRelayReceipt>)> = if let Some(saved) = self
            .relay_book
            .seal_bundles
            .get(&(epoch, receipt_bundle_digest))
        {
            saved.clone()
        } else if epoch == self.active_epoch {
            self.relay_book
                .latest_root_by_relay
                .iter()
                .filter_map(|(&relay_node, &root)| {
                    self.relay_book
                        .bundles_by_root
                        .get(&(relay_node, root))
                        .map(|r| (relay_node, r.clone()))
                })
                .collect()
        } else {
            Vec::new()
        };
        if to_send.is_empty() {
            return Ok(Flow::Continue);
        }
        let mut sent_receivers = BTreeSet::new();
        for (_, receipts) in &to_send {
            for r in receipts {
                if sent_receivers.insert(r.receiver_node)
                    && let Some(bundle) = self.lookup_receiver_bundle(&r.receiver_node)
                {
                    let _ = send_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        src,
                        &P2pMessage::ValidatorKeyBundle { bundle },
                    );
                }
            }
        }
        for (relay_node, receipts) in to_send {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::RelayReceiptBundle {
                    epoch,
                    relay_node,
                    receipts,
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// Re-checks any pending `RelayReceiptBundle`s that were waiting on receiver `ValidatorKeyBundle`s.
    pub(super) fn retry_pending_relay_bundles(&mut self) {
        if self.relay_book.pending_bundles.is_empty() || !self.edge_relay_rewards_active() {
            return;
        }
        let bundles = self.known_receiver_bundles();
        let pending = std::mem::take(&mut self.relay_book.pending_bundles);
        let mut still_pending = VecDeque::new();
        for (epoch, relay_node, receipts) in pending {
            if epoch != self.active_epoch {
                continue;
            }
            match self.relay_book.ingest_verified_bundle(
                &self.chain,
                epoch,
                relay_node,
                receipts.clone(),
                &bundles,
            ) {
                Ok(Some(_)) => {
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::RelayReceiptBundle {
                            epoch,
                            relay_node,
                            receipts,
                        },
                    );
                }
                Ok(None) | Err(false) => {}
                Err(true) => still_pending.push_back((epoch, relay_node, receipts)),
            }
        }
        self.relay_book.pending_bundles = still_pending;
    }

    /// Publishes (or updates) this node's local `EdgeRelay` share and gossips its matching
    /// `RelayReceiptBundle` once it has verified receipts from at least `min_distinct_relay_peers`.
    pub(super) fn maybe_publish_local_relay_bundle(&mut self, force: bool) {
        if self.standby_locked
            || self.awaiting_initial_sync
            || self.wan_sync.peer.is_some()
            || self.active_epoch == EpochId(0)
            || !self.edge_relay_rewards_active()
            || self.committee.is_none()
            || self.relay_book.earned_receipts.is_empty()
        {
            return;
        }
        let now = Instant::now();
        if !force
            && self
                .relay_book
                .last_published_at
                .is_some_and(|t| now.saturating_duration_since(t) < RELAY_PUBLISH_INTERVAL)
        {
            return;
        }
        let epoch = self.active_epoch;
        let (local_relay_addr, local_relay_pk) = self.local_relay_identity();
        let selected =
            select_publishable_bundle(epoch, local_relay_addr, &self.relay_book.earned_receipts);
        if selected.is_empty() {
            return;
        }
        let distinct_receivers: BTreeSet<Address> =
            selected.iter().map(|r| r.receiver_node).collect();
        if distinct_receivers.len() < min_distinct_relay_peers(self.cfg.network) {
            return;
        }
        let receipt_root = compute_receipt_root(epoch, local_relay_addr, &selected);
        if receipt_root == Hash32::ZERO {
            return;
        }
        if self.relay_book.last_published_root == Some(receipt_root) {
            return;
        }
        let Some(relay_share) = ComputeShare::new_edge_relay_share(
            epoch,
            local_relay_addr,
            Vec::new(),
            selected.len() as u32,
            receipt_root,
        ) else {
            return;
        };
        if self
            .share_dag
            .upsert_best_edge_relay_share(relay_share.clone())
            != Ok(true)
        {
            return;
        }
        self.relay_book
            .note_relay_share_key(local_relay_addr, local_relay_pk);
        self.share_meta
            .insert(local_relay_addr, (local_relay_pk, local_relay_pk));
        self.relay_book
            .bundles_by_root
            .insert((local_relay_addr, receipt_root), selected.clone());
        self.relay_book
            .latest_root_by_relay
            .insert(local_relay_addr, receipt_root);
        self.relay_book.last_published_root = Some(receipt_root);
        self.relay_book.last_published_at = Some(now);

        // Broadcast bundle FIRST so peers hold the receipts when the share & seal arrive.
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            None,
            &P2pMessage::RelayReceiptBundle {
                epoch,
                relay_node: local_relay_addr,
                receipts: selected,
            },
        );
        self.broadcast_share_gossip(
            None,
            &P2pMessage::GossipShare {
                share: relay_share,
                author_pubkey: local_relay_pk,
                reward_pubkey: local_relay_pk,
            },
        );
    }

    /// Periodic maintenance hook for relay rewards (called from `NodeState::maintenance`).
    pub(super) fn tend_relay_rewards(&mut self) {
        if !self.edge_relay_rewards_active() {
            return;
        }
        self.retry_pending_relay_bundles();
        self.maybe_publish_local_relay_bundle(false);
    }

    /// Prepares the relay portion of a newly proposed seal:
    /// 1. Filters out any `EdgeRelay` share whose verified bundle is not held locally.
    /// 2. Computes `SealRelayRef` (`receipt_bundle_digest`, `confirm_ms`, `relay_count`).
    /// 3. Remembers and broadcasts the included `RelayReceiptBundle`s so peers have them ready.
    pub(super) fn prepare_seal_relay_ref(
        &mut self,
        epoch: EpochId,
        shares: &mut Vec<(ComputeShare, PublicKey, PublicKey)>,
    ) -> SealRelayRef {
        self.maybe_publish_local_relay_bundle(true);
        self.relay_book
            .restore_relay_share_meta(&self.share_dag, &mut self.share_meta);
        shares.retain(|(sh, _, _)| match sh.work {
            WorkProof::EdgeRelay { receipt_root, .. } => {
                receipt_root != Hash32::ZERO
                    && self
                        .relay_book
                        .bundle_for(sh.author, receipt_root)
                        .is_some()
            }
            _ => true,
        });
        let commitments: Vec<(Address, u32, Hash32)> = shares
            .iter()
            .filter_map(|(sh, _, _)| match sh.work {
                WorkProof::EdgeRelay {
                    relayed_packets,
                    receipt_root,
                } => Some((sh.author, relayed_packets, receipt_root)),
                _ => None,
            })
            .collect();
        let digest = compute_seal_relay_bundle_digest(epoch, &commitments);
        let confirm_ms = self.relay_book.epoch_confirm_ms();
        let mut to_broadcast = Vec::with_capacity(commitments.len());
        for &(relay_node, _, receipt_root) in &commitments {
            if let Some(receipts) = self.relay_book.bundle_for(relay_node, receipt_root) {
                to_broadcast.push((relay_node, receipts.to_vec()));
            }
        }
        if !to_broadcast.is_empty() {
            self.relay_book
                .remember_seal_bundles(epoch, digest, to_broadcast.clone());
            for (relay_node, receipts) in to_broadcast {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::RelayReceiptBundle {
                        epoch,
                        relay_node,
                        receipts,
                    },
                );
            }
        }
        SealRelayRef {
            receipt_bundle_digest: digest,
            confirm_ms,
            relay_count: commitments.len() as u32,
        }
    }

    /// Requests missing relay receipt bundles for `(epoch, digest)` with cooldown.
    pub(super) fn request_missing_relay_receipts(
        &mut self,
        epoch: EpochId,
        receipt_bundle_digest: Hash32,
        from: Option<SocketAddr>,
    ) {
        let now = Instant::now();
        let key = (epoch, receipt_bundle_digest);
        if self
            .relay_book
            .last_requested
            .get(&key)
            .is_some_and(|t| now.saturating_duration_since(*t) < RELAY_REQUEST_COOLDOWN)
        {
            return;
        }
        self.relay_book.last_requested.insert(key, now);
        let req = P2pMessage::RequestRelayReceipts {
            epoch,
            receipt_bundle_digest,
        };
        match from {
            Some(peer) => {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &req);
            }
            None => broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &req),
        }
    }

    /// Judges a proposed seal's `reserves.relay` field against `commitments` (`EdgeRelay` shares
    /// inside `verified.dag.edge_relay_commitments()`).
    ///
    /// Returns `None` when valid and all required receipt bundles are held locally; otherwise returns
    /// `Some(Verdict::Invalid)` or `Some(Verdict::AwaitingOps)` (after requesting missing bundles).
    pub(super) fn judge_seal_relay_commitments(
        &mut self,
        epoch: EpochId,
        commitments: &[(Address, u32, Hash32)],
        reserves: &SealReserves,
        from: Option<SocketAddr>,
    ) -> Option<Verdict> {
        let active = self.rules.rules_at(epoch).edge_relay_rewards;
        if !active {
            return reserves.relay.is_some().then_some(Verdict::Invalid);
        }
        let Some(relay_ref) = reserves.relay else {
            return Some(Verdict::Invalid);
        };
        if relay_ref.confirm_ms == 0 || relay_ref.confirm_ms > TARGET_MAX_MS {
            return Some(Verdict::Invalid);
        }
        if relay_ref.relay_count as usize != commitments.len() {
            return Some(Verdict::Invalid);
        }
        let expected_digest = compute_seal_relay_bundle_digest(epoch, commitments);
        if relay_ref.receipt_bundle_digest != expected_digest {
            return Some(Verdict::Invalid);
        }
        if !commitments.is_empty() {
            self.retry_pending_relay_bundles();
            if self
                .relay_book
                .collect_receipts_for_commitments(commitments)
                .is_none()
            {
                self.request_missing_relay_receipts(epoch, relay_ref.receipt_bundle_digest, from);
                return Some(Verdict::AwaitingOps);
            }
        }
        None
    }

    /// Ensures all relay bundles for a decided seal are held locally before applying it; returns
    /// `true` if the seal must be held back while fetching missing bundles.
    pub(super) fn need_relay_bundles_for_decided_seal(
        &mut self,
        epoch: EpochId,
        verified: &VerifiedSeal,
        reserves: &SealReserves,
        from: Option<SocketAddr>,
    ) -> bool {
        if !self.rules.rules_at(epoch).edge_relay_rewards {
            return false;
        }
        let Some(relay_ref) = reserves.relay else {
            return false;
        };
        let commitments = verified.dag.edge_relay_commitments();
        if commitments.is_empty() {
            return false;
        }
        self.retry_pending_relay_bundles();
        if self
            .relay_book
            .collect_receipts_for_commitments(&commitments)
            .is_some()
        {
            return false;
        }
        self.request_missing_relay_receipts(epoch, relay_ref.receipt_bundle_digest, from);
        true
    }

    /// Builds the [`RelaySealContext`] for applying `epoch`'s seal, and records its bundles in
    /// `seal_bundles` so lagging peers can fetch them via `RequestRelayReceipts`.
    pub(super) fn build_relay_seal_context(
        &mut self,
        epoch: EpochId,
        verified: &VerifiedSeal,
        reserves: &SealReserves,
    ) -> Option<RelaySealContext> {
        if !self.rules.rules_at(epoch).edge_relay_rewards {
            return None;
        }
        let relay_ref = reserves.relay?;
        let commitments = verified.dag.edge_relay_commitments();
        let relay_receipts = self
            .relay_book
            .collect_receipts_for_commitments(&commitments)
            .unwrap_or_default();
        if !commitments.is_empty() {
            let mut bundles = Vec::with_capacity(commitments.len());
            for &(relay_node, _, receipt_root) in &commitments {
                if let Some(r) = self.relay_book.bundle_for(relay_node, receipt_root) {
                    bundles.push((relay_node, r.to_vec()));
                }
            }
            self.relay_book
                .remember_seal_bundles(epoch, relay_ref.receipt_bundle_digest, bundles);
        }
        Some(RelaySealContext {
            chain: Some(self.chain),
            relay_receipts,
            epoch_confirm_ms: Some(relay_ref.confirm_ms.clamp(1, TARGET_MAX_MS)),
            receiver_bundles: self.known_receiver_bundles(),
        })
    }
}

/// Deterministic release-suite probe for `mesh.relay_rewards`.
pub(super) fn release_probe_line() -> String {
    let empty_digest = compute_seal_relay_bundle_digest(EpochId(1), &[]);
    let sample_digest = compute_seal_relay_bundle_digest(
        EpochId(1),
        &[(Address::from_bytes([0x11; 32]), 3, Hash32([0x22; 32]))],
    );
    let mut book = RelayBook::new(EpochId(1));
    let default_ms = book.epoch_confirm_ms();
    book.record_confirm_ms(120);
    book.record_confirm_ms(400);
    book.record_confirm_ms(200);
    let median_ms = book.epoch_confirm_ms();
    format!(
        "mesh.relay_rewards empty_zero={} non_empty={} default_ms={default_ms} median_ms={median_ms}",
        empty_digest == Hash32::ZERO,
        sample_digest != Hash32::ZERO,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hybrid_identity(seed: [u8; 32]) -> (PeerIdentity, HybridKeyBundle) {
        let id = PeerIdentity::from_seed(seed);
        let bundle = id.validator_key_bundle().clone();
        (id, bundle)
    }

    /// Proves CLAIM-MINE-02: forged, tampered, wrong-epoch, wrong-chain, unknown-Sybil, and
    /// self-signed relay receipt bundles are rejected by `RelayBook`, while genuine receipts from
    /// distinct eligible receivers are accepted, bounded, and hashed deterministically.
    #[test]
    fn relay_book_rejects_forged_self_and_sybil_bundles_and_accepts_genuine() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let other_chain = NetworkProfile::Mainnet.chain_domain();
        let epoch = EpochId(3);
        let relay = Address::from_bytes([0xaa; 32]);

        let (mut r1_id, r1_bundle) = hybrid_identity([1u8; 32]);
        let (mut r2_id, r2_bundle) = hybrid_identity([2u8; 32]);
        let (mut sybil_id, _sybil_bundle) = hybrid_identity([3u8; 32]);

        let mut known_bundles = BTreeMap::new();
        known_bundles.insert(r1_id.address(), r1_bundle);
        known_bundles.insert(r2_id.address(), r2_bundle);

        let pkt1 = relay_packet_digest(1, &Hash32([0x10; 32]));
        let pkt2 = relay_packet_digest(2, &Hash32([0x20; 32]));
        let good1 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            r1_id.validator_keypair_mut(),
        )
        .expect("signed by r1");
        let good2 = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::ContractOp,
            pkt2,
            r2_id.validator_keypair_mut(),
        )
        .expect("signed by r2");

        let mut book = RelayBook::new(epoch);

        // 1. Forged signature rejected.
        let mut forged = good1.clone();
        forged.signature[10] ^= 0xff;
        assert_eq!(
            book.ingest_verified_bundle(&chain, epoch, relay, vec![forged], &known_bundles),
            Err(false)
        );

        // 2. Wrong epoch rejected.
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                EpochId(epoch.0 + 1),
                relay,
                vec![good1.clone()],
                &known_bundles,
            ),
            Err(false)
        );

        // 3. Wrong chain rejected.
        let wrong_chain_receipt = SignedRelayReceipt::sign_with_hybrid(
            other_chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            r1_id.validator_keypair_mut(),
        )
        .expect("signed on mainnet chain");
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                epoch,
                relay,
                vec![wrong_chain_receipt],
                &known_bundles,
            ),
            Err(false)
        );

        // 4. Self-receipt rejected even if fabricated manually.
        let mut self_receipt = good1.clone();
        self_receipt.relay_node = self_receipt.receiver_node;
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                epoch,
                self_receipt.relay_node,
                vec![self_receipt],
                &known_bundles,
            ),
            Err(false)
        );

        // 5. Unknown/Sybil receiver missing from `known_bundles` is not admitted (Err(true) -> pending).
        let sybil_receipt = SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            RelayTrafficKind::FastPayment,
            pkt1,
            sybil_id.validator_keypair_mut(),
        )
        .expect("signed by sybil");
        assert_eq!(
            book.ingest_verified_bundle(&chain, epoch, relay, vec![sybil_receipt], &known_bundles),
            Err(true)
        );

        // 6. Genuine 2-peer bundle is accepted and indexed by exact canonical receipt_root.
        let expected_root = compute_receipt_root(epoch, relay, &[good1.clone(), good2.clone()]);
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                epoch,
                relay,
                vec![good1.clone(), good2.clone()],
                &known_bundles,
            ),
            Ok(Some(expected_root))
        );
        // Duplicate bundle is idempotent (`Ok(None)`).
        assert_eq!(
            book.ingest_verified_bundle(
                &chain,
                epoch,
                relay,
                vec![good1, good2],
                &known_bundles,
            ),
            Ok(None)
        );
        assert_eq!(book.bundle_for(relay, expected_root).map(<[_]>::len), Some(2));
    }

    /// Proves CLAIM-MINE-02: outbound relay acknowledgements are deduplicated per packet and
    /// strictly capped at `MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH` (`16`) per peer per epoch, and
    /// `epoch_confirm_ms` computes the clamped median.
    #[test]
    fn relay_book_caps_outbound_acks_and_computes_median_confirm_ms() {
        let mut book = RelayBook::new(EpochId(5));
        let peer = Address::from_bytes([0x55; 32]);
        let same_pkt = Hash32([0x99; 32]);

        assert!(book.claim_outbound_ack_slot(peer, RelayTrafficKind::FastPayment, same_pkt));
        assert!(
            !book.claim_outbound_ack_slot(peer, RelayTrafficKind::FastPayment, same_pkt),
            "duplicate packet must not be acked twice"
        );
        for i in 1..MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.to_le_bytes());
            assert!(book.claim_outbound_ack_slot(
                peer,
                RelayTrafficKind::FastPayment,
                Hash32(b)
            ));
        }
        assert!(
            !book.claim_outbound_ack_slot(peer, RelayTrafficKind::FastPayment, Hash32([0xff; 32])),
            "outbound acks per peer must stop at MAX_RELAY_CREDIT_PER_PAIR_PER_EPOCH"
        );

        assert_eq!(book.epoch_confirm_ms(), TARGET_GENESIS_MS);
        book.record_confirm_ms(0); // clamped to 1
        book.record_confirm_ms(500);
        book.record_confirm_ms(u64::MAX); // clamped to TARGET_MAX_MS
        assert_eq!(book.epoch_confirm_ms(), 500);
    }
}
