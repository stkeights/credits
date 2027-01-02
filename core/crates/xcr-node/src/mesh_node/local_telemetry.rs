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

//! Read-only in-process telemetry snapshots for a running local mesh node.
//!
//! Published once per second from [`NodeState::maintenance`] and cleared on node shutdown so
//! embedded callers (such as Desktop and Console) can inspect peer RTTs, NAT topology, flow
//! rates, queue depths, and committee state without mutating any wire, protocol, or consensus
//! behavior.

use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_p2p::{NatTopology, P2pMessage};

use super::*;

/// Minimum interval between published [`LocalNodeTelemetrySnapshot`] refreshes.
pub(super) const LOCAL_TELEMETRY_PUBLISH_INTERVAL: Duration = Duration::from_secs(1);

/// Read-only per-peer telemetry entry included in [`LocalNodeTelemetrySnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PeerTelemetryEntry {
    pub peer_id_hex: String,
    pub addr: String,
    pub role_label: String,
    pub build_label: String,
    pub inbound: bool,
    pub verified: bool,
    pub rtt_ms: Option<u32>,
    pub uptime_secs: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub last_seen_secs_ago: u64,
}

/// Read-only NAT classification summary included in [`LocalNodeTelemetrySnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NatSummary {
    pub kind_label: String,
    pub observed_external_addr: Option<String>,
    pub hairpin_or_relay_active: bool,
    pub upnp_or_mapped: bool,
}

/// Read-only node-wide P2P traffic counters and byte-rate estimates.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FlowCountersSnapshot {
    pub tx_bytes_total: u64,
    pub rx_bytes_total: u64,
    pub tx_packets_total: u64,
    pub rx_packets_total: u64,
    pub gossip_tx_packets: u64,
    pub gossip_rx_packets: u64,
    pub consensus_tx_packets: u64,
    pub consensus_rx_packets: u64,
    pub sync_tx_packets: u64,
    pub sync_rx_packets: u64,
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
}

/// Point-in-time read-only telemetry snapshot for one running local mesh node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalNodeTelemetrySnapshot {
    pub captured_at_unix_ms: u64,
    pub network: NetworkProfile,
    pub local_node_id_hex: String,
    pub listen_addr: String,
    pub node_running: bool,
    pub peers: Vec<PeerTelemetryEntry>,
    pub inbound_count: usize,
    pub outbound_count: usize,
    pub median_rtt_ms: Option<u32>,
    pub nat: NatSummary,
    pub flow: FlowCountersSnapshot,
    pub committee_active: bool,
    pub committee_epoch: u64,
    pub relay_count: usize,
    pub dht_estimated_nodes: u64,
    pub dandelion_stem_hops: u32,
    pub receive_queue_depth: usize,
    pub receive_queue_dropped: u64,
    pub gossip_outbox_depth: usize,
}

/// Traffic bucket used for read-only packet counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrafficCategory {
    Gossip,
    Consensus,
    Sync,
    Other,
}

/// Classifies a [`P2pMessage`] into a read-only telemetry counter bucket.
pub(crate) fn classify_p2p_message(msg: &P2pMessage) -> TrafficCategory {
    match msg {
        P2pMessage::SealProposal { .. }
        | P2pMessage::SealVote { .. }
        | P2pMessage::SealVoteV2 { .. }
        | P2pMessage::SealCommit { .. }
        | P2pMessage::GenesisSeal { .. }
        | P2pMessage::SealHandoverVote { .. }
        | P2pMessage::SealHandover { .. }
        | P2pMessage::SealLinkProof { .. }
        | P2pMessage::QuorumVoteRequest { .. }
        | P2pMessage::QuorumVoteReply { .. }
        | P2pMessage::FinalityCommit { .. }
        | P2pMessage::FinalityCommitCompact { .. }
        | P2pMessage::PoolSpendVoteRequest { .. }
        | P2pMessage::PoolSpendCommit { .. }
        | P2pMessage::SealPoolSpends { .. }
        | P2pMessage::BftDagVertex { .. }
        | P2pMessage::BftDagOrderVote { .. }
        | P2pMessage::BftDagOrderCommit { .. }
        | P2pMessage::ConsensusTxOp { .. }
        | P2pMessage::EncryptedTxEnvelope { .. }
        | P2pMessage::CompactBlockAnnounce { .. } => TrafficCategory::Consensus,

        P2pMessage::SyncChunkRequest { .. }
        | P2pMessage::SyncChunkResponse { .. }
        | P2pMessage::SyncRangeRequest { .. }
        | P2pMessage::SyncRangeResponse { .. }
        | P2pMessage::RequestSeal { .. }
        | P2pMessage::RequestSealPoolSpends { .. }
        | P2pMessage::RequestPoolSpends { .. }
        | P2pMessage::CommitSummary { .. }
        | P2pMessage::RequestCommits { .. }
        | P2pMessage::RequestSenderCommits { .. }
        | P2pMessage::RequestContractOps { .. }
        | P2pMessage::RequestStealthFunding { .. }
        | P2pMessage::RequestStealthAddress { .. }
        | P2pMessage::RequestGenesisProof
        | P2pMessage::AnnounceGenesisProof { .. }
        | P2pMessage::RequestReleaseChunk { .. }
        | P2pMessage::ReleaseChunkNotHeld { .. }
        | P2pMessage::ReleaseChunkData { .. }
        | P2pMessage::RequestRelayReceipts { .. }
        | P2pMessage::RequestBftDagBatch { .. }
        | P2pMessage::RequestZkFoldBatchProof { .. }
        | P2pMessage::RequestSketchMissing { .. } => TrafficCategory::Sync,

        P2pMessage::ReliableGossip { .. }
        | P2pMessage::GossipAck { .. }
        | P2pMessage::GossipShare { .. }
        | P2pMessage::GossipStealthOutput { .. }
        | P2pMessage::GossipStealthOutputV2 { .. }
        | P2pMessage::GossipStealthOutputV3 { .. }
        | P2pMessage::GossipHolderSignal { .. }
        | P2pMessage::ContractOp { .. }
        | P2pMessage::GossipSketch { .. }
        | P2pMessage::AnnounceNodeRelease { .. }
        | P2pMessage::SwarmBitfield { .. }
        | P2pMessage::AnnounceTransportLocators { .. }
        | P2pMessage::RelayAckReceipt { .. }
        | P2pMessage::RelayReceiptBundle { .. }
        | P2pMessage::GossipZkFoldBatchProof { .. }
        | P2pMessage::GossipDa2DCellSample { .. }
        | P2pMessage::ValidatorKeyBundle { .. }
        | P2pMessage::DiscoverPing { .. }
        | P2pMessage::DiscoverPong { .. }
        | P2pMessage::KademliaFindNode { .. }
        | P2pMessage::KademliaFindNodeReply { .. }
        | P2pMessage::PublishPeerEndpoint { .. }
        | P2pMessage::LookupPeerEndpoint { .. }
        | P2pMessage::PeerEndpointRecordReply { .. }
        | P2pMessage::RequestHolePunch { .. }
        | P2pMessage::HolePunchRendezvous { .. }
        | P2pMessage::HolePunchRelay { .. } => TrafficCategory::Gossip,

        P2pMessage::Hello { .. } => TrafficCategory::Other,
    }
}

/// Lightweight per-session traffic and RTT counters stored directly on [`EstablishedPeer`].
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PeerTelemetryState {
    pub(super) tx_bytes: u64,
    pub(super) rx_bytes: u64,
    pub(super) tx_packets: u64,
    pub(super) rx_packets: u64,
    pub(super) gossip_tx_packets: u64,
    pub(super) gossip_rx_packets: u64,
    pub(super) consensus_tx_packets: u64,
    pub(super) consensus_rx_packets: u64,
    pub(super) sync_tx_packets: u64,
    pub(super) sync_rx_packets: u64,
    pub(super) rtt_ewma_ms: Option<u32>,
    pub(super) last_ping_sent_at: Option<Instant>,
}

impl PeerTelemetryState {
    #[inline]
    pub(super) fn record_tx(&mut self, bytes: u64, category: TrafficCategory) {
        self.tx_bytes = self.tx_bytes.saturating_add(bytes);
        self.tx_packets = self.tx_packets.saturating_add(1);
        match category {
            TrafficCategory::Gossip => {
                self.gossip_tx_packets = self.gossip_tx_packets.saturating_add(1);
            }
            TrafficCategory::Consensus => {
                self.consensus_tx_packets = self.consensus_tx_packets.saturating_add(1);
            }
            TrafficCategory::Sync => {
                self.sync_tx_packets = self.sync_tx_packets.saturating_add(1);
            }
            TrafficCategory::Other => {}
        }
    }

    #[inline]
    pub(super) fn record_rx_frame(&mut self, bytes: u64) {
        self.rx_bytes = self.rx_bytes.saturating_add(bytes);
        self.rx_packets = self.rx_packets.saturating_add(1);
    }

    #[inline]
    pub(super) fn record_rx_category(&mut self, category: TrafficCategory) {
        match category {
            TrafficCategory::Gossip => {
                self.gossip_rx_packets = self.gossip_rx_packets.saturating_add(1);
            }
            TrafficCategory::Consensus => {
                self.consensus_rx_packets = self.consensus_rx_packets.saturating_add(1);
            }
            TrafficCategory::Sync => {
                self.sync_rx_packets = self.sync_rx_packets.saturating_add(1);
            }
            TrafficCategory::Other => {}
        }
    }
}

/// Monotonic node-wide counter accumulator across active and retired sessions.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct FlowTotals {
    pub(super) tx_bytes_total: u64,
    pub(super) rx_bytes_total: u64,
    pub(super) tx_packets_total: u64,
    pub(super) rx_packets_total: u64,
    pub(super) gossip_tx_packets: u64,
    pub(super) gossip_rx_packets: u64,
    pub(super) consensus_tx_packets: u64,
    pub(super) consensus_rx_packets: u64,
    pub(super) sync_tx_packets: u64,
    pub(super) sync_rx_packets: u64,
}

impl FlowTotals {
    #[inline]
    pub(super) fn add_peer(&mut self, peer: &PeerTelemetryState) {
        self.tx_bytes_total = self.tx_bytes_total.saturating_add(peer.tx_bytes);
        self.rx_bytes_total = self.rx_bytes_total.saturating_add(peer.rx_bytes);
        self.tx_packets_total = self.tx_packets_total.saturating_add(peer.tx_packets);
        self.rx_packets_total = self.rx_packets_total.saturating_add(peer.rx_packets);
        self.gossip_tx_packets = self
            .gossip_tx_packets
            .saturating_add(peer.gossip_tx_packets);
        self.gossip_rx_packets = self
            .gossip_rx_packets
            .saturating_add(peer.gossip_rx_packets);
        self.consensus_tx_packets = self
            .consensus_tx_packets
            .saturating_add(peer.consensus_tx_packets);
        self.consensus_rx_packets = self
            .consensus_rx_packets
            .saturating_add(peer.consensus_rx_packets);
        self.sync_tx_packets = self.sync_tx_packets.saturating_add(peer.sync_tx_packets);
        self.sync_rx_packets = self.sync_rx_packets.saturating_add(peer.sync_rx_packets);
    }
}

/// Tracks retired-session traffic totals and computes per-second TX/RX byte rates between
/// consecutive telemetry snapshot captures.
#[derive(Clone, Debug, Default)]
pub(super) struct LocalFlowTracker {
    retired: FlowTotals,
    last_sample_at: Option<Instant>,
    last_sample_tx_bytes: u64,
    last_sample_rx_bytes: u64,
    last_tx_bytes_per_sec: u64,
    last_rx_bytes_per_sec: u64,
}

impl LocalFlowTracker {
    /// Folds a disconnected or evicted peer's counters into `retired` so node-wide totals remain
    /// strictly monotonic across peer churn.
    #[inline]
    pub(super) fn retire_peer(&mut self, peer: &PeerTelemetryState) {
        self.retired.add_peer(peer);
    }

    /// Computes a [`FlowCountersSnapshot`] from `retired` plus all currently active `peers`,
    /// updating byte-per-second rate deltas against the previous capture timestamp.
    pub(super) fn snapshot_with_peers<'a>(
        &mut self,
        peers: impl IntoIterator<Item = &'a PeerTelemetryState>,
        now: Instant,
    ) -> FlowCountersSnapshot {
        let mut total = self.retired;
        for peer in peers {
            total.add_peer(peer);
        }
        if let Some(prev_at) = self.last_sample_at {
            let elapsed_ms =
                u64::try_from(now.saturating_duration_since(prev_at).as_millis())
                    .unwrap_or(u64::MAX);
            if elapsed_ms > 0 {
                self.last_tx_bytes_per_sec = compute_bytes_per_sec(
                    self.last_sample_tx_bytes,
                    total.tx_bytes_total,
                    elapsed_ms,
                );
                self.last_rx_bytes_per_sec = compute_bytes_per_sec(
                    self.last_sample_rx_bytes,
                    total.rx_bytes_total,
                    elapsed_ms,
                );
                self.last_sample_at = Some(now);
                self.last_sample_tx_bytes = total.tx_bytes_total;
                self.last_sample_rx_bytes = total.rx_bytes_total;
            }
        } else {
            self.last_sample_at = Some(now);
            self.last_sample_tx_bytes = total.tx_bytes_total;
            self.last_sample_rx_bytes = total.rx_bytes_total;
            self.last_tx_bytes_per_sec = 0;
            self.last_rx_bytes_per_sec = 0;
        }
        FlowCountersSnapshot {
            tx_bytes_total: total.tx_bytes_total,
            rx_bytes_total: total.rx_bytes_total,
            tx_packets_total: total.tx_packets_total,
            rx_packets_total: total.rx_packets_total,
            gossip_tx_packets: total.gossip_tx_packets,
            gossip_rx_packets: total.gossip_rx_packets,
            consensus_tx_packets: total.consensus_tx_packets,
            consensus_rx_packets: total.consensus_rx_packets,
            sync_tx_packets: total.sync_tx_packets,
            sync_rx_packets: total.sync_rx_packets,
            tx_bytes_per_sec: self.last_tx_bytes_per_sec,
            rx_bytes_per_sec: self.last_rx_bytes_per_sec,
        }
    }
}

/// Computes an exponentially weighted moving average RTT in milliseconds:
/// `None` initializes to `sample_ms`; `Some(prev)` updates to `(prev * 3 + sample_ms) / 4`.
pub(crate) fn update_ewma_rtt(prev: Option<u32>, sample_ms: u32) -> u32 {
    match prev {
        None => sample_ms,
        Some(old) => {
            let smoothed = (u64::from(old)
                .saturating_mul(3)
                .saturating_add(u64::from(sample_ms)))
                / 4;
            u32::try_from(smoothed).unwrap_or(u32::MAX)
        }
    }
}

/// Computes the median RTT in milliseconds across peers that have a measured `rtt_ms`.
pub(crate) fn compute_median_rtt(peers: &[PeerTelemetryEntry]) -> Option<u32> {
    let mut rtts: Vec<u32> = peers.iter().filter_map(|p| p.rtt_ms).collect();
    if rtts.is_empty() {
        return None;
    }
    rtts.sort_unstable();
    let mid = rtts.len() / 2;
    if rtts.len() % 2 == 1 {
        Some(rtts[mid])
    } else {
        let avg = (u64::from(rtts[mid - 1]).saturating_add(u64::from(rtts[mid]))) / 2;
        Some(u32::try_from(avg).unwrap_or(u32::MAX))
    }
}

/// Computes a byte-per-second rate from a monotonic byte counter delta and elapsed milliseconds.
pub(crate) fn compute_bytes_per_sec(prev_bytes: u64, now_bytes: u64, elapsed_ms: u64) -> u64 {
    if elapsed_ms == 0 {
        return 0;
    }
    let delta = now_bytes.saturating_sub(prev_bytes);
    let scaled = u128::from(delta).saturating_mul(1_000) / u128::from(elapsed_ms);
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

static LOCAL_TELEMETRY_STORE: OnceLock<RwLock<Vec<(NetworkProfile, LocalNodeTelemetrySnapshot)>>> =
    OnceLock::new();

fn telemetry_store() -> &'static RwLock<Vec<(NetworkProfile, LocalNodeTelemetrySnapshot)>> {
    LOCAL_TELEMETRY_STORE.get_or_init(|| RwLock::new(Vec::new()))
}

/// Publishes the latest read-only telemetry snapshot for `snapshot.network`.
pub(crate) fn publish_local_node_telemetry(snapshot: LocalNodeTelemetrySnapshot) {
    let mut guard = telemetry_store()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, existing)) = guard.iter_mut().find(|(net, _)| *net == snapshot.network) {
        *existing = snapshot;
    } else {
        guard.push((snapshot.network, snapshot));
    }
}

/// Clears any published local telemetry snapshot for `network` (called on node shutdown).
pub(crate) fn clear_local_node_telemetry(network: NetworkProfile) {
    let mut guard = telemetry_store()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|(net, _)| *net != network);
}

/// Returns the latest published read-only telemetry snapshot for `network`, if a local node is
/// currently running for that network in this process.
pub fn current_local_node_telemetry(network: NetworkProfile) -> Option<LocalNodeTelemetrySnapshot> {
    let guard = telemetry_store()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .iter()
        .find(|(net, _)| *net == network)
        .map(|(_, snap)| snap.clone())
}

impl NodeState {
    /// Captures a read-only [`LocalNodeTelemetrySnapshot`] from live in-process node state.
    pub(super) fn build_local_telemetry_snapshot(
        &mut self,
        now: Instant,
    ) -> LocalNodeTelemetrySnapshot {
        let captured_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);

        let mut peers = Vec::with_capacity(self.peers.sessions.len());
        let mut inbound_count = 0usize;
        let mut outbound_count = 0usize;

        for (&sock, peer) in &self.peers.sessions {
            let inbound = !peer.outbound;
            if inbound {
                inbound_count = inbound_count.saturating_add(1);
            } else {
                outbound_count = outbound_count.saturating_add(1);
            }
            let canon_sock = xcr_p2p::canonical_peer_addr(sock);
            let effective_addr = self.effective_peer_validator_addr(sock, peer);
            let is_validator = self
                .consensus
                .committee
                .as_ref()
                .is_some_and(|c| self.session_matches_committee(&sock, &peer.address, c));
            let is_relay = self.consensus.relay_book.is_known_relay(&effective_addr)
                || self.consensus.relay_book.is_known_relay(&peer.address);
            let is_bootstrap = self.peers.anchors.contains(&canon_sock)
                || self
                    .config
                    .cfg
                    .seed_peers
                    .iter()
                    .any(|&s| xcr_p2p::canonical_peer_addr(s) == canon_sock);
            let role_label = if is_validator {
                "Validator"
            } else if is_relay {
                "Relay"
            } else if is_bootstrap {
                "Bootstrap"
            } else {
                "Peer"
            }
            .to_owned();
            let build_label = match peer.hello {
                Some((proto, _, build)) => format!("v{proto} / b{build}"),
                None => "handshake".to_owned(),
            };
            peers.push(PeerTelemetryEntry {
                peer_id_hex: xcr_primitives::hex_encode(effective_addr.as_bytes()),
                addr: sock.to_string(),
                role_label,
                build_label,
                inbound,
                verified: peer.hello.is_some(),
                rtt_ms: peer.telemetry.rtt_ewma_ms,
                uptime_secs: now.saturating_duration_since(peer.since).as_secs(),
                tx_bytes: peer.telemetry.tx_bytes,
                rx_bytes: peer.telemetry.rx_bytes,
                tx_packets: peer.telemetry.tx_packets,
                rx_packets: peer.telemetry.rx_packets,
                last_seen_secs_ago: now.saturating_duration_since(peer.last_heard).as_secs(),
            });
        }

        let median_rtt_ms = compute_median_rtt(&peers);
        let has_hole_punch = !self.peers.pending_hole_punch_plans.is_empty();
        let nat = match self.peers.nat_detector.classify_at(now) {
            NatTopology::PublicDirect(addr) => NatSummary {
                kind_label: "Public Direct".to_owned(),
                observed_external_addr: Some(addr.to_string()),
                hairpin_or_relay_active: has_hole_punch,
                upnp_or_mapped: true,
            },
            NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => NatSummary {
                kind_label: "Cone NAT".to_owned(),
                observed_external_addr: Some(external_mapped.to_string()),
                hairpin_or_relay_active: has_hole_punch,
                upnp_or_mapped: true,
            },
            NatTopology::SymmetricNatRelayRequired { latest_observed } => NatSummary {
                kind_label: "Symmetric NAT".to_owned(),
                observed_external_addr: Some(latest_observed.to_string()),
                hairpin_or_relay_active: true,
                upnp_or_mapped: false,
            },
            NatTopology::Unknown => NatSummary {
                kind_label: "Unknown".to_owned(),
                observed_external_addr: None,
                hairpin_or_relay_active: has_hole_punch,
                upnp_or_mapped: false,
            },
        };

        let flow = self.peers.telemetry_flow.snapshot_with_peers(
            self.peers.sessions.values().map(|p| &p.telemetry),
            now,
        );

        let (committee_active, committee_epoch) = match &self.consensus.committee {
            Some(c) => (
                c.get_member(&self.identity.local_address).is_some(),
                c.epoch.0,
            ),
            None => (false, self.consensus.active_epoch.0),
        };
        let relay_count = self.consensus.relay_book.active_relay_count();
        let dht_estimated_nodes = self.estimate_network_nodes();
        let dandelion_stem_hops =
            if dandelion_relay::outbound_relay_peers(&self.peers.sessions).len() >= 2 {
                1
            } else {
                0
            };
        let rq = self.peers.endpoint.receive_queue_stats();
        let receive_queue_depth = rq
            .committee_queued
            .saturating_add(rq.established_queued)
            .saturating_add(rq.unauthenticated_queued);
        let receive_queue_dropped = rq
            .dropped_committee
            .saturating_add(rq.dropped_established)
            .saturating_add(rq.dropped_unauthenticated);
        let gossip_outbox_depth = self.peers.gossip_outbox.pending_len();

        LocalNodeTelemetrySnapshot {
            captured_at_unix_ms,
            network: self.config.cfg.network,
            local_node_id_hex: xcr_primitives::hex_encode(self.identity.local_address.as_bytes()),
            listen_addr: self.peers.actual_bind.to_string(),
            node_running: true,
            peers,
            inbound_count,
            outbound_count,
            median_rtt_ms,
            nat,
            flow,
            committee_active,
            committee_epoch,
            relay_count,
            dht_estimated_nodes,
            dandelion_stem_hops,
            receive_queue_depth,
            receive_queue_dropped,
            gossip_outbox_depth,
        }
    }

    /// Publishes a fresh [`LocalNodeTelemetrySnapshot`] on the first call and at most once per
    /// [`LOCAL_TELEMETRY_PUBLISH_INTERVAL`] (1 second) thereafter.
    pub(super) fn maybe_publish_local_telemetry(&mut self, now: Instant) {
        let due = self.peers.last_telemetry_publish.is_none_or(|last| {
            now.saturating_duration_since(last) >= LOCAL_TELEMETRY_PUBLISH_INTERVAL
        });
        if !due {
            return;
        }
        self.peers.last_telemetry_publish = Some(now);
        let snapshot = self.build_local_telemetry_snapshot(now);
        publish_local_node_telemetry(snapshot);
        self.peers.telemetry_published = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static STORE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn sample_snapshot(network: NetworkProfile, node_id: &str) -> LocalNodeTelemetrySnapshot {
        LocalNodeTelemetrySnapshot {
            captured_at_unix_ms: 1_700_000_000_000,
            network,
            local_node_id_hex: node_id.to_owned(),
            listen_addr: "127.0.0.1:9400".to_owned(),
            node_running: true,
            peers: Vec::new(),
            inbound_count: 0,
            outbound_count: 0,
            median_rtt_ms: None,
            nat: NatSummary::default(),
            flow: FlowCountersSnapshot::default(),
            committee_active: false,
            committee_epoch: 0,
            relay_count: 0,
            dht_estimated_nodes: 0,
            dandelion_stem_hops: 0,
            receive_queue_depth: 0,
            receive_queue_dropped: 0,
            gossip_outbox_depth: 0,
        }
    }

    #[test]
    fn publish_read_clear_per_network_profile() {
        let _guard = STORE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_local_node_telemetry(NetworkProfile::LocalDevnet);
        clear_local_node_telemetry(NetworkProfile::TestnetBeta);
        clear_local_node_telemetry(NetworkProfile::Mainnet);

        assert!(current_local_node_telemetry(NetworkProfile::LocalDevnet).is_none());
        assert!(current_local_node_telemetry(NetworkProfile::TestnetBeta).is_none());
        assert!(current_local_node_telemetry(NetworkProfile::Mainnet).is_none());

        let dev1 = sample_snapshot(NetworkProfile::LocalDevnet, "dev-node-1");
        let test1 = sample_snapshot(NetworkProfile::TestnetBeta, "testnet-node-1");
        let main1 = sample_snapshot(NetworkProfile::Mainnet, "mainnet-node-1");

        publish_local_node_telemetry(dev1.clone());
        publish_local_node_telemetry(test1.clone());
        publish_local_node_telemetry(main1.clone());

        assert_eq!(
            current_local_node_telemetry(NetworkProfile::LocalDevnet),
            Some(dev1)
        );
        assert_eq!(
            current_local_node_telemetry(NetworkProfile::TestnetBeta),
            Some(test1.clone())
        );
        assert_eq!(
            current_local_node_telemetry(NetworkProfile::Mainnet),
            Some(main1.clone())
        );

        // Overwrite one profile without disturbing others.
        let dev2 = sample_snapshot(NetworkProfile::LocalDevnet, "dev-node-2");
        publish_local_node_telemetry(dev2.clone());
        assert_eq!(
            current_local_node_telemetry(NetworkProfile::LocalDevnet),
            Some(dev2)
        );
        assert_eq!(
            current_local_node_telemetry(NetworkProfile::TestnetBeta),
            Some(test1)
        );

        // Clear one profile; others remain intact.
        clear_local_node_telemetry(NetworkProfile::TestnetBeta);
        assert!(current_local_node_telemetry(NetworkProfile::TestnetBeta).is_none());
        assert!(current_local_node_telemetry(NetworkProfile::LocalDevnet).is_some());
        assert_eq!(
            current_local_node_telemetry(NetworkProfile::Mainnet),
            Some(main1)
        );

        clear_local_node_telemetry(NetworkProfile::LocalDevnet);
        clear_local_node_telemetry(NetworkProfile::Mainnet);
        assert!(current_local_node_telemetry(NetworkProfile::LocalDevnet).is_none());
        assert!(current_local_node_telemetry(NetworkProfile::Mainnet).is_none());
    }

    #[test]
    fn ewma_rtt_smoothing_and_overflow_safety() {
        assert_eq!(update_ewma_rtt(None, 40), 40);
        // (40 * 3 + 80) / 4 = 200 / 4 = 50
        assert_eq!(update_ewma_rtt(Some(40), 80), 50);
        // (50 * 3 + 10) / 4 = 160 / 4 = 40
        assert_eq!(update_ewma_rtt(Some(50), 10), 40);
        // Large u32 values must not overflow via u64 intermediate.
        assert_eq!(update_ewma_rtt(Some(u32::MAX), u32::MAX), u32::MAX);
        assert_eq!(update_ewma_rtt(Some(u32::MAX - 4), u32::MAX), u32::MAX - 3);
    }

    #[test]
    fn median_rtt_handles_empty_odd_even_and_missing_samples() {
        assert_eq!(compute_median_rtt(&[]), None);

        let all_none = vec![PeerTelemetryEntry::default(), PeerTelemetryEntry::default()];
        assert_eq!(compute_median_rtt(&all_none), None);

        let odd = vec![
            PeerTelemetryEntry {
                rtt_ms: Some(90),
                ..PeerTelemetryEntry::default()
            },
            PeerTelemetryEntry {
                rtt_ms: None,
                ..PeerTelemetryEntry::default()
            },
            PeerTelemetryEntry {
                rtt_ms: Some(10),
                ..PeerTelemetryEntry::default()
            },
            PeerTelemetryEntry {
                rtt_ms: Some(35),
                ..PeerTelemetryEntry::default()
            },
        ];
        assert_eq!(compute_median_rtt(&odd), Some(35));

        let even = vec![
            PeerTelemetryEntry {
                rtt_ms: Some(100),
                ..PeerTelemetryEntry::default()
            },
            PeerTelemetryEntry {
                rtt_ms: Some(20),
                ..PeerTelemetryEntry::default()
            },
            PeerTelemetryEntry {
                rtt_ms: Some(40),
                ..PeerTelemetryEntry::default()
            },
            PeerTelemetryEntry {
                rtt_ms: Some(10),
                ..PeerTelemetryEntry::default()
            },
        ];
        // Sorted: [10, 20, 40, 100] -> (20 + 40) / 2 = 30
        assert_eq!(compute_median_rtt(&even), Some(30));

        // High u32 values must not overflow when averaging even middle pair.
        let high_even = vec![
            PeerTelemetryEntry {
                rtt_ms: Some(u32::MAX - 2),
                ..PeerTelemetryEntry::default()
            },
            PeerTelemetryEntry {
                rtt_ms: Some(u32::MAX),
                ..PeerTelemetryEntry::default()
            },
        ];
        assert_eq!(compute_median_rtt(&high_even), Some(u32::MAX - 1));
    }

    #[test]
    fn flow_rate_delta_calculation_and_retired_peer_monotonicity() {
        assert_eq!(compute_bytes_per_sec(100, 500, 0), 0);
        assert_eq!(compute_bytes_per_sec(500, 100, 1_000), 0);
        assert_eq!(compute_bytes_per_sec(1_000, 3_500, 1_000), 2_500);
        assert_eq!(compute_bytes_per_sec(0, 500, 250), 2_000);
        assert_eq!(compute_bytes_per_sec(0, 10_000, 2_000), 5_000);

        let mut tracker = LocalFlowTracker::default();
        let mut peer_a = PeerTelemetryState::default();
        let mut peer_b = PeerTelemetryState::default();
        let t0 = Instant::now();

        peer_a.record_tx(1_000, TrafficCategory::Gossip);
        peer_a.record_rx_frame(600);
        peer_a.record_rx_category(TrafficCategory::Consensus);

        let snap0 = tracker.snapshot_with_peers([&peer_a, &peer_b], t0);
        assert_eq!(snap0.tx_bytes_total, 1_000);
        assert_eq!(snap0.rx_bytes_total, 600);
        assert_eq!(snap0.tx_packets_total, 1);
        assert_eq!(snap0.rx_packets_total, 1);
        assert_eq!(snap0.gossip_tx_packets, 1);
        assert_eq!(snap0.consensus_rx_packets, 1);
        assert_eq!(snap0.tx_bytes_per_sec, 0);
        assert_eq!(snap0.rx_bytes_per_sec, 0);

        // Add more traffic over 1 second and retire peer_a; totals must stay monotonic.
        peer_a.record_tx(2_000, TrafficCategory::Sync);
        tracker.retire_peer(&peer_a);
        peer_b.record_tx(500, TrafficCategory::Consensus);
        peer_b.record_rx_frame(1_500);
        peer_b.record_rx_category(TrafficCategory::Sync);

        let t1 = t0 + Duration::from_secs(1);
        let snap1 = tracker.snapshot_with_peers([&peer_b], t1);
        assert_eq!(snap1.tx_bytes_total, 3_500);
        assert_eq!(snap1.rx_bytes_total, 2_100);
        assert_eq!(snap1.tx_packets_total, 3);
        assert_eq!(snap1.rx_packets_total, 2);
        assert_eq!(snap1.gossip_tx_packets, 1);
        assert_eq!(snap1.consensus_tx_packets, 1);
        assert_eq!(snap1.sync_tx_packets, 1);
        assert_eq!(snap1.consensus_rx_packets, 1);
        assert_eq!(snap1.sync_rx_packets, 1);
        assert_eq!(snap1.tx_bytes_per_sec, 2_500);
        assert_eq!(snap1.rx_bytes_per_sec, 1_500);

        // Over 500 ms with 1,000 additional TX bytes -> 2,000 B/s.
        peer_b.record_tx(1_000, TrafficCategory::Gossip);
        let t2 = t1 + Duration::from_millis(500);
        let snap2 = tracker.snapshot_with_peers([&peer_b], t2);
        assert_eq!(snap2.tx_bytes_total, 4_500);
        assert_eq!(snap2.tx_bytes_per_sec, 2_000);
        assert_eq!(snap2.rx_bytes_per_sec, 0);
    }
}
