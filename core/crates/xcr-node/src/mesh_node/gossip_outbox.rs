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

//! Reliable gossip: frames kept and re-sent until peers acknowledge them, and the broadcast helpers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Reliable-gossip retry caps, per-peer bounds, and inbound `(peer, id)`
//!   deduplication delegate directly to `xcr_wire_protocol::session_machine::GossipRetryQueue`;
//!   this module retains live encrypted UDP sends and epidemic fanout orchestration.

use super::*;
use xcr_wire_protocol::session_machine::{
    DEFAULT_GOSSIP_MAX_ATTEMPTS, DEFAULT_GOSSIP_RETRY_MS, DEFAULT_MAX_PENDING_GOSSIP,
    DEFAULT_MAX_PENDING_GOSSIP_PER_PEER, DEFAULT_SEEN_GOSSIP_CAP, GossipRetryAction,
    GossipRetryConfig, GossipRetryQueue,
};

/// How long to wait for a gossip acknowledgement before sending the message again.
#[cfg(test)]
pub(super) const GOSSIP_RETRY: Duration = Duration::from_millis(DEFAULT_GOSSIP_RETRY_MS);
/// Sends of one gossip message to one peer before giving up on it.
#[cfg(test)]
pub(super) const GOSSIP_ATTEMPTS: u8 = DEFAULT_GOSSIP_MAX_ATTEMPTS;
/// Maximum unacknowledged reliable-gossip entries kept per single peer (`C-2`), preventing
/// slow or stalled peers from saturating the global outbox.
#[cfg(test)]
pub(super) const MAX_PENDING_GOSSIP_PER_PEER: usize = DEFAULT_MAX_PENDING_GOSSIP_PER_PEER;
/// Bounded eager epidemic gossip fanout (`C-2`): meshes with more sessions than this forward to
/// a rotating subset of `EPIDEMIC_GOSSIP_FANOUT` peers instead of flooding all `2,048` sessions.
pub(super) const EPIDEMIC_GOSSIP_FANOUT: usize = 12;
/// Gossip ids remembered per node to drop duplicates (retransmits whose ack was lost).
#[cfg(test)]
pub(super) const SEEN_GOSSIP: usize = DEFAULT_SEEN_GOSSIP_CAP;

/// Reliable delivery for state gossip: account registrations, contract operations (including
/// private-pool transactions) and stealth announcements.
///
/// Backed directly by `xcr_wire_protocol::session_machine::GossipRetryQueue` for bounded per-peer
/// and global retry tracking and inbound deduplication.
pub(super) struct GossipOutbox {
    pub(super) next_id: u64,
    origin: Option<Instant>,
    queue: GossipRetryQueue,
    pub(super) broadcast_cursor: usize,
}

impl GossipOutbox {
    pub(super) fn new(first_id: u64) -> Self {
        Self {
            next_id: first_id,
            origin: None,
            queue: GossipRetryQueue::new(GossipRetryConfig {
                retry_interval_ms: DEFAULT_GOSSIP_RETRY_MS,
                max_attempts: DEFAULT_GOSSIP_MAX_ATTEMPTS,
                max_pending_total: DEFAULT_MAX_PENDING_GOSSIP,
                max_pending_per_peer: DEFAULT_MAX_PENDING_GOSSIP_PER_PEER,
                max_seen_inbound: DEFAULT_SEEN_GOSSIP_CAP,
            }),
            broadcast_cursor: 0,
        }
    }

    fn now_ms(&mut self, now: Instant) -> u64 {
        let origin = *self.origin.get_or_insert(now);
        u64::try_from(now.saturating_duration_since(origin).as_millis()).unwrap_or(u64::MAX)
    }

    /// Records a message sent to `peer` and returns its id, enforcing both the per-peer cap
    /// (`DEFAULT_MAX_PENDING_GOSSIP_PER_PEER`) and global cap (`DEFAULT_MAX_PENDING_GOSSIP`).
    pub(super) fn track(&mut self, peer: SocketAddr, payload: Arc<Vec<u8>>, now: Instant) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let now_ms = self.now_ms(now);
        let _ = self.queue.enqueue(id, peer, (*payload).clone(), now_ms);
        id
    }

    pub(super) fn acked(&mut self, peer: SocketAddr, id: u64) {
        let _ = self.queue.ack(peer, id);
    }

    /// Drops all pending gossip entries queued for a disconnected peer.
    pub(super) fn remove_peer(&mut self, peer: SocketAddr) {
        let _ = self.queue.remove_peer(peer);
    }

    /// `true` the first time `(peer, id)` arrives; `false` for a retransmitted duplicate.
    pub(super) fn first_delivery(&mut self, peer: SocketAddr, id: u64) -> bool {
        self.queue.record_inbound_delivery(peer, id)
    }

    /// Messages to send again now; gives up on those that have used all their attempts.
    pub(super) fn due(&mut self, now: Instant) -> Vec<(SocketAddr, P2pMessage)> {
        let now_ms = self.now_ms(now);
        self.queue
            .poll_due(now_ms)
            .into_iter()
            .filter_map(|action| match action {
                GossipRetryAction::Resend {
                    msg_id,
                    target_peer,
                    payload,
                    ..
                } => Some((
                    target_peer,
                    P2pMessage::ReliableGossip {
                        id: msg_id,
                        payload,
                    },
                )),
                GossipRetryAction::Exhausted { .. } => None,
            })
            .collect()
    }

    pub(super) fn pending_len(&self) -> usize {
        self.queue.pending_len()
    }

    #[cfg(test)]
    pub(super) fn has_pending(&self, peer: SocketAddr, id: u64) -> bool {
        self.queue.get_pending(peer, id).is_some()
    }
}

/// Selects at most `fanout` peer sockets from `sessions` (excluding `exclude`), rotating by
/// `cursor` when `sessions` exceeds `fanout` (`C-2` bounded epidemic gossip).
pub(super) fn select_epidemic_targets(
    sessions: &BTreeMap<SocketAddr, EstablishedPeer>,
    exclude: Option<SocketAddr>,
    fanout: usize,
    cursor: &mut usize,
) -> Vec<SocketAddr> {
    let mut ready: Vec<SocketAddr> = sessions
        .iter()
        .filter(|&(&addr, peer)| Some(addr) != exclude && peer.hello.is_some())
        .map(|(&addr, _)| addr)
        .collect();
    if ready.is_empty() {
        ready = sessions
            .keys()
            .copied()
            .filter(|&addr| Some(addr) != exclude)
            .collect();
    }
    if ready.len() <= fanout {
        return ready;
    }
    let n = ready.len();
    let start = *cursor % n;
    *cursor = start.wrapping_add(fanout);
    (0..fanout).map(|i| ready[(start + i) % n]).collect()
}

/// Sends state gossip to `targets`, each copy tracked until acknowledged.
pub(super) fn send_reliable_to_peers(
    endpoint: &mut DatagramEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    outbox: &mut GossipOutbox,
    targets: &[SocketAddr],
    msg: &P2pMessage,
) {
    if targets.is_empty() {
        return;
    }
    let payload = Arc::new(msg.encode());
    let now = Instant::now();
    for &addr in targets {
        let id = outbox.track(addr, Arc::clone(&payload), now);
        let wrapped = P2pMessage::ReliableGossip {
            id,
            payload: (*payload).clone(),
        };
        let _ = send_encrypted(endpoint, sessions, addr, &wrapped);
    }
}

/// Sends state gossip to up to [`EPIDEMIC_GOSSIP_FANOUT`] peers (excluding `exclude`), each copy
/// tracked until acknowledged (`C-2`).
pub(super) fn broadcast_reliable(
    endpoint: &mut DatagramEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    outbox: &mut GossipOutbox,
    exclude: Option<SocketAddr>,
    msg: &P2pMessage,
) {
    let targets = select_epidemic_targets(
        sessions,
        exclude,
        EPIDEMIC_GOSSIP_FANOUT,
        &mut outbox.broadcast_cursor,
    );
    send_reliable_to_peers(endpoint, sessions, outbox, &targets, msg);
}

/// Sends an encrypted P2P message strictly to `targets` (e.g., active committee members).
pub(super) fn broadcast_encrypted_to_targets(
    endpoint: &mut DatagramEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    targets: &[SocketAddr],
    msg: &P2pMessage,
) {
    if targets.is_empty() {
        return;
    }
    let encoded = msg.encode();
    let category = local_telemetry::classify_p2p_message(msg);
    let is_ping = matches!(msg, P2pMessage::DiscoverPing { .. });
    let now = Instant::now();
    for &addr in targets {
        if let Some(peer) = sessions.get_mut(&addr)
            && let Ok(sealed) = peer.session.seal(&encoded, now)
            && endpoint
                .send_1rtt_raw(addr, ChannelTag::P2pEncryptedMesh, &sealed)
                .is_ok()
        {
            peer.telemetry.record_tx(sealed.len() as u64, category);
            if is_ping {
                peer.telemetry.last_ping_sent_at = Some(now);
            }
        }
    }
}

/// Sends an encrypted P2P message to up to [`EPIDEMIC_GOSSIP_FANOUT`] peers (excluding `exclude`),
/// rotating deterministically from the encoded message hash so wide meshes never trigger an
/// `O(N × S)` broadcast storm (`C-2`).
pub(super) fn broadcast_encrypted(
    endpoint: &mut DatagramEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    exclude: Option<SocketAddr>,
    msg: &P2pMessage,
) {
    let eligible_count = sessions
        .keys()
        .filter(|&&addr| Some(addr) != exclude)
        .count();
    if eligible_count == 0 {
        return;
    }
    let encoded = msg.encode();
    let category = local_telemetry::classify_p2p_message(msg);
    let is_ping = matches!(msg, P2pMessage::DiscoverPing { .. });
    let now = Instant::now();
    if eligible_count <= EPIDEMIC_GOSSIP_FANOUT {
        for (&addr, peer) in sessions.iter_mut() {
            if Some(addr) == exclude {
                continue;
            }
            if let Ok(sealed) = peer.session.seal(&encoded, now)
                && endpoint
                    .send_1rtt_raw(addr, ChannelTag::P2pEncryptedMesh, &sealed)
                    .is_ok()
            {
                peer.telemetry.record_tx(sealed.len() as u64, category);
                if is_ping {
                    peer.telemetry.last_ping_sent_at = Some(now);
                }
            }
        }
        return;
    }
    let hash = domain_hash("XCR.GOSSIP.EPIDEMIC_SEED.V1", &[&encoded]);
    let hb = &hash.0;
    let mut cursor =
        u64::from_le_bytes([hb[0], hb[1], hb[2], hb[3], hb[4], hb[5], hb[6], hb[7]]) as usize;
    let targets = select_epidemic_targets(sessions, exclude, EPIDEMIC_GOSSIP_FANOUT, &mut cursor);
    for addr in targets {
        if let Some(peer) = sessions.get_mut(&addr)
            && let Ok(sealed) = peer.session.seal(&encoded, now)
            && endpoint
                .send_1rtt_raw(addr, ChannelTag::P2pEncryptedMesh, &sealed)
                .is_ok()
        {
            peer.telemetry.record_tx(sealed.len() as u64, category);
            if is_ping {
                peer.telemetry.last_ping_sent_at = Some(now);
            }
        }
    }
}
