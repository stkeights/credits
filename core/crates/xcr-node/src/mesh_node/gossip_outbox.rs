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

//! Reliable gossip: frames kept and re-sent until peers acknowledge them, and the broadcast helpers.

use super::*;

/// How long to wait for a gossip acknowledgement before sending the message again.
pub(super) const GOSSIP_RETRY: Duration = Duration::from_millis(400);
/// Sends of one gossip message to one peer before giving up on it.
pub(super) const GOSSIP_ATTEMPTS: u8 = 6;
/// Unacknowledged gossip kept at once, across peers; the oldest is dropped beyond this.
pub(super) const MAX_PENDING_GOSSIP: usize = 4_096;
/// Maximum unacknowledged reliable-gossip entries kept per single peer (`C-2`), preventing
/// slow or stalled peers from saturating the global outbox.
pub(super) const MAX_PENDING_GOSSIP_PER_PEER: usize = 32;
/// Bounded eager epidemic gossip fanout (`C-2`): meshes with more sessions than this forward to
/// a rotating subset of `EPIDEMIC_GOSSIP_FANOUT` peers instead of flooding all `2,048` sessions.
pub(super) const EPIDEMIC_GOSSIP_FANOUT: usize = 12;
/// Gossip ids remembered per node to drop duplicates (retransmits whose ack was lost).
pub(super) const SEEN_GOSSIP: usize = 8_192;

/// Reliable delivery for state gossip: account registrations, contract operations (including
/// private-pool transactions) and stealth announcements.
///
/// These were sent once, and a lost datagram lost the whole message: a private-pool
/// transaction is about 50 KB, 45 datagrams, and nothing else ever repaired it, so a peer could
/// miss it for good (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.5). Now each copy carries an id;
/// the receiver acknowledges it and drops duplicates, and the sender sends it again every
/// [`GOSSIP_RETRY`] until it is acknowledged or [`GOSSIP_ATTEMPTS`] are used up. Each attempt is
/// sealed afresh, so the session cipher's replay window never rejects a retransmission.
pub(super) struct GossipOutbox {
    pub(super) next_id: u64,
    pub(super) pending: BTreeMap<(SocketAddr, u64), PendingGossip>,
    pub(super) seen: BTreeSet<(SocketAddr, u64)>,
    pub(super) seen_order: VecDeque<(SocketAddr, u64)>,
    pub(super) broadcast_cursor: usize,
}

pub(super) struct PendingGossip {
    pub(super) payload: Arc<Vec<u8>>,
    pub(super) sent_at: Instant,
    pub(super) attempts: u8,
}

impl GossipOutbox {
    pub(super) fn new(first_id: u64) -> Self {
        Self {
            next_id: first_id,
            pending: BTreeMap::new(),
            seen: BTreeSet::new(),
            seen_order: VecDeque::new(),
            broadcast_cursor: 0,
        }
    }

    /// Records a message sent to `peer` and returns its id, enforcing both the per-peer cap
    /// ([`MAX_PENDING_GOSSIP_PER_PEER`]) and global cap ([`MAX_PENDING_GOSSIP`]).
    pub(super) fn track(&mut self, peer: SocketAddr, payload: Arc<Vec<u8>>, now: Instant) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let peer_range = (peer, 0)..=(peer, u64::MAX);
        let peer_count = self.pending.range(peer_range.clone()).count();
        if peer_count >= MAX_PENDING_GOSSIP_PER_PEER
            && let Some(oldest_for_peer) = self
                .pending
                .range(peer_range)
                .min_by_key(|(_, p)| p.sent_at)
                .map(|(k, _)| *k)
        {
            self.pending.remove(&oldest_for_peer);
        }
        if self.pending.len() >= MAX_PENDING_GOSSIP
            && let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, p)| p.sent_at)
                .map(|(k, _)| *k)
        {
            self.pending.remove(&oldest);
        }
        self.pending.insert(
            (peer, id),
            PendingGossip {
                payload,
                sent_at: now,
                attempts: 1,
            },
        );
        id
    }

    pub(super) fn acked(&mut self, peer: SocketAddr, id: u64) {
        self.pending.remove(&(peer, id));
    }

    /// `true` the first time `(peer, id)` arrives; `false` for a retransmitted duplicate.
    pub(super) fn first_delivery(&mut self, peer: SocketAddr, id: u64) -> bool {
        if !self.seen.insert((peer, id)) {
            return false;
        }
        self.seen_order.push_back((peer, id));
        while self.seen_order.len() > SEEN_GOSSIP {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    /// Messages to send again now; gives up on those that have used all their attempts.
    pub(super) fn due(&mut self, now: Instant) -> Vec<(SocketAddr, P2pMessage)> {
        self.pending.retain(|_, p| {
            p.attempts < GOSSIP_ATTEMPTS || now.saturating_duration_since(p.sent_at) < GOSSIP_RETRY
        });
        let mut out = Vec::new();
        for (&(peer, id), p) in &mut self.pending {
            if now.saturating_duration_since(p.sent_at) >= GOSSIP_RETRY {
                p.sent_at = now;
                p.attempts += 1;
                out.push((
                    peer,
                    P2pMessage::ReliableGossip {
                        id,
                        payload: (*p.payload).clone(),
                    },
                ));
            }
        }
        out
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
    for &addr in targets {
        if let Some(peer) = sessions.get_mut(&addr) {
            let sealed = peer.cipher.seal(&encoded);
            let _ = endpoint.send_1rtt_raw(addr, ChannelTag::P2pEncryptedMesh, &sealed);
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
    if eligible_count <= EPIDEMIC_GOSSIP_FANOUT {
        for (&addr, peer) in sessions.iter_mut() {
            if Some(addr) == exclude {
                continue;
            }
            let sealed = peer.cipher.seal(&encoded);
            let _ = endpoint.send_1rtt_raw(addr, ChannelTag::P2pEncryptedMesh, &sealed);
        }
        return;
    }
    let hash = domain_hash("XCR.GOSSIP.EPIDEMIC_SEED.V1", &[&encoded]);
    let mut cursor = u64::from_le_bytes(hash.0[..8].try_into().unwrap()) as usize;
    let targets = select_epidemic_targets(sessions, exclude, EPIDEMIC_GOSSIP_FANOUT, &mut cursor);
    for addr in targets {
        if let Some(peer) = sessions.get_mut(&addr) {
            let sealed = peer.cipher.seal(&encoded);
            let _ = endpoint.send_1rtt_raw(addr, ChannelTag::P2pEncryptedMesh, &sealed);
        }
    }
}
