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

//! Single-hop outbound peer forwarding before mesh broadcast (`SR-21`).
//!
//! When a local client submits a contract or shielded-pool operation and at least two
//! authenticated outbound peers are connected, the node initially forwards the message only to a
//! single preferred outbound relay peer (rotated every 10 minutes via OS CSPRNG entropy) rather
//! than broadcasting to every session simultaneously. A `350 ms` fallback timer ensures that if
//! the chosen outbound peer stalls or withholds the message, the originating node broadcasts it
//! across all connected peers unless it has already been confirmed or sealed. When fewer than two
//! outbound peers are connected (such as two-node local devnets), messages broadcast immediately
//! with zero added latency.

use super::*;

/// Rotation interval (`10 minutes`) for the preferred outbound relay peer (`SR-21`).
pub(super) const RELAY_ROTATION_INTERVAL: Duration = Duration::from_secs(600);

/// Fallback wait (`350 ms`) before a locally submitted gossip message is broadcast across all
/// peers when not yet confirmed or sealed (`SR-21`).
pub(super) const PRIVATE_RELAY_FALLBACK: Duration = Duration::from_millis(350);

/// Maximum number of locally originated messages held for fallback broadcast at once (`SR-21`).
pub(super) const MAX_PENDING_PRIVATE_RELAY: usize = 256;

/// Routing decision for a locally submitted state-gossip message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RelayRoute {
    /// Forward initially to `peer` only and arm a `350 ms` fallback full broadcast. If the
    /// `256`-entry pending map was full, `evicted` carries the oldest queued entry so the caller
    /// can broadcast it immediately rather than dropping it.
    SingleHop {
        peer: SocketAddr,
        evicted: Option<Box<(Hash32, P2pMessage)>>,
    },
    /// Fewer than two outbound peers are connected: broadcast to all peers immediately.
    ImmediateBroadcast,
}

fn random_index(len: usize) -> usize {
    debug_assert!(len > 0);
    if len <= 1 {
        return 0;
    }
    let mut entropy = [0u8; 8];
    xcr_crypto::os_random_fill(&mut entropy);
    (u64::from_le_bytes(entropy) as usize) % len
}

/// Outbound single-hop relay state and bounded `350 ms` fallback broadcast queue (`SR-21`).
#[derive(Default)]
pub(crate) struct PrivateRelay {
    preferred_peer: Option<SocketAddr>,
    rotated_at: Option<Instant>,
    pub(super) pending_broadcast: BTreeMap<Hash32, (Instant, P2pMessage)>,
}

impl PrivateRelay {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.pending_broadcast.is_empty()
    }

    #[inline]
    pub(crate) fn is_pending(&self, id: &Hash32) -> bool {
        self.pending_broadcast.contains_key(id)
    }

    /// Selects or rotates the preferred outbound relay peer when `>= 2` outbound peers are live.
    pub(crate) fn select_outbound_peer(
        &mut self,
        outbound_peers: &[SocketAddr],
        now: Instant,
    ) -> Option<SocketAddr> {
        if outbound_peers.len() < 2 {
            if self
                .preferred_peer
                .is_some_and(|peer| !outbound_peers.contains(&peer))
            {
                self.preferred_peer = None;
                self.rotated_at = None;
            }
            return None;
        }

        if let Some(current) = self.preferred_peer {
            let still_connected = outbound_peers.contains(&current);
            let within_window = self
                .rotated_at
                .is_some_and(|at| now.saturating_duration_since(at) < RELAY_ROTATION_INTERVAL);
            if still_connected && within_window {
                return Some(current);
            }
            if still_connected {
                let alternatives: Vec<SocketAddr> = outbound_peers
                    .iter()
                    .copied()
                    .filter(|&peer| peer != current)
                    .collect();
                let next = alternatives[random_index(alternatives.len())];
                self.preferred_peer = Some(next);
                self.rotated_at = Some(now);
                return Some(next);
            }
        }

        let next = outbound_peers[random_index(outbound_peers.len())];
        self.preferred_peer = Some(next);
        self.rotated_at = Some(now);
        Some(next)
    }

    /// Queues a locally submitted message for single-peer initial relay + `350 ms` fallback
    /// broadcast when `>= 2` outbound peers are connected, or chooses immediate broadcast when
    /// fewer than `2` outbound peers are connected.
    pub(crate) fn submit_local(
        &mut self,
        id: Hash32,
        msg: P2pMessage,
        outbound_peers: &[SocketAddr],
        now: Instant,
    ) -> RelayRoute {
        let Some(peer) = self.select_outbound_peer(outbound_peers, now) else {
            self.pending_broadcast.remove(&id);
            return RelayRoute::ImmediateBroadcast;
        };

        let mut evicted = None;
        if !self.pending_broadcast.contains_key(&id)
            && self.pending_broadcast.len() >= MAX_PENDING_PRIVATE_RELAY
            && let Some(oldest_id) = self
                .pending_broadcast
                .iter()
                .min_by_key(|(_, (queued_at, _))| *queued_at)
                .map(|(k, _)| *k)
        {
            evicted = self
                .pending_broadcast
                .remove(&oldest_id)
                .map(|(_, older_msg)| Box::new((oldest_id, older_msg)));
        }
        self.pending_broadcast.insert(id, (now, msg));
        RelayRoute::SingleHop { peer, evicted }
    }

    /// Cancels a pending fallback broadcast once the operation is confirmed or sealed.
    pub(crate) fn cancel(&mut self, id: &Hash32) -> bool {
        self.pending_broadcast.remove(id).is_some()
    }

    /// Drains all queued messages whose `350 ms` fallback window has elapsed at `now`.
    pub(crate) fn drain_due_broadcasts(&mut self, now: Instant) -> Vec<(Hash32, P2pMessage)> {
        let due_ids: Vec<Hash32> = self
            .pending_broadcast
            .iter()
            .filter(|(_, (queued_at, _))| {
                now.saturating_duration_since(*queued_at) >= PRIVATE_RELAY_FALLBACK
            })
            .map(|(id, _)| *id)
            .collect();
        let mut out = Vec::with_capacity(due_ids.len());
        for id in due_ids {
            if let Some((_, msg)) = self.pending_broadcast.remove(&id) {
                out.push((id, msg));
            }
        }
        out
    }
}

/// Connected outbound peers that have completed `Hello` on this network and run.
pub(super) fn outbound_relay_peers(
    sessions: &BTreeMap<SocketAddr, EstablishedPeer>,
) -> Vec<SocketAddr> {
    sessions
        .iter()
        .filter(|(_, peer)| peer.outbound && peer.hello.is_some())
        .map(|(&addr, _)| addr)
        .collect()
}

impl NodeState {
    /// Routes a locally originated contract or shielded-pool gossip message through a single
    /// outbound peer when `>= 2` outbound peers are connected, arming a `350 ms` fallback full
    /// broadcast (`SR-21`).
    pub(super) fn relay_local_gossip(&mut self, id: Hash32, msg: P2pMessage) {
        let now = Instant::now();
        let outbound = outbound_relay_peers(&self.peers.sessions);
        match self
            .peers
            .private_relay
            .submit_local(id, msg.clone(), &outbound, now)
        {
            RelayRoute::SingleHop { peer, evicted } => {
                if let Some(evicted_pair) = evicted
                    && !self.is_relay_item_confirmed(&evicted_pair.0)
                {
                    match &evicted_pair.1 {
                        P2pMessage::ContractOp { .. } | P2pMessage::ConsensusTxOp { .. } => {
                            self.broadcast_contract_op_gossip(None, &evicted_pair.1);
                        }
                        P2pMessage::QuorumVoteRequest { .. } => {
                            self.broadcast_to_committee(None, &evicted_pair.1);
                        }
                        _ => {
                            broadcast_reliable(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                &mut self.peers.gossip_outbox,
                                None,
                                &evicted_pair.1,
                            );
                        }
                    }
                }
                let payload = Arc::new(msg.encode());
                let gossip_id = self
                    .peers
                    .gossip_outbox
                    .track(peer, Arc::clone(&payload), now);
                let wrapped = P2pMessage::ReliableGossip {
                    id: gossip_id,
                    payload: (*payload).clone(),
                };
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    peer,
                    &wrapped,
                );
            }
            RelayRoute::ImmediateBroadcast => match &msg {
                P2pMessage::ContractOp { .. } | P2pMessage::ConsensusTxOp { .. } => {
                    self.broadcast_contract_op_gossip(None, &msg);
                }
                P2pMessage::QuorumVoteRequest { .. } => {
                    self.broadcast_to_committee(None, &msg);
                }
                _ => {
                    broadcast_reliable(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        &mut self.peers.gossip_outbox,
                        None,
                        &msg,
                    );
                }
            },
        }
    }

    fn is_relay_item_confirmed(&self, id: &Hash32) -> bool {
        self.settlement.contract_ops.receipt(id).is_some()
            || self.durability.ledger.spent_nullifiers.contains(id)
            || self.settlement.pool_book.certs.contains_key(id)
            || self.durability.ledger.finalized_txs.contains(id)
    }

    /// Broadcasts any locally originated messages whose `350 ms` single-peer relay window elapsed
    /// without confirmation (`SR-21`, `MD-16`).
    pub(super) fn flush_private_relay(&mut self, now: Instant) {
        if self.peers.private_relay.is_empty() {
            return;
        }
        for (id, msg) in self.peers.private_relay.drain_due_broadcasts(now) {
            if !self.is_relay_item_confirmed(&id) {
                match &msg {
                    P2pMessage::ContractOp { .. } | P2pMessage::ConsensusTxOp { .. } => {
                        self.broadcast_contract_op_gossip(None, &msg);
                    }
                    P2pMessage::QuorumVoteRequest { .. } => {
                        self.broadcast_to_committee(None, &msg);
                    }
                    _ => {
                        broadcast_reliable(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            &mut self.peers.gossip_outbox,
                            None,
                            &msg,
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 10], port))
    }

    fn sample_msg(tag: u8) -> (Hash32, P2pMessage) {
        let encoded_rpc = vec![tag; 24];
        let id = xcr_p2p::contract_op_id(&encoded_rpc);
        (id, P2pMessage::ContractOp { encoded_rpc })
    }

    #[test]
    fn rotates_preferred_outbound_peer_every_ten_minutes() {
        let mut relay = PrivateRelay::new();
        let t0 = Instant::now();
        let peers = [peer(9001), peer(9002), peer(9003)];

        let first = relay
            .select_outbound_peer(&peers, t0)
            .expect("outbound peer selected");
        assert!(peers.contains(&first));

        // Within the 10-minute rotation window, the same outbound peer is retained.
        assert_eq!(
            relay.select_outbound_peer(&peers, t0 + Duration::from_secs(120)),
            Some(first)
        );
        assert_eq!(
            relay.select_outbound_peer(&peers, t0 + Duration::from_secs(599)),
            Some(first)
        );

        // Once 10 minutes elapse, a fresh outbound peer is chosen and held for the next window.
        let t_rot = t0 + RELAY_ROTATION_INTERVAL;
        let second = relay
            .select_outbound_peer(&peers, t_rot)
            .expect("rotated outbound peer selected");
        assert!(peers.contains(&second));
        assert_ne!(second, first);
        assert_eq!(
            relay.select_outbound_peer(&peers, t_rot + Duration::from_secs(300)),
            Some(second)
        );
    }

    #[test]
    fn disconnect_reselects_immediately_and_tiny_meshes_broadcast_without_delay() {
        let mut relay = PrivateRelay::new();
        let t0 = Instant::now();
        let peers = [peer(9101), peer(9102), peer(9103)];

        let chosen = relay.select_outbound_peer(&peers, t0).unwrap();
        let remaining: Vec<SocketAddr> = peers.into_iter().filter(|&p| p != chosen).collect();
        assert_eq!(remaining.len(), 2);

        // Preferred peer disconnected well before 10 minutes: immediately re-selects from live outbound peers.
        let replacement = relay
            .select_outbound_peer(&remaining, t0 + Duration::from_secs(15))
            .expect("replacement outbound peer selected");
        assert_ne!(replacement, chosen);
        assert!(remaining.contains(&replacement));

        // Fewer than 2 outbound peers (0 or 1): immediate broadcast with zero fallback delay.
        let (id, msg) = sample_msg(0x11);
        assert_eq!(
            relay.submit_local(
                id,
                msg.clone(),
                &[remaining[0]],
                t0 + Duration::from_secs(20)
            ),
            RelayRoute::ImmediateBroadcast
        );
        assert_eq!(
            relay.submit_local(id, msg, &[], t0 + Duration::from_secs(20)),
            RelayRoute::ImmediateBroadcast
        );
        assert!(relay.is_empty());
    }

    #[test]
    fn single_peer_initial_relay_arms_350ms_fallback_broadcast_and_caps_queue() {
        let mut relay = PrivateRelay::new();
        let t0 = Instant::now();
        let peers = [peer(9201), peer(9202)];
        let (id, msg) = sample_msg(0x22);

        let route = relay.submit_local(id, msg.clone(), &peers, t0);
        match route {
            RelayRoute::SingleHop { peer: p, evicted } => {
                assert!(peers.contains(&p));
                assert!(evicted.is_none());
            }
            RelayRoute::ImmediateBroadcast => panic!("expected single-hop initial relay"),
        }
        assert_eq!(relay.pending_broadcast.len(), 1);

        // Before 350 ms, fallback has not fired.
        assert!(
            relay
                .drain_due_broadcasts(t0 + Duration::from_millis(349))
                .is_empty()
        );
        assert_eq!(relay.pending_broadcast.len(), 1);

        // At 350 ms, fallback fires once and empties the queue.
        let due = relay.drain_due_broadcasts(t0 + PRIVATE_RELAY_FALLBACK);
        assert_eq!(due, vec![(id, msg)]);
        assert!(relay.is_empty());

        // Queue capacity stays strictly bounded at 256 entries, returning the oldest entry on overflow.
        let base = t0 + Duration::from_secs(1);
        let mut first_id = Hash32::ZERO;
        for idx in 0..MAX_PENDING_PRIVATE_RELAY {
            let op_id = domain_hash("test.private_relay.cap", &[&(idx as u32).to_le_bytes()]);
            if idx == 0 {
                first_id = op_id;
            }
            let r = relay.submit_local(
                op_id,
                P2pMessage::ContractOp {
                    encoded_rpc: vec![idx as u8; 8],
                },
                &peers,
                base + Duration::from_micros(idx as u64),
            );
            assert!(matches!(r, RelayRoute::SingleHop { evicted: None, .. }));
        }
        assert_eq!(relay.pending_broadcast.len(), MAX_PENDING_PRIVATE_RELAY);

        let extra_id = domain_hash("test.private_relay.cap", &[&999u32.to_le_bytes()]);
        let overflow_route = relay.submit_local(
            extra_id,
            P2pMessage::ContractOp {
                encoded_rpc: vec![0xfe; 8],
            },
            &peers,
            base + Duration::from_millis(10),
        );
        match overflow_route {
            RelayRoute::SingleHop {
                evicted: Some(ev), ..
            } => assert_eq!(ev.0, first_id),
            other => panic!("expected oldest queued entry to be displaced, got {other:?}"),
        }
        assert_eq!(relay.pending_broadcast.len(), MAX_PENDING_PRIVATE_RELAY);
    }

    #[test]
    fn confirmation_cancels_pending_fallback_broadcast() {
        let mut relay = PrivateRelay::new();
        let t0 = Instant::now();
        let peers = [peer(9301), peer(9302), peer(9303)];
        let (id, msg) = sample_msg(0x33);

        assert!(matches!(
            relay.submit_local(id, msg, &peers, t0),
            RelayRoute::SingleHop { .. }
        ));
        assert!(!relay.is_empty());

        // Confirmed/sealed at +120 ms cancels the fallback broadcast before 350 ms.
        assert!(relay.cancel(&id));
        assert!(!relay.cancel(&id));
        assert!(relay.is_empty());
        assert!(
            relay
                .drain_due_broadcasts(t0 + Duration::from_millis(500))
                .is_empty()
        );
    }
}
