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

//! Inbound transport handshakes that have not proven an identity yet.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: 4-flight hybrid AEAD handshake sequencing and transcript verification
//!   are live peer wire protocols; pure flight-1 init ID and source-bucket logic live in
//!   `xcr_wire_protocol::transport_frame`.
//!
//! The handshake (`xcr_crypto::hybrid_handshake`, version 3 / agile V4) has four flights. Between answering a
//! stranger's flight 1 and receiving its flight 3 a responder has to remember a little: its own
//! fresh keys and the secret both sides now share. [`InboundHandshakes`] is where that lives,
//! and it is kept small on purpose, because anyone can send a flight 1, from any source
//! address, without proving anything:
//!
//! - one entry per source address, [`MAX_INBOUND_HANDSHAKES_PER_IP`] per IP address and
//!   [`MAX_INBOUND_HANDSHAKES`] in all, the oldest making room for the newest;
//! - an entry lives for [`INBOUND_HANDSHAKE_TTL`] at most;
//! - an entry holds no identity and no session. A peer gets a session, and a place among the
//!   authenticated peers, only when its flight 3 carries this handshake's key confirmation and
//!   a valid hybrid signature over the whole transcript.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_crypto::{
    AgilePeerIdentity, AuthenticatedAgilePeer, AuthenticatedPeer, HandshakeAuth, HandshakeAuthV4,
    HandshakeInit, HandshakeInitV4, HandshakeResp, HandshakeRespV4, PeerIdentity,
    ResponderHandshake, ResponderHandshakeV4, SessionCipher,
};
use xcr_primitives::Hash32;
use xcr_wire_protocol::transport_frame::{
    handshake_source_bucket, inbound_handshake_init_id, inbound_handshake_v4_id,
};

use crate::kademlia_table::{SubnetBucket, subnet_bucket};

pub use xcr_crypto::{
    DEFAULT_V4_SUPPORTED_SUITES, HANDSHAKE_VERSION_V4, InitiatorHandshakeV4, KemSuiteId,
    SUITE_V4_MLKEM768_HYBRID65, SUITE_V4_MLKEM768_SLHDSA256S, SUITE_V4_MLKEM1024_HYBRID87,
    SUITE_V4_MLKEM1024_SLHDSA256S, VersionedKemEnvelope,
};
pub use xcr_wire_protocol::p2p::{
    HANDSHAKE_V4_TAG_INIT, HANDSHAKE_V4_TAG_INITIATOR_AUTH, HANDSHAKE_V4_TAG_RESP,
    HANDSHAKE_V4_TAG_RESPONDER_AUTH, HandshakePacketV4, NegotiatedHandshakePacket,
};

/// Most inbound handshakes waiting for their flight 3 at once (about 1.3 KB each).
pub const MAX_INBOUND_HANDSHAKES: usize = 1_024;
/// Most of them from one IP address, whatever its ports.
pub const MAX_INBOUND_HANDSHAKES_PER_IP: usize = 8;
/// Most pending V4 inbound handshakes per non-loopback `/24` IPv4 or `/56` IPv6 subnet (`[S3-07]`).
pub const MAX_INBOUND_HANDSHAKES_PER_SUBNET: usize = 16;
/// How long a fast Hybrid65/87 inbound handshake waits for its flight 3. An initiator gives up
/// and starts again well before this.
pub const INBOUND_HANDSHAKE_TTL: Duration = Duration::from_secs(3);
/// Extended TTL (`15s`) for V4 inbound handshakes negotiating `SLH-DSA-256s` (`~30 KiB`
/// signatures / multi-datagram WAN Flight 3, `S7`) so slow CPUs and WAN jitter never time out.
pub const INBOUND_HANDSHAKE_TTL_SLH_DSA: Duration = Duration::from_secs(15);

/// Returns the suite-aware inbound handshake TTL (`15s` for `SLH-DSA-256s` V4 suites, `3s` for
/// fast Hybrid ML-DSA-65/87 suites, `S7`).
#[inline]
#[must_use]
pub const fn inbound_handshake_ttl_for_v4_suite(chosen_suite: u8) -> Duration {
    match chosen_suite {
        SUITE_V4_MLKEM768_SLHDSA256S | SUITE_V4_MLKEM1024_SLHDSA256S => {
            INBOUND_HANDSHAKE_TTL_SLH_DSA
        }
        _ => INBOUND_HANDSHAKE_TTL,
    }
}

/// Minimum valid `HandshakeAuthV4::ciphertext` byte length for each negotiated V4 suite.
///
/// Rejects undersized single-datagram UDP spoofs (e.g. 156-byte forged `InitiatorAuth` packets)
/// in `O(1)` before AEAD decryption or key-confirmation checks.
const fn min_v4_auth_ciphertext_len(chosen_suite: u8) -> usize {
    match chosen_suite {
        SUITE_V4_MLKEM768_SLHDSA256S | SUITE_V4_MLKEM1024_SLHDSA256S => 29_900,
        SUITE_V4_MLKEM1024_HYBRID87 => 7_000,
        SUITE_V4_MLKEM768_HYBRID65 => 5_000,
        _ => 5_000,
    }
}

struct Pending {
    state: ResponderHandshake,
    /// Which flight 1 this answers, so the same one sent again gets the same answer.
    init_id: Hash32,
    resp: HandshakeResp,
    started: Instant,
}

struct PendingV4 {
    state: ResponderHandshakeV4,
    init_id: Hash32,
    resp: HandshakeRespV4,
    started: Instant,
}

impl PendingV4 {
    #[inline]
    const fn ttl(&self) -> Duration {
        inbound_handshake_ttl_for_v4_suite(self.resp.chosen_suite)
    }
}

/// The responder's half-finished handshakes (both V3 and agile V4), by the address that started
/// them.
pub struct InboundHandshakes {
    network_id: Hash32,
    pending: HashMap<SocketAddr, Pending>,
    pending_v4: HashMap<SocketAddr, PendingV4>,
}

impl InboundHandshakes {
    /// A table for handshakes on the network `network_id`
    /// (`xcr_crypto::handshake_network_id`). Flights for any other network are not answered.
    pub fn new(network_id: Hash32) -> Self {
        Self {
            network_id,
            pending: HashMap::new(),
            pending_v4: HashMap::new(),
        }
    }

    /// The network this node hands out and accepts handshakes for.
    #[inline]
    pub const fn network_id(&self) -> &Hash32 {
        &self.network_id
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Number of pending agile V4 inbound handshakes awaiting flight 3 (`[E-04]`).
    #[inline]
    pub fn len_v4(&self) -> usize {
        self.pending_v4.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.pending_v4.is_empty()
    }

    /// `true` while `src` has a handshake here that is still waiting for its flight 3.
    pub fn contains(&self, src: &SocketAddr, now: Instant) -> bool {
        let src = crate::transport::canonical_peer_addr(*src);
        self.pending
            .get(&src)
            .is_some_and(|p| now.saturating_duration_since(p.started) < INBOUND_HANDSHAKE_TTL)
    }

    /// `true` while `src` has a V4 agile handshake waiting for its flight 3 (`[E-04]`, `S7`),
    /// honoring [`INBOUND_HANDSHAKE_TTL_SLH_DSA`] (`15s`) for `SLH-DSA-256s` suites and
    /// [`INBOUND_HANDSHAKE_TTL`] (`3s`) for fast Hybrid suites.
    pub fn contains_v4(&self, src: &SocketAddr, now: Instant) -> bool {
        let src = crate::transport::canonical_peer_addr(*src);
        self.pending_v4
            .get(&src)
            .is_some_and(|p| now.saturating_duration_since(p.started) < p.ttl())
    }

    /// Drops the handshake `src` started (V3 and/or V4), if any.
    pub fn forget(&mut self, src: &SocketAddr) {
        let src = crate::transport::canonical_peer_addr(*src);
        self.pending.remove(&src);
        self.pending_v4.remove(&src);
    }

    /// Drops only the V4 handshake `src` started, if any.
    pub fn forget_v4(&mut self, src: &SocketAddr) {
        let src = crate::transport::canonical_peer_addr(*src);
        self.pending_v4.remove(&src);
    }

    /// Drops every V3 handshake older than [`INBOUND_HANDSHAKE_TTL`] and every V4 handshake older
    /// than its suite-aware TTL ([`INBOUND_HANDSHAKE_TTL_SLH_DSA`] for `SLH-DSA-256s`, else
    /// [`INBOUND_HANDSHAKE_TTL`], `S7`).
    pub fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.started) < INBOUND_HANDSHAKE_TTL);
        self.pending_v4
            .retain(|_, p| now.saturating_duration_since(p.started) < p.ttl());
    }

    /// Flight 1 from `src`: returns the flight 2 to send back, or `None` to stay silent
    /// (another network, or keys that can't be used).
    ///
    /// The same flight 1 again gets the same answer and costs nothing more. A different one
    /// from the same address replaces what was there: the initiator has started over.
    /// `ephemeral_entropy` must be fresh and unpredictable for every call.
    pub fn on_init(
        &mut self,
        local: &PeerIdentity,
        src: SocketAddr,
        init: &HandshakeInit,
        ephemeral_entropy: &[u8; 32],
        now: Instant,
    ) -> Option<HandshakeResp> {
        if init.network_id != self.network_id {
            return None;
        }
        let src = crate::transport::canonical_peer_addr(src);
        self.expire(now);
        let init_id = inbound_handshake_init_id(init);
        if let Some(p) = self.pending.get(&src)
            && p.init_id == init_id
        {
            return Some(p.resp.clone());
        }
        let (state, resp) =
            ResponderHandshake::accept(local, &self.network_id, init, ephemeral_entropy)?;
        self.pending.remove(&src);
        self.make_room(src);
        self.pending.insert(
            src,
            Pending {
                state,
                init_id,
                resp: resp.clone(),
                started: now,
            },
        );
        Some(resp)
    }

    /// Flight 3 from `src`: on success returns the session, the flight 4 to send back and the
    /// peer whose identity is now proven, and forgets the handshake, so the same flight 3 is
    /// never accepted twice.
    ///
    /// A flight without this handshake's key confirmation (forged, stale, or for another
    /// handshake) changes nothing: the real one can still arrive. One with the confirmation
    /// but an invalid identity proof ends the handshake.
    pub fn on_auth(
        &mut self,
        local: &PeerIdentity,
        src: SocketAddr,
        auth: &HandshakeAuth,
        now: Instant,
    ) -> Option<(SessionCipher, HandshakeAuth, AuthenticatedPeer)> {
        let src = crate::transport::canonical_peer_addr(src);
        if !self.contains(&src, now) {
            self.pending.remove(&src);
            return None;
        }
        if !self.pending.get(&src)?.state.confirms(auth) {
            return None;
        }
        let pending = self.pending.remove(&src)?;
        pending.state.finish(local, auth).ok()
    }

    /// Makes room for one more entry from `src`: the oldest from its IPv4 `/32` or IPv6 `/64`
    /// prefix if that prefix is at its limit (`NODE-15`), then the oldest from its non-loopback
    /// `/24` IPv4 or `/56` IPv6 subnet if that subnet is at its limit (`LO-08`, matching V4),
    /// otherwise the oldest of all if full.
    fn make_room(&mut self, src: SocketAddr) {
        let bucket_key = handshake_source_bucket(src);
        let from_bucket = self
            .pending
            .keys()
            .filter(|a| handshake_source_bucket(**a) == bucket_key)
            .count();
        let sb = subnet_bucket(&src.ip());
        let from_subnet = if sb == SubnetBucket::Loopback {
            0
        } else {
            self.pending
                .keys()
                .filter(|a| subnet_bucket(&a.ip()) == sb)
                .count()
        };
        let oldest = |keep: &dyn Fn(&SocketAddr) -> bool| {
            self.pending
                .iter()
                .filter(|(a, _)| keep(a))
                .min_by_key(|(_, p)| p.started)
                .map(|(a, _)| *a)
        };
        let evict = if from_bucket >= MAX_INBOUND_HANDSHAKES_PER_IP {
            oldest(&|a| handshake_source_bucket(*a) == bucket_key)
        } else if sb != SubnetBucket::Loopback && from_subnet >= MAX_INBOUND_HANDSHAKES_PER_SUBNET {
            oldest(&|a| subnet_bucket(&a.ip()) == sb)
        } else if self.pending.len() >= MAX_INBOUND_HANDSHAKES {
            oldest(&|_| true)
        } else {
            None
        };
        if let Some(addr) = evict {
            self.pending.remove(&addr);
        }
    }

    /// V4 Flight 1 from `src` (`SLH-DSA-256s` + versioned KEM negotiation, `[E-04]`): returns V4
    /// Flight 2 to send back, or `None` if network/suite/KEM is invalid. Replaying the same V4
    /// Flight 1 returns the cached Flight 2 without re-running KEM encapsulation.
    pub fn on_init_v4(
        &mut self,
        local: &AgilePeerIdentity,
        src: SocketAddr,
        init: &HandshakeInitV4,
        ephemeral_entropy: &[u8; 32],
        now: Instant,
    ) -> Option<HandshakeRespV4> {
        if init.network_id != self.network_id {
            return None;
        }
        let src = crate::transport::canonical_peer_addr(src);
        self.expire(now);
        let init_id = inbound_handshake_v4_id(init);
        if let Some(p) = self.pending_v4.get(&src)
            && p.init_id == init_id
        {
            return Some(p.resp.clone());
        }
        let (state, resp) = ResponderHandshakeV4::accept_with_entropy(
            local,
            &self.network_id,
            init,
            ephemeral_entropy,
        )?;
        self.pending_v4.remove(&src);
        self.make_room_v4(src);
        self.pending_v4.insert(
            src,
            PendingV4 {
                state,
                init_id,
                resp: resp.clone(),
                started: now,
            },
        );
        Some(resp)
    }

    /// V4 Flight 3 from `src` (`[E-04]`, `DA-C2-04`): verifies AEAD key confirmation via
    /// non-consuming [`ResponderHandshakeV4::confirms`] BEFORE consuming `pending.state` and
    /// verifying the initiator's agile PQ identity proof (including `SLH-DSA-256s` `0x07`),
    /// returning `(SessionCipher, HandshakeAuthV4, AuthenticatedAgilePeer)`.
    ///
    /// A forged, stale, undersized, or mismatched Flight 3 leaves `self.pending_v4` untouched
    /// without re-running KEM encapsulation and without any lockout counter, so spoofed `AuthV4`
    /// packets can NEVER destroy a live responder handshake state and legitimate retries under
    /// packet loss always succeed; only a confirmed-key bad identity proof or a completed
    /// handshake removes the entry.
    pub fn on_auth_v4(
        &mut self,
        local: &AgilePeerIdentity,
        src: SocketAddr,
        auth: &HandshakeAuthV4,
        now: Instant,
    ) -> Option<(SessionCipher, HandshakeAuthV4, AuthenticatedAgilePeer)> {
        let src = crate::transport::canonical_peer_addr(src);
        if !self.contains_v4(&src, now) {
            self.pending_v4.remove(&src);
            return None;
        }
        {
            let pending = self.pending_v4.get(&src)?;
            let min_ct_len = min_v4_auth_ciphertext_len(pending.resp.chosen_suite);
            if auth.ciphertext.len() < min_ct_len
                || auth.ciphertext.len() > HandshakeAuthV4::MAX_WIRE_LEN
            {
                return None;
            }
            if !pending.state.confirms(auth) {
                return None;
            }
        }
        let pending = self.pending_v4.remove(&src)?;
        pending.state.finish(local, auth).ok()
    }

    fn make_room_v4(&mut self, src: SocketAddr) {
        let bucket_key = handshake_source_bucket(src);
        let from_ip = self
            .pending_v4
            .keys()
            .filter(|a| handshake_source_bucket(**a) == bucket_key)
            .count();
        let sb = subnet_bucket(&src.ip());
        let from_subnet = if sb == SubnetBucket::Loopback {
            0
        } else {
            self.pending_v4
                .keys()
                .filter(|a| subnet_bucket(&a.ip()) == sb)
                .count()
        };
        let oldest = |keep: &dyn Fn(&SocketAddr) -> bool| {
            self.pending_v4
                .iter()
                .filter(|(a, _)| keep(a))
                .min_by_key(|(_, p)| p.started)
                .map(|(a, _)| *a)
        };
        let evict = if from_ip >= MAX_INBOUND_HANDSHAKES_PER_IP {
            oldest(&|a| handshake_source_bucket(*a) == bucket_key)
        } else if sb != SubnetBucket::Loopback && from_subnet >= MAX_INBOUND_HANDSHAKES_PER_SUBNET {
            oldest(&|a| subnet_bucket(&a.ip()) == sb)
        } else if self.pending_v4.len() >= MAX_INBOUND_HANDSHAKES {
            oldest(&|_| true)
        } else {
            None
        };
        if let Some(addr) = evict {
            self.pending_v4.remove(&addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MAX_DATAGRAM_BYTES;
    use crate::{ChannelTag, DatagramEndpoint, P2pHandshakePacket, WireFrame, Xq02Header};
    use std::net::{IpAddr, Ipv4Addr};
    use xcr_crypto::{InitiatorHandshake, handshake_network_id};

    fn net() -> Hash32 {
        handshake_network_id("xcr-inbound-test", 1)
    }

    fn addr(ip_low: u32, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + ip_low)), port)
    }

    /// Bytes on the wire for one handshake packet sent as a 1-RTT datagram.
    fn wire_len(packet: &P2pHandshakePacket) -> usize {
        Xq02Header {
            connection_id: 1,
            packet_number: 1,
            frame: WireFrame {
                channel: ChannelTag::P2pHandshake,
                payload: packet.encode(),
            },
        }
        .encode()
        .len()
    }

    #[test]
    fn a_session_exists_only_after_a_proven_flight_three_and_only_once() {
        let alice = PeerIdentity::from_seed([0xa1; 32]);
        let bob = PeerIdentity::from_seed([0xb0; 32]);
        let mallory = PeerIdentity::from_seed([0x4d; 32]);
        let (alice_addr, mallory_addr) = (addr(1, 9000), addr(2, 9000));
        let t0 = Instant::now();
        let mut inbound = InboundHandshakes::new(net());

        // Another network's flight 1 gets no answer and leaves no state.
        let other_net = handshake_network_id("xcr-inbound-test", 2);
        let (_, foreign) = InitiatorHandshake::start(&alice, &other_net, &[1; 32]);
        assert!(
            inbound
                .on_init(&bob, alice_addr, &foreign, &[2; 32], t0)
                .is_none()
        );
        assert!(inbound.is_empty());

        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[3; 32]);
        let resp = inbound
            .on_init(&bob, alice_addr, &init, &[4; 32], t0)
            .unwrap();
        assert!(inbound.contains(&alice_addr, t0));
        // The same flight 1 again: the same answer, whatever entropy is offered, no new state.
        let again = inbound.on_init(&bob, alice_addr, &init, &[5; 32], t0);
        assert_eq!(again.as_ref(), Some(&resp));
        assert_eq!(inbound.len(), 1);

        let flight3 = state.answer(&alice, &resp).unwrap();

        // Mallory has her own handshake under way. Alice's flight 3, sent from Mallory's
        // address, or a changed copy sent from Alice's, gets nothing and breaks nothing.
        let (mut m_state, m_init) = InitiatorHandshake::start(&mallory, &net(), &[6; 32]);
        let m_resp = inbound
            .on_init(&bob, mallory_addr, &m_init, &[7; 32], t0)
            .unwrap();
        assert!(inbound.on_auth(&bob, mallory_addr, &flight3, t0).is_none());
        let mut changed = flight3.clone();
        changed.ciphertext[0] ^= 1;
        assert!(inbound.on_auth(&bob, alice_addr, &changed, t0).is_none());
        assert!(inbound.contains(&alice_addr, t0));
        assert!(inbound.contains(&mallory_addr, t0));

        // The real flight 3 from Alice's address: a session, and Alice as the proven peer.
        let (mut bob_cipher, flight4, peer) =
            inbound.on_auth(&bob, alice_addr, &flight3, t0).unwrap();
        assert_eq!(peer.address(), alice.address());
        assert!(!inbound.contains(&alice_addr, t0));
        let (mut alice_cipher, seen) = state.finish(&alice, &flight4).unwrap();
        assert_eq!(seen.address(), bob.address());
        assert_eq!(
            bob_cipher.open(&alice_cipher.seal(b"proven")).unwrap(),
            b"proven"
        );
        // The same flight 3 again finds nothing to finish.
        assert!(inbound.on_auth(&bob, alice_addr, &flight3, t0).is_none());

        // Mallory finishes too, as Mallory.
        let m_flight3 = m_state.answer(&mallory, &m_resp).unwrap();
        let (_, _, peer) = inbound.on_auth(&bob, mallory_addr, &m_flight3, t0).unwrap();
        assert_eq!(peer.address(), mallory.address());
        assert!(inbound.is_empty());
    }

    #[test]
    fn unauthenticated_handshake_state_is_bounded_and_expires() {
        let alice = PeerIdentity::from_seed([0xa2; 32]);
        let bob = PeerIdentity::from_seed([0xb2; 32]);
        let t0 = Instant::now();
        let mut inbound = InboundHandshakes::new(net());
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let (_, init2) = InitiatorHandshake::start(&alice, &net(), &[2; 32]);

        // One entry per source address: a new flight 1 replaces the earlier one.
        let first = inbound
            .on_init(&bob, addr(1, 1), &init, &[3; 32], t0)
            .unwrap();
        let second = inbound
            .on_init(&bob, addr(1, 1), &init2, &[4; 32], t0)
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(inbound.len(), 1);
        let stale = state.answer(&alice, &first).unwrap();
        assert!(inbound.on_auth(&bob, addr(1, 1), &stale, t0).is_none());

        // At most `MAX_INBOUND_HANDSHAKES_PER_IP` per IP address: the oldest goes first.
        let mut inbound = InboundHandshakes::new(net());
        for port in 0..20u16 {
            let at = t0 + Duration::from_millis(u64::from(port));
            assert!(
                inbound
                    .on_init(&bob, addr(7, 100 + port), &init, &[port as u8; 32], at)
                    .is_some()
            );
            assert!(inbound.len() <= MAX_INBOUND_HANDSHAKES_PER_IP);
        }
        let now = t0 + Duration::from_millis(20);
        assert_eq!(inbound.len(), MAX_INBOUND_HANDSHAKES_PER_IP);
        assert!(!inbound.contains(&addr(7, 100), now));
        assert!(inbound.contains(&addr(7, 119), now));

        // At most `MAX_INBOUND_HANDSHAKES` in all across distinct `/24` subnets (`LO-08`).
        let mut inbound = InboundHandshakes::new(net());
        for i in 0..(MAX_INBOUND_HANDSHAKES as u32 + 200) {
            let at = t0 + Duration::from_micros(u64::from(i));
            inbound.on_init(&bob, addr((1 + i) << 8 | 1, 9), &init, &[i as u8; 32], at);
            assert!(inbound.len() <= MAX_INBOUND_HANDSHAKES);
        }
        assert_eq!(inbound.len(), MAX_INBOUND_HANDSHAKES);
        let now = t0 + Duration::from_millis(2);
        assert!(!inbound.contains(&addr((1 << 8) | 1, 9), now));
        assert!(inbound.contains(
            &addr(((1 + MAX_INBOUND_HANDSHAKES as u32 + 199) << 8) | 1, 9),
            now
        ));

        // Entries expire: a flight 3 that comes too late finds nothing, and the next flight 1
        // clears out everything that is too old.
        let mut inbound = InboundHandshakes::new(net());
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[9; 32]);
        let resp = inbound
            .on_init(&bob, addr(1, 1), &init, &[8; 32], t0)
            .unwrap();
        inbound.on_init(&bob, addr(2, 1), &init2, &[7; 32], t0);
        let flight3 = state.answer(&alice, &resp).unwrap();
        let late = t0 + INBOUND_HANDSHAKE_TTL;
        assert!(!inbound.contains(&addr(1, 1), late));
        assert!(inbound.on_auth(&bob, addr(1, 1), &flight3, late).is_none());
        inbound.on_init(&bob, addr(3, 1), &init2, &[6; 32], late);
        assert_eq!(inbound.len(), 1);
        inbound.forget(&addr(3, 1));
        assert!(inbound.is_empty());
    }

    #[test]
    fn version_one_and_unknown_handshake_packets_are_not_parsed() {
        let alice = PeerIdentity::from_seed([0xa3; 32]);
        let bob = PeerIdentity::from_seed([0xb3; 32]);
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let (pending, resp) = ResponderHandshake::accept(&bob, &net(), &init, &[2; 32]).unwrap();
        let flight3 = state.answer(&alice, &resp).unwrap();
        let (_, flight4, _) = pending.finish(&bob, &flight3).unwrap();

        // The four flights and the hole-punch probe round-trip, each under its own tag.
        let packets = [
            (
                3u8,
                P2pHandshakePacket::HolePunchProbe {
                    sender: alice.address(),
                },
            ),
            (
                8,
                P2pHandshakePacket::Init {
                    cookie: [0xc0; 8],
                    init: init.clone(),
                },
            ),
            (5, P2pHandshakePacket::Resp(resp)),
            (6, P2pHandshakePacket::InitiatorAuth(flight3)),
            (7, P2pHandshakePacket::ResponderAuth(flight4)),
        ];
        for (tag, packet) in &packets {
            let tag = *tag;
            let bytes = packet.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(P2pHandshakePacket::decode(&bytes).as_ref(), Some(packet));
            if tag == 3 {
                continue;
            }
            // A flight is never read as another flight, and never under a retired tag.
            // (Flights 3 and 4 share a layout; what tells them apart is what was signed.)
            for other in (1u8..=12).filter(|t| *t != tag) {
                let mut retagged = bytes.clone();
                retagged[0] = other;
                let both_auth = (6..=7).contains(&tag) && (6..=7).contains(&other);
                assert_eq!(P2pHandshakePacket::decode(&retagged).is_some(), both_auth);
            }
            // Nor with any other version in its version byte (after flight 1's cookie).
            let version_at = if tag == 8 { 9 } else { 1 };
            for version in [0u8, 1, 2, 4] {
                let mut reversioned = bytes.clone();
                reversioned[version_at] = version;
                assert!(P2pHandshakePacket::decode(&reversioned).is_none());
            }
        }

        // Version-1 flights (tags 1 and 2, 6,674 and 6,578 bytes) are dropped whatever they
        // hold, as is any packet under those tags, and flight 1 without a cookie (tag 4).
        assert_eq!(P2pHandshakePacket::RETIRED_TAGS, [1, 2, 4]);
        let mut uncookied = vec![4u8];
        uncookied.extend_from_slice(&init.to_bytes());
        assert!(P2pHandshakePacket::decode(&uncookied).is_none());
        for (tag, len) in [(1u8, 6_674usize), (2, 6_578)] {
            for fill in [0u8, 2, 0x5a] {
                let mut old = vec![fill; 1 + len];
                old[0] = tag;
                assert!(P2pHandshakePacket::decode(&old).is_none());
            }
            for (_, packet) in &packets {
                let mut as_old = packet.encode();
                as_old[0] = tag;
                assert!(P2pHandshakePacket::decode(&as_old).is_none());
            }
        }
    }

    /// Receives until the endpoint has been quiet for its read timeout, handling the cookie
    /// requests and replies that never surface as packets.
    fn pump(at: &mut DatagramEndpoint) {
        while at.recv_packet().is_ok() {}
    }

    /// Flight 1 from `src` as the node handles it: dropped unless it echoes the cookie the
    /// endpoint hands `src`, and only then answered.
    fn responder_on_flight1(
        endpoint: &DatagramEndpoint,
        inbound: &mut InboundHandshakes,
        local: &PeerIdentity,
        src: SocketAddr,
        packet: &P2pHandshakePacket,
        entropy: &[u8; 32],
    ) -> Option<HandshakeResp> {
        let P2pHandshakePacket::Init { cookie, init } = packet else {
            return None;
        };
        if !endpoint.verify_cookie(src, cookie) {
            return None;
        }
        inbound.on_init(local, src, init, entropy, Instant::now())
    }

    #[test]
    fn the_four_flights_cross_real_udp_with_fragmentation() {
        let timeout = Duration::from_millis(300);
        let mut a = DatagramEndpoint::bind_loopback(0xa11c, timeout).unwrap();
        let mut b = DatagramEndpoint::bind_loopback(0xb0b0, timeout).unwrap();
        let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
        let alice = PeerIdentity::from_seed([0xa4; 32]);
        let bob = PeerIdentity::from_seed([0xb4; 32]);
        let mut inbound = InboundHandshakes::new(net());

        let send = |from: &mut DatagramEndpoint, to: SocketAddr, packet: &P2pHandshakePacket| {
            from.send_1rtt_raw(to, ChannelTag::P2pHandshake, &packet.encode())
                .unwrap();
        };
        let recv = |at: &mut DatagramEndpoint, from: SocketAddr| {
            let (src, pkt) = at.recv_packet().unwrap();
            assert_eq!(src, from);
            let frame = pkt.frame;
            assert_eq!(frame.channel, ChannelTag::P2pHandshake);
            P2pHandshakePacket::decode(&frame.payload).unwrap()
        };

        // Alice first asks Bob for a cookie: one full datagram out, 20 bytes back.
        assert!(a.peer_cookie(&addr_b).is_none());
        assert!(a.request_cookie(addr_b).unwrap());
        assert!(!a.request_cookie(addr_b).unwrap(), "asked again at once");
        pump(&mut b);
        pump(&mut a);
        let cookie = a.peer_cookie(&addr_b).expect("Bob's cookie");

        // Flight 1 is two datagrams, flight 2 is one, and smaller than flight 1. Neither side
        // is an authenticated peer of the other until the handshake is done: every fragment
        // gets through on cookies alone.
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let flight1 = P2pHandshakePacket::Init { cookie, init };
        assert!(wire_len(&flight1) > MAX_DATAGRAM_BYTES);
        assert!(wire_len(&flight1) <= 2 * MAX_DATAGRAM_BYTES);
        send(&mut a, addr_b, &flight1);
        let flight1 = recv(&mut b, addr_a);
        let resp =
            responder_on_flight1(&b, &mut inbound, &bob, addr_a, &flight1, &[2; 32]).unwrap();
        let flight2 = P2pHandshakePacket::Resp(resp);
        assert!(wire_len(&flight2) <= MAX_DATAGRAM_BYTES);
        assert!(wire_len(&flight2) < wire_len(&flight1));
        send(&mut b, addr_a, &flight2);
        let P2pHandshakePacket::Resp(resp) = recv(&mut a, addr_b) else {
            panic!("expected flight 2");
        };

        // Flights 3 and 4 are five datagrams each.
        let flight3 = P2pHandshakePacket::InitiatorAuth(state.answer(&alice, &resp).unwrap());
        assert!(wire_len(&flight3) > 4 * MAX_DATAGRAM_BYTES);
        assert!(wire_len(&flight3) <= 5 * MAX_DATAGRAM_BYTES);
        send(&mut a, addr_b, &flight3);
        let P2pHandshakePacket::InitiatorAuth(auth) = recv(&mut b, addr_a) else {
            panic!("expected flight 3");
        };
        let (mut bob_cipher, reply, alice_seen) = inbound
            .on_auth(&bob, addr_a, &auth, Instant::now())
            .unwrap();
        assert_eq!(alice_seen.address(), alice.address());
        b.mark_peer_authenticated(addr_a);
        let flight4 = P2pHandshakePacket::ResponderAuth(reply);
        // The answer to a proven flight 3 is no bigger than the flight itself.
        assert_eq!(wire_len(&flight4), wire_len(&flight3));
        // Bob holds Alice's cookie from her fragments, so flight 4 gets through to her at once.
        send(&mut b, addr_a, &flight4);
        let P2pHandshakePacket::ResponderAuth(auth) = recv(&mut a, addr_b) else {
            panic!("expected flight 4");
        };
        let (mut alice_cipher, bob_seen) = state.finish(&alice, &auth).unwrap();
        assert_eq!(bob_seen.address(), bob.address());
        a.mark_peer_authenticated(addr_b);

        // The session carries traffic both ways over the same sockets.
        let sealed = alice_cipher.seal(b"over-the-wire");
        a.send_1rtt_raw(addr_b, ChannelTag::P2pEncryptedMesh, &sealed)
            .unwrap();
        let (_, pkt) = b.recv_packet().unwrap();
        assert_eq!(
            bob_cipher.open(&pkt.frame.payload).unwrap(),
            b"over-the-wire"
        );
        let sealed = bob_cipher.seal(b"and-back");
        b.send_1rtt_raw(addr_a, ChannelTag::P2pEncryptedMesh, &sealed)
            .unwrap();
        let (_, pkt) = a.recv_packet().unwrap();
        assert_eq!(alice_cipher.open(&pkt.frame.payload).unwrap(), b"and-back");
    }

    /// A responder flooded with flight 1s from forged addresses spends nothing on them: their
    /// fragments carry no valid cookie, so no reassembly starts, no packet reaches the
    /// handshake, and no key exchange runs. A flight 1 that does arrive whole (here, as if from
    /// an address that is an authenticated peer) still needs the cookie of its address. A real
    /// handshake completes in the middle of the flood.
    #[test]
    fn a_real_handshake_completes_while_thousands_of_forged_flight_ones_arrive() {
        let timeout = Duration::from_millis(300);
        let mut a = DatagramEndpoint::bind_loopback(0xa15c, timeout).unwrap();
        let mut b = DatagramEndpoint::bind_loopback(0xb15c, timeout).unwrap();
        let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
        let alice = PeerIdentity::from_seed([0xa5; 32]);
        let bob = PeerIdentity::from_seed([0xb5; 32]);
        let mallory = PeerIdentity::from_seed([0x4e; 32]);
        let mut inbound = InboundHandshakes::new(net());

        // Mallory's flight 1, behind every cookie she can think of, as the fragments an
        // endpoint would send without a cookie from Bob.
        let mut forged_fragments = Vec::new();
        for i in 0..8u8 {
            let (_, init) = InitiatorHandshake::start(&mallory, &net(), &[i; 32]);
            let packet = Xq02Header {
                connection_id: 0x4e,
                packet_number: 1,
                frame: WireFrame {
                    channel: ChannelTag::P2pHandshake,
                    payload: P2pHandshakePacket::Init {
                        cookie: [i; 8],
                        init,
                    }
                    .encode(),
                },
            }
            .encode();
            let cookies = crate::transport::FragmentCookies {
                echo: [i; 8],
                ret: [!i; 8],
            };
            forged_fragments
                .extend(crate::transport::fragment_packet(u64::from(i), cookies, &packet).unwrap());
        }
        let flood = |b: &mut DatagramEndpoint, round: u32| {
            for n in 0..1_000u32 {
                let src = addr(0x10_0000 + round * 1_000 + n, 4000 + (n % 50) as u16);
                let f = &forged_fragments[n as usize % forged_fragments.len()];
                assert!(b.on_datagram(src, f, Instant::now()).is_none());
            }
            assert_eq!(b.reassembler.pending_count(), 0);
        };

        flood(&mut b, 0);
        assert!(a.request_cookie(addr_b).unwrap());
        pump(&mut b);
        flood(&mut b, 1);
        pump(&mut a);
        let cookie = a.peer_cookie(&addr_b).unwrap();

        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        a.send_1rtt_raw(
            addr_b,
            ChannelTag::P2pHandshake,
            &P2pHandshakePacket::Init { cookie, init }.encode(),
        )
        .unwrap();
        flood(&mut b, 2);
        let (src, pkt) = b.recv_packet().unwrap();
        assert_eq!(src, addr_a);
        let flight1 = P2pHandshakePacket::decode(&pkt.frame.payload).unwrap();
        flood(&mut b, 3);

        // Whole forged flight 1s, as if from authenticated peers' addresses, with the cookie of
        // another address or none: no answer and no state.
        let other_cookie = b.cookie_for(addr(1, 1));
        for n in 0..500u32 {
            let src = addr(0x20_0000 + n, 9000);
            let (_, init) = InitiatorHandshake::start(&mallory, &net(), &[n as u8; 32]);
            for cookie in [other_cookie, [0u8; 8], cookie] {
                let forged = P2pHandshakePacket::Init {
                    cookie,
                    init: init.clone(),
                };
                assert!(
                    responder_on_flight1(&b, &mut inbound, &bob, src, &forged, &[3; 32]).is_none()
                );
            }
        }
        assert!(inbound.is_empty());

        let resp =
            responder_on_flight1(&b, &mut inbound, &bob, addr_a, &flight1, &[4; 32]).unwrap();
        assert_eq!(inbound.len(), 1);
        b.send_1rtt_raw(
            addr_a,
            ChannelTag::P2pHandshake,
            &P2pHandshakePacket::Resp(resp).encode(),
        )
        .unwrap();
        let (_, pkt) = a.recv_packet().unwrap();
        let Some(P2pHandshakePacket::Resp(resp)) = P2pHandshakePacket::decode(&pkt.frame.payload)
        else {
            panic!("expected flight 2");
        };
        let flight3 = state.answer(&alice, &resp).unwrap();
        a.send_1rtt_raw(
            addr_b,
            ChannelTag::P2pHandshake,
            &P2pHandshakePacket::InitiatorAuth(flight3).encode(),
        )
        .unwrap();
        flood(&mut b, 4);
        let (_, pkt) = b.recv_packet().unwrap();
        let Some(P2pHandshakePacket::InitiatorAuth(auth)) =
            P2pHandshakePacket::decode(&pkt.frame.payload)
        else {
            panic!("expected flight 3");
        };
        let (_, flight4, seen) = inbound
            .on_auth(&bob, addr_a, &auth, Instant::now())
            .unwrap();
        assert_eq!(seen.address(), alice.address());
        b.send_1rtt_raw(
            addr_a,
            ChannelTag::P2pHandshake,
            &P2pHandshakePacket::ResponderAuth(flight4).encode(),
        )
        .unwrap();
        let (_, pkt) = a.recv_packet().unwrap();
        let Some(P2pHandshakePacket::ResponderAuth(auth)) =
            P2pHandshakePacket::decode(&pkt.frame.payload)
        else {
            panic!("expected flight 4");
        };
        let (_, bob_seen) = state.finish(&alice, &auth).unwrap();
        assert_eq!(bob_seen.address(), bob.address());
        assert_eq!(b.reassembler.pending_count(), 0);
    }

    #[test]
    fn handshake_v4_slh_dsa_256s_and_ml_kem_1024_roundtrips_over_real_udp_with_v3_compat() {
        use xcr_crypto::{
            AgilePeerIdentity, DEFAULT_V4_SUPPORTED_SUITES, InitiatorHandshakeV4, KemSuiteId,
        };

        let net_id = net();
        let alice = AgilePeerIdentity::from_slh_dsa_256s_seed([0xa7; 32]);
        let bob = AgilePeerIdentity::from_slh_dsa_256s_seed([0xb7; 32]);
        assert_eq!(alice.scheme(), xcr_crypto::SignatureScheme::SlhDsa256s);
        assert_eq!(bob.scheme(), xcr_crypto::SignatureScheme::SlhDsa256s);

        let timeout = Duration::from_millis(80);
        let mut ep_a = DatagramEndpoint::bind_loopback(0x4101, timeout).unwrap();
        let mut ep_b = DatagramEndpoint::bind_loopback(0x4202, timeout).unwrap();
        let (addr_a, addr_b) = (ep_a.local_addr(), ep_b.local_addr());
        let mut inbound = InboundHandshakes::new(net_id);
        let now = Instant::now();

        // Flight 1 (V4, ML-KEM-1024 + X25519 + SHAKE256): > 1,200 B so it fragments and
        // exercises the full unauthenticated `XQR1` return-routability cookie flow automatically!
        let (mut init_state, init_v4) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net_id,
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x11; 32],
        )
        .expect("start V4 handshake");
        let f1_wire = NegotiatedHandshakePacket::V4(HandshakePacketV4::Init {
            cookie: [0u8; 8],
            init: init_v4,
        })
        .encode();
        ep_a.send_1rtt_raw(addr_b, ChannelTag::P2pHandshake, &f1_wire)
            .unwrap();
        // Bob receives the uncookied Flight 1 fragment, drops it, and replies with an `XQR1` cookie.
        assert!(ep_b.recv_packet().is_err());
        // Alice receives Bob's `XQR1` cookie and automatically resends stashed Flight 1 WITH cookie!
        assert!(ep_a.recv_packet().is_err());
        let (_, pkt1) = ep_b.recv_packet().unwrap();
        let NegotiatedHandshakePacket::V4(HandshakePacketV4::Init { init: rx_init, .. }) =
            NegotiatedHandshakePacket::decode(&pkt1.frame.payload).expect("decode V4 flight 1")
        else {
            panic!("expected V4 Init");
        };

        // Flight 2 (V4, Responder accepts and caches reply):
        let resp_v4 = inbound
            .on_init_v4(&bob, addr_a, &rx_init, &[0x22; 32], now)
            .expect("responder accept V4 flight 1");
        assert_eq!(inbound.len_v4(), 1);
        assert!(inbound.contains_v4(&addr_a, now));
        // Replaying the exact same V4 Init returns the cached Flight 2!
        let resp_v4_cached = inbound
            .on_init_v4(&bob, addr_a, &rx_init, &[0x99; 32], now)
            .expect("cached V4 flight 2");
        assert_eq!(resp_v4_cached.to_bytes(), resp_v4.to_bytes());

        let f2_wire = NegotiatedHandshakePacket::V4(HandshakePacketV4::Resp(resp_v4)).encode();
        ep_b.send_1rtt_raw(addr_a, ChannelTag::P2pHandshake, &f2_wire)
            .unwrap();
        // Alice's `XQF2` from Flight 1 already carried Alice's cookie for Bob, so Bob's Flight 2
        // crosses UDP immediately without another cookie round-trip!
        let (_, pkt2) = ep_a.recv_packet().unwrap();
        let NegotiatedHandshakePacket::V4(HandshakePacketV4::Resp(rx_resp)) =
            NegotiatedHandshakePacket::decode(&pkt2.frame.payload).expect("decode V4 flight 2")
        else {
            panic!("expected V4 Resp");
        };

        // Flight 3 (V4, ~30 KiB SLH-DSA-256s encrypted AuthV4 fragmented across real UDP!):
        let auth_init_v4 = init_state
            .answer(&alice, &rx_resp)
            .expect("initiator sign SLH-DSA-256s flight 3");
        let f3_wire =
            NegotiatedHandshakePacket::V4(HandshakePacketV4::InitiatorAuth(auth_init_v4)).encode();
        assert!(
            f3_wire.len() > 28_000,
            "SLH-DSA-256s AuthV4 should exceed 28 KiB, got {} B",
            f3_wire.len()
        );
        ep_a.send_1rtt_raw(addr_b, ChannelTag::P2pHandshake, &f3_wire)
            .unwrap();
        let (_, pkt3) = ep_b.recv_packet().unwrap();
        let NegotiatedHandshakePacket::V4(HandshakePacketV4::InitiatorAuth(rx_auth_init)) =
            NegotiatedHandshakePacket::decode(&pkt3.frame.payload).expect("decode V4 flight 3")
        else {
            panic!("expected V4 InitiatorAuth");
        };

        // Flight 4 (V4, Responder verifies Alice's SLH-DSA-256s identity and returns Bob's SLH-DSA-256s proof):
        let (mut bob_cipher, auth_resp_v4, seen_alice) = inbound
            .on_auth_v4(&bob, addr_a, &rx_auth_init, now)
            .expect("responder finish V4 SLH-DSA-256s handshake");
        assert_eq!(seen_alice.address(), alice.address());
        assert_eq!(
            seen_alice.validator_pubkey.scheme,
            xcr_crypto::SignatureScheme::SlhDsa256s
        );
        assert_eq!(inbound.len_v4(), 0);

        let f4_wire =
            NegotiatedHandshakePacket::V4(HandshakePacketV4::ResponderAuth(auth_resp_v4)).encode();
        ep_b.send_1rtt_raw(addr_a, ChannelTag::P2pHandshake, &f4_wire)
            .unwrap();
        let (_, pkt4) = ep_a.recv_packet().unwrap();
        let NegotiatedHandshakePacket::V4(HandshakePacketV4::ResponderAuth(rx_auth_resp)) =
            NegotiatedHandshakePacket::decode(&pkt4.frame.payload).expect("decode V4 flight 4")
        else {
            panic!("expected V4 ResponderAuth");
        };

        let (mut alice_cipher, seen_bob) = init_state
            .finish(&alice, &rx_auth_resp)
            .expect("initiator finish V4 SLH-DSA-256s handshake");
        assert_eq!(seen_bob.address(), bob.address());
        assert_eq!(
            seen_bob.validator_pubkey.scheme,
            xcr_crypto::SignatureScheme::SlhDsa256s
        );

        // Both sides derived matching session ciphers and exchange encrypted data!
        let ct = alice_cipher.seal(b"slh-dsa-256s-v4-hello");
        let pt = bob_cipher.open(&ct).unwrap();
        assert_eq!(pt, b"slh-dsa-256s-v4-hello");

        // Backwards compatibility: `NegotiatedHandshakePacket::decode` still cleanly decodes V3!
        let v3_peer = PeerIdentity::from_seed([0x33; 32]);
        let (_, v3_init) = InitiatorHandshake::start(&v3_peer, &net_id, &[0x44; 32]);
        let v3_wire = P2pHandshakePacket::Init {
            cookie: [0u8; 8],
            init: v3_init,
        }
        .encode();
        assert!(matches!(
            NegotiatedHandshakePacket::decode(&v3_wire),
            Some(NegotiatedHandshakePacket::V3(
                P2pHandshakePacket::Init { .. }
            ))
        ));
    }

    #[test]
    fn forged_v4_flight3_cannot_abort_pending_v4_handshake() {
        use xcr_crypto::{
            AgilePeerIdentity, DEFAULT_V4_SUPPORTED_SUITES, InitiatorHandshakeV4, KemSuiteId,
        };

        let net_id = net();
        let alice = AgilePeerIdentity::from_slh_dsa_256s_seed([0xc1; 32]);
        let bob = AgilePeerIdentity::from_slh_dsa_256s_seed([0xc2; 32]);
        let mallory = AgilePeerIdentity::from_slh_dsa_256s_seed([0xc3; 32]);
        let alice_addr = addr(10, 9501);
        let mallory_addr = addr(11, 9501);
        let now = Instant::now();
        let mut inbound = InboundHandshakes::new(net_id);

        // Alice starts a real V4 handshake.
        let (mut a_state, a_init) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net_id,
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x31; 32],
        )
        .unwrap();
        let a_resp = inbound
            .on_init_v4(&bob, alice_addr, &a_init, &[0x32; 32], now)
            .unwrap();
        let a_flight3 = a_state.answer(&alice, &a_resp).unwrap();
        assert!(inbound.contains_v4(&alice_addr, now));
        assert_eq!(inbound.len_v4(), 1);

        // Mallory also creates a separate V4 handshake so she has a syntactically valid Flight 3.
        let (mut m_state, m_init) = InitiatorHandshakeV4::start_with_entropy(
            &mallory,
            &net_id,
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x41; 32],
        )
        .unwrap();
        let m_resp = inbound
            .on_init_v4(&bob, mallory_addr, &m_init, &[0x42; 32], now)
            .unwrap();
        let m_flight3 = m_state.answer(&mallory, &m_resp).unwrap();

        // Off-path attacker spoofs `src == alice_addr` and fires:
        // (1) random garbage ciphertext, (2) tampered copy of Alice's Flight 3, (3) Mallory's Flight 3.
        let junk_auth = HandshakeAuthV4 {
            ciphertext: vec![0xaa; 256],
            tag: [0xbb; 16],
        };
        let mut tampered_tag = a_flight3.clone();
        tampered_tag.tag[0] ^= 0xff;
        let mut tampered_ct = a_flight3.clone();
        tampered_ct.ciphertext[0] ^= 0x01;

        for forged in [&junk_auth, &tampered_tag, &tampered_ct, &m_flight3] {
            assert!(
                inbound.on_auth_v4(&bob, alice_addr, forged, now).is_none(),
                "forged V4 flight 3 must be rejected"
            );
            assert!(
                inbound.contains_v4(&alice_addr, now),
                "forged V4 flight 3 MUST NOT abort Alice's pending_v4 entry"
            );
        }

        // Alice's real Flight 3 still succeeds cleanly after all forged spoof attempts!
        let (mut bob_cipher, a_flight4, seen_alice) = inbound
            .on_auth_v4(&bob, alice_addr, &a_flight3, now)
            .expect("honest V4 flight 3 must complete after forged attempts");
        assert_eq!(seen_alice.address(), alice.address());
        assert!(!inbound.contains_v4(&alice_addr, now));
        let (mut alice_cipher, seen_bob) = a_state.finish(&alice, &a_flight4).unwrap();
        assert_eq!(seen_bob.address(), bob.address());
        assert_eq!(
            bob_cipher.open(&alice_cipher.seal(b"v4-survived")).unwrap(),
            b"v4-survived"
        );
        // Immediate replay of Alice's Flight 3 is rejected.
        assert!(
            inbound
                .on_auth_v4(&bob, alice_addr, &a_flight3, now)
                .is_none()
        );
    }

    #[test]
    fn rb2_h04_forged_156_byte_and_full_size_v4_flight3_flood_bounds_ml_kem_reencap() {
        use xcr_crypto::{
            AgilePeerIdentity, DEFAULT_V4_SUPPORTED_SUITES, InitiatorHandshakeV4, KemSuiteId,
        };

        let net_id = net();
        let alice = AgilePeerIdentity::from_slh_dsa_256s_seed([0xd1; 32]);
        let bob = AgilePeerIdentity::from_slh_dsa_256s_seed([0xd2; 32]);
        let alice_addr = addr(20, 9501);
        let peer2_addr = addr(21, 9501);
        let now = Instant::now();
        let mut inbound = InboundHandshakes::new(net_id);

        // 1. Alice starts an ML-KEM-1024 + SLH-DSA-256s V4 handshake.
        let (mut a_state, a_init) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net_id,
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x51; 32],
        )
        .unwrap();
        let a_resp = inbound
            .on_init_v4(&bob, alice_addr, &a_init, &[0x52; 32], now)
            .unwrap();
        let a_flight3 = a_state.answer(&alice, &a_resp).unwrap();

        // 2. Flood 50 forged 156-byte UDP `InitiatorAuth` packets against Alice's pending_v4 entry.
        for i in 0..50u8 {
            let forged_156 = HandshakeAuthV4 {
                ciphertext: vec![i.wrapping_mul(17); 137],
                tag: [i; 16],
            };
            assert_eq!(forged_156.to_bytes().len(), 156);
            assert!(
                inbound
                    .on_auth_v4(&bob, alice_addr, &forged_156, now)
                    .is_none()
            );
        }
        assert!(inbound.contains_v4(&alice_addr, now));

        // 3. Honest Flight 3 STILL succeeds cleanly!
        let (mut bob_cipher, a_flight4, seen_alice) = inbound
            .on_auth_v4(&bob, alice_addr, &a_flight3, now)
            .expect("honest V4 Flight 3 must succeed after 50 forged 156-byte spoofs");
        assert_eq!(seen_alice.address(), alice.address());
        let (mut alice_cipher, seen_bob) = a_state.finish(&alice, &a_flight4).unwrap();
        assert_eq!(seen_bob.address(), bob.address());
        assert_eq!(
            bob_cipher.open(&alice_cipher.seal(b"rb2-h04-ok")).unwrap(),
            b"rb2-h04-ok"
        );

        // 4. `DA-C2-04`: Even 50 forged FULL-SIZE (~30 KiB) `InitiatorAuth` packets against one
        //    pending_v4 entry use non-consuming `state.confirms(auth)` with ZERO lockout and ZERO
        //    re-encapsulation — so the honest peer's real Flight 3 STILL completes cleanly!
        let (mut p2_state, p2_init) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net_id,
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x61; 32],
        )
        .unwrap();
        let p2_resp = inbound
            .on_init_v4(&bob, peer2_addr, &p2_init, &[0x62; 32], now)
            .unwrap();
        let p2_flight3 = p2_state.answer(&alice, &p2_resp).unwrap();
        let mut forged_full = a_flight3;
        for i in 0..50u8 {
            forged_full.tag[0] ^= i.wrapping_add(1);
            assert!(
                inbound
                    .on_auth_v4(&bob, peer2_addr, &forged_full, now)
                    .is_none()
            );
            assert!(
                inbound.contains_v4(&peer2_addr, now),
                "forged full-size AuthV4 #{i} must never destroy or lock out pending_v4"
            );
        }
        let (mut p2_bob_cipher, p2_flight4, seen_p2) = inbound
            .on_auth_v4(&bob, peer2_addr, &p2_flight3, now)
            .expect("legitimate V4 Flight 3 must still complete after 50 forged full-size spoofs");
        assert_eq!(seen_p2.address(), alice.address());
        let (mut p2_alice_cipher, _) = p2_state.finish(&alice, &p2_flight4).unwrap();
        assert_eq!(
            p2_bob_cipher
                .open(&p2_alice_cipher.seal(b"da-c2-04-no-lockout"))
                .unwrap(),
            b"da-c2-04-no-lockout"
        );
    }

    #[test]
    fn suite_aware_v4_handshake_ttl_allows_6s_slh_dsa_256s_while_expiring_hybrid65_s7() {
        use xcr_crypto::{AgilePeerIdentity, InitiatorHandshakeV4, KemSuiteId, SignatureScheme};

        let net_id = net();
        let t0 = Instant::now();
        let t_6s = t0 + Duration::from_secs(6);
        let t_15s = t0 + INBOUND_HANDSHAKE_TTL_SLH_DSA;

        // 1. SLH-DSA-256s initiator + responder (ML-KEM-1024 + SLH-DSA-256s).
        let alice_slh = AgilePeerIdentity::from_slh_dsa_256s_seed([0xe1; 32]);
        let bob_slh = AgilePeerIdentity::from_slh_dsa_256s_seed([0xe2; 32]);
        let slh_addr = addr(30, 9501);

        // 2. Hybrid65 initiator + responder (ML-KEM-768 + Hybrid65).
        let alice_hyb = AgilePeerIdentity::from_seed_with_scheme(
            [0xe3; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let bob_hyb = AgilePeerIdentity::from_seed_with_scheme(
            [0xe4; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let hyb_addr = addr(31, 9501);

        let mut inbound_slh = InboundHandshakes::new(net_id);
        let mut inbound_hyb = InboundHandshakes::new(net_id);

        let (mut slh_state, slh_init) = InitiatorHandshakeV4::start_with_entropy(
            &alice_slh,
            &net_id,
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x71; 32],
        )
        .unwrap();
        let slh_resp = inbound_slh
            .on_init_v4(&bob_slh, slh_addr, &slh_init, &[0x72; 32], t0)
            .unwrap();
        assert_eq!(slh_resp.chosen_suite, SUITE_V4_MLKEM1024_SLHDSA256S);
        let slh_flight3 = slh_state.answer(&alice_slh, &slh_resp).unwrap();

        let (mut hyb_state, hyb_init) = InitiatorHandshakeV4::start_with_entropy(
            &alice_hyb,
            &net_id,
            KemSuiteId::X25519MlKem768,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x73; 32],
        )
        .unwrap();
        let hyb_resp = inbound_hyb
            .on_init_v4(&bob_hyb, hyb_addr, &hyb_init, &[0x74; 32], t0)
            .unwrap();
        assert_eq!(hyb_resp.chosen_suite, SUITE_V4_MLKEM768_HYBRID65);
        let hyb_flight3 = hyb_state.answer(&alice_hyb, &hyb_resp).unwrap();

        // At t0 + 6s: Hybrid65 (3s TTL) MUST have expired, while SLH-DSA-256s (15s TTL) MUST survive!
        inbound_hyb.expire(t_6s);
        assert!(
            !inbound_hyb.contains_v4(&hyb_addr, t_6s),
            "Hybrid65 V4 handshake must expire after 3s TTL"
        );
        assert!(
            inbound_hyb
                .on_auth_v4(&bob_hyb, hyb_addr, &hyb_flight3, t_6s)
                .is_none(),
            "expired 6s Hybrid65 Flight 3 must be rejected"
        );

        inbound_slh.expire(t_6s);
        assert!(
            inbound_slh.contains_v4(&slh_addr, t_6s),
            "SLH-DSA-256s V4 handshake must stay alive at 6s (< 15s TTL)"
        );
        let (mut bob_cipher, slh_flight4, seen_alice) = inbound_slh
            .on_auth_v4(&bob_slh, slh_addr, &slh_flight3, t_6s)
            .expect("6-second SLH-DSA-256s Flight 3 must succeed under 15s TTL");
        assert_eq!(seen_alice.address(), alice_slh.address());
        let (mut alice_cipher, seen_bob) = slh_state.finish(&alice_slh, &slh_flight4).unwrap();
        assert_eq!(seen_bob.address(), bob_slh.address());
        assert_eq!(
            bob_cipher.open(&alice_cipher.seal(b"slh-6s-ok")).unwrap(),
            b"slh-6s-ok"
        );

        // SLH-DSA-256s entry MUST still expire cleanly once 15s elapse.
        let (_, slh_init2) = InitiatorHandshakeV4::start_with_entropy(
            &alice_slh,
            &net_id,
            KemSuiteId::X25519MlKem768,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x75; 32],
        )
        .unwrap();
        let slh_resp2 = inbound_slh
            .on_init_v4(&bob_slh, slh_addr, &slh_init2, &[0x76; 32], t0)
            .unwrap();
        assert_eq!(slh_resp2.chosen_suite, SUITE_V4_MLKEM768_SLHDSA256S);
        assert!(inbound_slh.contains_v4(&slh_addr, t0 + Duration::from_secs(14)));
        assert!(!inbound_slh.contains_v4(&slh_addr, t_15s));
        inbound_slh.expire(t_15s);
        assert_eq!(inbound_slh.len_v4(), 0);
    }

    #[test]
    fn v3_inbound_handshakes_enforce_per_subnet_cap_without_evicting_other_subnets_lo_08() {
        let bob = PeerIdentity::from_seed([0xb1; 32]);
        let honest = PeerIdentity::from_seed([0xa2; 32]);
        let mut inbound = InboundHandshakes::new(net());
        let t0 = Instant::now();

        // Admit an honest peer from `198.51.200.1/24`.
        let honest_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 200, 1)), 9501);
        let (_, honest_init) = InitiatorHandshake::start(&honest, &net(), &[0x11; 32]);
        assert!(
            inbound
                .on_init(&bob, honest_addr, &honest_init, &[0x12; 32], t0)
                .is_some()
        );

        // Flood from distinct IPs inside a single attacking `/24` (`198.51.100.1..=40`).
        for i in 1..=(MAX_INBOUND_HANDSHAKES_PER_SUBNET as u8 + 12) {
            let attacker = PeerIdentity::from_seed([i; 32]);
            let attacker_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)), 9501);
            let (_, init) = InitiatorHandshake::start(&attacker, &net(), &[i; 32]);
            let ts = t0 + Duration::from_millis(u64::from(i));
            assert!(
                inbound
                    .on_init(&bob, attacker_addr, &init, &[i.wrapping_add(1); 32], ts)
                    .is_some()
            );
        }

        let in_attacker_subnet = inbound
            .pending
            .keys()
            .filter(|a| subnet_bucket(&a.ip()) == SubnetBucket::V4Slash24([198, 51, 100]))
            .count();
        assert_eq!(
            in_attacker_subnet, MAX_INBOUND_HANDSHAKES_PER_SUBNET,
            "V3 InboundHandshakes::make_room must cap single-/24 entries at MAX_INBOUND_HANDSHAKES_PER_SUBNET"
        );
        assert!(
            inbound.contains(&honest_addr, t0 + Duration::from_millis(100)),
            "honest peer in distinct subnet must survive single-subnet V3 handshake flood"
        );
    }

    #[test]
    fn da_c2_tg3_v4_hostile_decode_never_panics() {
        use crate::wire_test_kit::{XorShift, assert_never_panics, hostile_variants, length_bombs};
        use xcr_crypto::{AgilePeerIdentity, SignatureScheme};

        let mut rng = XorShift::new(0xdac2_0003);
        let alice = AgilePeerIdentity::from_seed_with_scheme(
            [0xa8; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let bob = AgilePeerIdentity::from_seed_with_scheme(
            [0xb8; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let (mut st, init) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net(),
            KemSuiteId::X25519MlKem768,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x19; 32],
        )
        .unwrap();
        let (resp_state, resp) =
            ResponderHandshakeV4::accept_with_entropy(&bob, &net(), &init, &[0x29; 32]).unwrap();
        let auth_i = st.answer(&alice, &resp).unwrap();
        let (_, auth_r, _) = resp_state.finish(&bob, &auth_i).unwrap();

        let flights = [
            HandshakePacketV4::Init {
                cookie: [0xc1; 8],
                init,
            },
            HandshakePacketV4::Resp(resp),
            HandshakePacketV4::InitiatorAuth(auth_i),
            HandshakePacketV4::ResponderAuth(auth_r),
        ];
        for flight in &flights {
            let valid = flight.encode();
            assert_eq!(HandshakePacketV4::decode(&valid).as_ref(), Some(flight));
            assert_eq!(
                NegotiatedHandshakePacket::decode(&valid),
                Some(NegotiatedHandshakePacket::V4(flight.clone()))
            );
            let inputs: Vec<Vec<u8>> = hostile_variants(&mut rng, &valid, 1_500)
                .chain(length_bombs(&valid))
                .collect();
            assert_never_panics(
                "HandshakePacketV4",
                inputs.clone(),
                HandshakePacketV4::decode,
            );
            assert_never_panics(
                "NegotiatedHandshakePacket",
                inputs,
                NegotiatedHandshakePacket::decode,
            );
        }
        // Retired V1 / uncookied tags never decode as V4 or NegotiatedHandshakePacket.
        for tag in P2pHandshakePacket::RETIRED_TAGS {
            assert!(NegotiatedHandshakePacket::decode(&[tag, 0, 1, 2, 3, 4]).is_none());
        }
    }

    #[test]
    fn da_c2_tg3_v4_downgrade_tamper_rejected() {
        use xcr_crypto::{AgilePeerIdentity, SignatureScheme};

        let net_id = net();
        let alice = AgilePeerIdentity::from_seed_with_scheme(
            [0xa9; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let bob = AgilePeerIdentity::from_seed_with_scheme(
            [0xb9; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let alice_addr = addr(40, 9501);
        let now = Instant::now();
        let mut inbound = InboundHandshakes::new(net_id);

        // Alice offers full `DEFAULT_V4_SUPPORTED_SUITES`.
        let (mut init_state, mut tampered_init) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net_id,
            KemSuiteId::X25519MlKem768,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x31; 32],
        )
        .unwrap();

        // MITM alters `supported_suites` bitmask on the wire before Bob receives Flight 1!
        let orig_suites = tampered_init.supported_suites;
        tampered_init.supported_suites = orig_suites | DEFAULT_V4_SUPPORTED_SUITES;
        if tampered_init.supported_suites == orig_suites {
            tampered_init.supported_suites ^= 1u16 << 15;
        }
        assert_ne!(tampered_init.supported_suites, orig_suites);
        let bob_resp = inbound
            .on_init_v4(&bob, alice_addr, &tampered_init, &[0x32; 32], now)
            .expect("responder accepts downgraded syntax");

        // Alice answers Bob's Flight 2 using her REAL (un-tampered) transcript, so Bob's
        // transcript diverges -> `on_auth_v4` MUST reject the downgrade tamper!
        let alice_auth = init_state.answer(&alice, &bob_resp).unwrap();
        assert!(
            inbound
                .on_auth_v4(&bob, alice_addr, &alice_auth, now)
                .is_none(),
            "V4 suite-bitmask downgrade tamper MUST fail transcript confirmation"
        );

        // Also test MITM tampering `chosen_suite` in Flight 2 (`Resp`) on the wire:
        let (mut init_state2, init2) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net_id,
            KemSuiteId::X25519MlKem768,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x33; 32],
        )
        .unwrap();
        let mut bob_resp2 = inbound
            .on_init_v4(&bob, addr(41, 9501), &init2, &[0x34; 32], now)
            .unwrap();
        bob_resp2.chosen_suite = SUITE_V4_MLKEM1024_HYBRID87;
        // Initiator rejects mismatched/unsupported suite OR responder rejects mismatched transcript.
        if let Some(auth2) = init_state2.answer(&alice, &bob_resp2) {
            assert!(
                inbound
                    .on_auth_v4(&bob, addr(41, 9501), &auth2, now)
                    .is_none(),
                "tampered Resp.chosen_suite MUST never complete V4 handshake"
            );
        }
    }

    #[test]
    fn da_c2_tg3_make_room_v4_flood_enforces_ip_subnet_and_global_caps() {
        use xcr_crypto::{AgilePeerIdentity, SignatureScheme};

        let net_id = net();
        let bob = AgilePeerIdentity::from_seed_with_scheme(
            [0xc0; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let honest = AgilePeerIdentity::from_seed_with_scheme(
            [0xc1; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let (_, init) = InitiatorHandshakeV4::start_with_entropy(
            &honest,
            &net_id,
            KemSuiteId::X25519MlKem768,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x11; 32],
        )
        .unwrap();
        let t0 = Instant::now();

        // 1. Per-IP cap (`MAX_INBOUND_HANDSHAKES_PER_IP = 8`) evicts oldest ports from same IP.
        let mut inbound = InboundHandshakes::new(net_id);
        for port in 0..20u16 {
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(44, 10, 1, 5)), 10_000 + port);
            let ts = t0 + Duration::from_millis(u64::from(port));
            assert!(
                inbound
                    .on_init_v4(&bob, src, &init, &[port as u8; 32], ts)
                    .is_some()
            );
            assert!(inbound.len_v4() <= MAX_INBOUND_HANDSHAKES_PER_IP);
        }
        assert_eq!(inbound.len_v4(), MAX_INBOUND_HANDSHAKES_PER_IP);
        assert!(!inbound.contains_v4(
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::new(44, 10, 1, 5)), 10_000),
            t0 + Duration::from_millis(20)
        ));

        // 2. Per-`/24` subnet cap (`MAX_INBOUND_HANDSHAKES_PER_SUBNET = 16`) spares honest peer
        //    in a distinct `/24`.
        let mut inbound = InboundHandshakes::new(net_id);
        let honest_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(44, 20, 200, 1)), 9501);
        assert!(
            inbound
                .on_init_v4(&bob, honest_addr, &init, &[0xaa; 32], t0)
                .is_some()
        );
        for host in 1..=(MAX_INBOUND_HANDSHAKES_PER_SUBNET as u8 + 16) {
            let attacker = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(44, 20, 100, host)), 9501);
            let ts = t0 + Duration::from_millis(u64::from(host));
            assert!(
                inbound
                    .on_init_v4(&bob, attacker, &init, &[host; 32], ts)
                    .is_some()
            );
        }
        let in_attacker_sub = inbound
            .pending_v4
            .keys()
            .filter(|a| subnet_bucket(&a.ip()) == SubnetBucket::V4Slash24([44, 20, 100]))
            .count();
        assert_eq!(in_attacker_sub, MAX_INBOUND_HANDSHAKES_PER_SUBNET);
        assert!(inbound.contains_v4(&honest_addr, t0 + Duration::from_millis(100)));

        // 3. Global cap (`MAX_INBOUND_HANDSHAKES = 1,024`) across distinct `/24`s never overflows.
        let mut inbound = InboundHandshakes::new(net_id);
        for i in 0..(MAX_INBOUND_HANDSHAKES as u32 + 64) {
            let src = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    45,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                    1,
                )),
                9501,
            );
            let ts = t0 + Duration::from_micros(u64::from(i));
            assert!(
                inbound
                    .on_init_v4(&bob, src, &init, &[i as u8; 32], ts)
                    .is_some()
            );
            assert!(inbound.len_v4() <= MAX_INBOUND_HANDSHAKES);
        }
        assert_eq!(inbound.len_v4(), MAX_INBOUND_HANDSHAKES);
    }

    #[test]
    fn da_c2_tg3_spoofed_auth_v4_flood_never_breaks_legitimate_completion() {
        use xcr_crypto::{AgilePeerIdentity, SignatureScheme};

        let net_id = net();
        let alice = AgilePeerIdentity::from_seed_with_scheme(
            [0xd5; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let bob = AgilePeerIdentity::from_seed_with_scheme(
            [0xd6; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let alice_addr = addr(45, 9501);
        let now = Instant::now();
        let mut inbound = InboundHandshakes::new(net_id);

        let (mut a_state, a_init) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net_id,
            KemSuiteId::X25519MlKem768,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x81; 32],
        )
        .unwrap();
        let a_resp = inbound
            .on_init_v4(&bob, alice_addr, &a_init, &[0x82; 32], now)
            .unwrap();
        let a_flight3 = a_state.answer(&alice, &a_resp).unwrap();

        // Interleave 20 undersized spoofs + 20 full-size wrong-tag/wrong-ct spoofs.
        for i in 0..20u8 {
            let short = HandshakeAuthV4 {
                ciphertext: vec![i; 128],
                tag: [i; 16],
            };
            assert!(inbound.on_auth_v4(&bob, alice_addr, &short, now).is_none());
            let mut full_bad = a_flight3.clone();
            full_bad.ciphertext[i as usize] ^= 0xff;
            assert!(
                inbound
                    .on_auth_v4(&bob, alice_addr, &full_bad, now)
                    .is_none()
            );
            assert!(inbound.contains_v4(&alice_addr, now));
        }

        // Legitimate Flight 3 still completes cleanly and derives matching AEAD session ciphers.
        let (mut bob_cipher, flight4, seen_alice) = inbound
            .on_auth_v4(&bob, alice_addr, &a_flight3, now)
            .expect("legitimate V4 Flight 3 must succeed after spoofed AuthV4 flood");
        assert_eq!(seen_alice.address(), alice.address());
        let (mut alice_cipher, seen_bob) = a_state.finish(&alice, &flight4).unwrap();
        assert_eq!(seen_bob.address(), bob.address());
        assert_eq!(
            bob_cipher
                .open(&alice_cipher.seal(b"legitimate-v4-complete"))
                .unwrap(),
            b"legitimate-v4-complete"
        );
    }
}
