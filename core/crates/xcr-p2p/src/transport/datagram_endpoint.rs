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

//! The UDP endpoint: socket, receive thread, peer table and the send and receive paths.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};
use std::{io, thread};

use crate::kademlia_table::{SubnetBucket, subnet_bucket};
use crate::transport::fragments::{
    FRAG_AUTH_MAGIC, FRAG_MAGIC, FragmentCookies, FragmentHeader, MAX_DATAGRAM_BYTES,
    REASSEMBLY_TIMEOUT, Reassembler, ReassemblyTier, canonical_peer_addr, fragment_message_id,
    send_packet_authenticated_with_id, send_packet_with_id, send_to_peer,
    verify_authenticated_fragment,
};
use crate::transport::retry_cookie::{
    PREAUTH_RETRY_COOKIE_CHALLENGE_SLACK, PREAUTH_RPC_RESPONSE_AMPLIFICATION, PreauthByteCount,
    PreauthSend, StatelessCookieGuard, decode_cookie_reply, decode_cookie_request,
    encode_cookie_reply, encode_cookie_request,
};
use crate::transport::session::PeerSession;
use crate::transport::xq02_header::{Xq02Header, write_quic_header};
use crate::transport::{
    COOKIE_ROTATION_WINDOW, HEADER_LEN, MAX_PREAUTH_COOKIES, MAX_TRACKED_PEERS, QUIC_UDP_MAGIC,
};
use crate::{ChannelTag, WireFrame};
use xcr_primitives::Hash32;
use xcr_wire_protocol::transport_frame::{
    FLAG_DATAGRAM_1RTT, compute_frag_mac, datagrams_on_wire, derive_xqf3_directional_keys,
    derive_xqf3_key, packet_channel, xq02_packet_len,
};

/// Computes the 64-bit keyed session authentication tag placed into `XQ02.connection_id` for
/// established peer session traffic (`C-C09`). Uses `count = 0` in `compute_frag_mac` so its
/// input domain is strictly disjoint from all valid `XQF3` fragments (`count >= 1`).
#[inline]
pub(crate) fn compute_session_xq02_cid(
    frag_key: &[u8; 32],
    packet_number: u64,
    frame_bytes: &[u8],
) -> u64 {
    let mac = compute_frag_mac(frag_key, packet_number, 0, 0, frame_bytes);
    u64::from_le_bytes(mac[..8].try_into().expect("8-byte MAC prefix"))
}

#[derive(Clone)]
struct PeerAeadRxAuth {
    session_id: [u8; 32],
    rx_key: [u8; 32],
}

impl Drop for PeerAeadRxAuth {
    fn drop(&mut self) {
        xcr_crypto::zeroize_bytes(&mut self.session_id);
        xcr_crypto::zeroize_bytes(&mut self.rx_key);
    }
}

#[derive(Clone)]
struct PeerReceiveAuth {
    priority: ReceivePriority,
    established: bool,
    frag_rx_key: Option<[u8; 32]>,
    prev_frag_rx_key: Option<([u8; 32], Instant)>,
    expected_connection_id: Option<u64>,
    aead_rx_auth: Option<PeerAeadRxAuth>,
}

impl Drop for PeerReceiveAuth {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.frag_rx_key {
            xcr_crypto::zeroize_bytes(key);
        }
        if let Some((ref mut key, _)) = self.prev_frag_rx_key {
            xcr_crypto::zeroize_bytes(key);
        }
    }
}

/// Verifies a single-datagram `XQ02` `P2pEncryptedMesh` ChaCha20-Poly1305 AEAD tag without
/// mutating session replay state (`C-C09`).
fn verify_xq02_aead_payload(datagram: &[u8], aead: &PeerAeadRxAuth) -> bool {
    let Some(pkt) = Xq02Header::decode(datagram) else {
        return false;
    };
    if pkt.frame.channel != ChannelTag::P2pEncryptedMesh {
        return false;
    }
    let payload = &pkt.frame.payload;
    if payload.len() < 24 || payload.len() > MAX_DATAGRAM_BYTES {
        return false;
    }
    let Ok(nonce_bytes) = <[u8; 8]>::try_from(&payload[0..8]) else {
        return false;
    };
    let nonce_u64 = u64::from_le_bytes(nonce_bytes);
    if nonce_u64 == 0 {
        return false;
    }
    let ct_end = payload.len() - 16;
    let Ok(tag) = <[u8; 16]>::try_from(&payload[ct_end..]) else {
        return false;
    };
    let mut nonce_12 = [0u8; 12];
    nonce_12[4..].copy_from_slice(&nonce_bytes);
    let mut scratch = xcr_secrets::ZeroizingBytes::from(&payload[8..ct_end]);
    xcr_crypto::chacha20poly1305::open_in_place(
        &aead.rx_key,
        &nonce_12,
        &aead.session_id,
        scratch.as_mut_slice(),
        &tag,
    )
}

/// Extracts the 8-byte return-routability cookie from a canonical V3 or V4 `P2pHandshake` `Init`
/// packet, if present (`DA-C2-03`).
fn extract_handshake_init_cookie(datagram: &[u8]) -> Option<[u8; 8]> {
    let pkt = Xq02Header::decode(datagram)?;
    if pkt.frame.channel != ChannelTag::P2pHandshake {
        return None;
    }
    match xcr_wire_protocol::p2p::NegotiatedHandshakePacket::decode(&pkt.frame.payload)? {
        xcr_wire_protocol::p2p::NegotiatedHandshakePacket::V3(
            xcr_wire_protocol::p2p::P2pHandshakePacket::Init { cookie, .. },
        )
        | xcr_wire_protocol::p2p::NegotiatedHandshakePacket::V4(
            xcr_wire_protocol::p2p::HandshakePacketV4::Init { cookie, .. },
        ) => Some(cookie),
        _ => None,
    }
}

/// Cryptographically authenticates an inbound UDP datagram before allowing promotion into
/// `ReceivePriority::Committee` or `ReceivePriority::Established` (`C-C09`).
///
/// Unauthenticated UDP packets (including source-IP-spoofed datagrams claiming a committee
/// validator's address) NEVER enter `ReceivePriority::Committee` or `ReceivePriority::Established`
/// and are routed strictly to `ReceivePriority::Unauthenticated`.
fn classify_inbound_datagram(
    datagram: &[u8],
    src: SocketAddr,
    peer_auth: &HashMap<SocketAddr, PeerReceiveAuth>,
    cookie_guard: &StatelessCookieGuard,
) -> ReceivePriority {
    let Some(auth) = peer_auth.get(&src) else {
        return ReceivePriority::Unauthenticated;
    };
    if auth.priority == ReceivePriority::Unauthenticated {
        return ReceivePriority::Unauthenticated;
    }

    // 1. Authenticated `XQF3` session fragments: require valid 16-byte MAC under `frag_rx_key`
    //    (or `prev_frag_rx_key` within the 5-second `SESSION_REKEY_GRACE_MS` overlap window, `MD-12`).
    if datagram.starts_with(&FRAG_AUTH_MAGIC) {
        if auth.established {
            if let Some(rx_key) = auth.frag_rx_key
                && verify_authenticated_fragment(datagram, &rx_key)
            {
                return auth.priority;
            }
            if let Some((prev_key, grace_until)) = auth.prev_frag_rx_key
                && Instant::now() < grace_until
                && verify_authenticated_fragment(datagram, &prev_key)
            {
                return auth.priority;
            }
        }
        return ReceivePriority::Unauthenticated;
    }

    // 2. Cookie-bearing `XQF2` fragments: require a valid stateless return-routability cookie.
    if datagram.starts_with(&FRAG_MAGIC) {
        if let Some(header) = FragmentHeader::parse(datagram)
            && cookie_guard.verify_cookie(src, &header.cookies.echo)
        {
            return auth.priority;
        }
        return ReceivePriority::Unauthenticated;
    }

    // 3. `XQR1` cookie replies: require our own echoed stateless cookie.
    if let Some((echo, _)) = decode_cookie_reply(datagram) {
        if cookie_guard.verify_cookie(src, &echo) {
            return auth.priority;
        }
        return ReceivePriority::Unauthenticated;
    }

    // 4. Single-datagram `XQ02` packets: require either (a) keyed session `connection_id` MAC
    //    under `frag_rx_key`, (b) ChaCha20-Poly1305 AEAD verification under `aead_rx_auth`, or
    //    (c) a valid stateless cookie inside `P2pHandshake` `Init`.
    if datagram.len() >= HEADER_LEN
        && datagram[0..4] == QUIC_UDP_MAGIC
        && datagram[4] == FLAG_DATAGRAM_1RTT
    {
        let Ok(cid_bytes) = <[u8; 8]>::try_from(&datagram[5..13]) else {
            return ReceivePriority::Unauthenticated;
        };
        let Ok(pkt_num_bytes) = <[u8; 8]>::try_from(&datagram[13..21]) else {
            return ReceivePriority::Unauthenticated;
        };
        let cid = u64::from_le_bytes(cid_bytes);
        let pkt_num = u64::from_le_bytes(pkt_num_bytes);
        let frame_bytes = &datagram[HEADER_LEN..];

        if auth.established {
            if let Some(rx_key) = auth.frag_rx_key {
                let expected_cid = compute_session_xq02_cid(&rx_key, pkt_num, frame_bytes);
                if xcr_crypto::ct_eq_slice(&cid_bytes, &expected_cid.to_le_bytes()) {
                    return auth.priority;
                }
            }
            if let Some((prev_key, grace_until)) = auth.prev_frag_rx_key
                && Instant::now() < grace_until
            {
                let expected_cid = compute_session_xq02_cid(&prev_key, pkt_num, frame_bytes);
                if xcr_crypto::ct_eq_slice(&cid_bytes, &expected_cid.to_le_bytes()) {
                    return auth.priority;
                }
            }
            if let Some(ref aead) = auth.aead_rx_auth
                && auth.expected_connection_id.is_none_or(|exp| exp == cid)
                && verify_xq02_aead_payload(datagram, aead)
            {
                return auth.priority;
            }
        }

        if packet_channel(datagram) == Some(ChannelTag::P2pHandshake)
            && let Some(cookie) = extract_handshake_init_cookie(datagram)
            && cookie_guard.verify_cookie(src, &cookie)
        {
            return auth.priority;
        }
    }

    ReceivePriority::Unauthenticated
}

/// UDP endpoint sending and receiving 1-RTT datagrams, fragmented when they don't fit one.
pub struct DatagramEndpoint {
    pub(super) socket: UdpSocket,
    local_addr: SocketAddr,
    connection_id: u64,
    pub(super) peers: HashMap<SocketAddr, PeerSession>,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    /// Per-peer outbound `XQF2` fragment message IDs (`10 F-02`), bounded to [`MAX_TRACKED_PEERS`]
    /// so broadcasting to >128 peers never wraps any peer's fragment ID sequence.
    per_peer_xqf2_ids: BTreeMap<SocketAddr, u64>,
    per_peer_xqf2_order: VecDeque<SocketAddr>,
    pub(crate) reassembler: Reassembler,
    pub(super) cookie_guard: Arc<StatelessCookieGuard>,
    /// Bytes received and sent per canonical IP until that IP finishes a handshake (`10 F-03`).
    /// Keyed by canonical [`IpAddr`] so UDP source-port spraying from one host cannot bypass
    /// amplification budgets or evict honest hosts.
    preauth_bytes: HashMap<IpAddr, PreauthBytes>,
    /// Non-loopback RPC callers that have proven return-routability by echoing a valid cookie
    /// within [`COOKIE_ROTATION_WINDOW`], keyed by canonical [`IpAddr`] outside `self.peers`
    /// (`H-2`, `M-1`, `10 F-03`).
    verified_rpc_cookies: HashMap<IpAddr, Instant>,
    /// Fixed-cap LRU cache (`<= MAX_PREAUTH_COOKIES = 2,048`) strictly isolated for OUTBOUND
    /// handshakes/dials initiated by this node (`[S3-07]`). Inbound SYN/cookie floods NEVER
    /// allocate into or evict entries from this cache.
    pub(super) outbound_preauth_cookies: PreauthCookieCache,
    /// Fixed-cap per-subnet-fair LRU cache (`<= MAX_PREAUTH_COOKIES = 2,048`, `<= 4` per `/24`
    /// IPv4 or `/56` IPv6) strictly isolated for INBOUND unauthenticated cookie exchanges
    /// (`[S3-07]`, `[S3-12]`).
    pub(super) inbound_preauth_cookies: PreauthCookieCache,
    /// Shared peer cryptographic authentication registry read by the background receive thread
    /// before promoting any inbound datagram into `Committee` or `Established` (`[S3-14]`, `C-C09`).
    peer_receive_auth: Arc<RwLock<HashMap<SocketAddr, PeerReceiveAuth>>>,
    /// Monotonic packet sequence counter for unauthenticated sends (avoids inserting into
    /// `self.peers` before authentication, `M-1`).
    next_unauth_seq: u64,
    /// The last fragmented packet sent to each peer that isn't authenticated yet, so that when
    /// the peer answers it with a cookie (`XQR1`) it goes out again at once, with the cookie.
    pub(super) retry_stash: VecDeque<StashedPacket>,
    receiver: Option<ReceiveThread>,
}

pub(crate) struct StashedPacket {
    pub(super) peer: SocketAddr,
    pub(super) packet: xcr_secrets::ZeroizingBytes,
    pub(super) sent: Instant,
}

struct PreauthBytes {
    count: PreauthByteCount,
    rpc_received: u64,
    rpc_sent: u64,
    touched: Instant,
}

#[derive(Clone, Copy, Debug)]
struct PreauthCookieEntry {
    send_cookie: Option<([u8; 8], Instant)>,
    cookie_requested: Option<Instant>,
    generation: u64,
}

/// Maximum inbound unauthenticated cookie cache entries admitted from any single non-loopback
/// canonical IP address across all UDP source ports (`10 F-03`).
pub const MAX_INBOUND_COOKIES_PER_IP: usize = 2;

/// Maximum inbound unauthenticated cookie cache entries admitted from any single non-loopback
/// `/24` IPv4 or `/56` IPv6 subnet (`[S3-07]`, `[S3-12]`).
pub const MAX_INBOUND_COOKIES_PER_SUBNET: usize = 4;

/// Maximum pre-authentication byte-accounting entries retained from any single non-loopback
/// `/24` IPv4 or `/56` IPv6 subnet (`10 F-03`).
const MAX_PREAUTH_BYTES_PER_SUBNET: usize = 16;

/// O(1) amortized fixed-capacity LRU cache for unauthenticated return-routability cookies, with
/// optional per-canonical-IP (`10 F-03`) and per-subnet (`/24` IPv4 / `/56` IPv6) fairness caps
/// for inbound traffic (`C-5`, `[S3-07]`).
pub(super) struct PreauthCookieCache {
    entries: HashMap<SocketAddr, PreauthCookieEntry>,
    order: VecDeque<(SocketAddr, u64)>,
    per_ip: HashMap<IpAddr, VecDeque<(SocketAddr, u64)>>,
    per_subnet: HashMap<SubnetBucket, VecDeque<(SocketAddr, u64)>>,
    per_ip_cap: Option<usize>,
    per_subnet_cap: Option<usize>,
    next_gen: u64,
    cap: usize,
}

impl PreauthCookieCache {
    fn new(cap: usize, per_ip_cap: Option<usize>, per_subnet_cap: Option<usize>) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            per_ip: HashMap::new(),
            per_subnet: HashMap::new(),
            per_ip_cap,
            per_subnet_cap,
            next_gen: 0,
            cap: cap.max(1),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn contains(&self, peer: &SocketAddr) -> bool {
        self.entries.contains_key(peer)
    }

    fn bump_gen(&mut self) -> u64 {
        self.next_gen = self.next_gen.wrapping_add(1);
        self.next_gen
    }

    fn remove_from_indices(&mut self, addr: SocketAddr) {
        let sb = subnet_bucket(&addr.ip());
        if sb != SubnetBucket::Loopback {
            if let Some(q) = self.per_ip.get_mut(&addr.ip()) {
                q.retain(|&(a, _)| a != addr);
                if q.is_empty() {
                    self.per_ip.remove(&addr.ip());
                }
            }
            if let Some(q) = self.per_subnet.get_mut(&sb) {
                q.retain(|&(a, _)| a != addr);
                if q.is_empty() {
                    self.per_subnet.remove(&sb);
                }
            }
        }
    }

    fn enforce_caps(&mut self, peer: SocketAddr) {
        if self.entries.contains_key(&peer) {
            return;
        }
        let sb = subnet_bucket(&peer.ip());
        if sb == SubnetBucket::Loopback {
            return;
        }
        if let Some(ip_cap) = self.per_ip_cap {
            let mut evicted = Vec::new();
            if let Some(q) = self.per_ip.get_mut(&peer.ip()) {
                q.retain(|&(a, seq)| self.entries.get(&a).is_some_and(|e| e.generation == seq));
                while q.len() >= ip_cap {
                    let Some((victim, seq)) = q.pop_front() else {
                        break;
                    };
                    if self
                        .entries
                        .get(&victim)
                        .is_some_and(|e| e.generation == seq)
                    {
                        self.entries.remove(&victim);
                        evicted.push(victim);
                    }
                }
                if q.is_empty() {
                    self.per_ip.remove(&peer.ip());
                }
            }
            for victim in evicted {
                self.remove_from_indices(victim);
            }
        }
        if let Some(sub_cap) = self.per_subnet_cap {
            let mut evicted = Vec::new();
            if let Some(q) = self.per_subnet.get_mut(&sb) {
                q.retain(|&(a, seq)| self.entries.get(&a).is_some_and(|e| e.generation == seq));
                while q.len() >= sub_cap {
                    let Some((victim, seq)) = q.pop_front() else {
                        break;
                    };
                    if self
                        .entries
                        .get(&victim)
                        .is_some_and(|e| e.generation == seq)
                    {
                        self.entries.remove(&victim);
                        evicted.push(victim);
                    }
                }
                if q.is_empty() {
                    self.per_subnet.remove(&sb);
                }
            }
            for victim in evicted {
                self.remove_from_indices(victim);
            }
        }
    }

    fn record_caps(&mut self, peer: SocketAddr, seq: u64) {
        let sb = subnet_bucket(&peer.ip());
        if sb == SubnetBucket::Loopback {
            return;
        }
        if self.per_ip_cap.is_some() {
            let q = self.per_ip.entry(peer.ip()).or_default();
            q.retain(|&(a, _)| a != peer);
            q.push_back((peer, seq));
        }
        if self.per_subnet_cap.is_some() {
            let q = self.per_subnet.entry(sb).or_default();
            q.retain(|&(a, _)| a != peer);
            q.push_back((peer, seq));
        }
    }

    fn evict_if_full(&mut self) {
        while self.entries.len() > self.cap {
            let Some((addr, seq)) = self.order.pop_front() else {
                if let Some(&k) = self.entries.keys().next() {
                    self.entries.remove(&k);
                    self.remove_from_indices(k);
                } else {
                    break;
                }
                continue;
            };
            if self.entries.get(&addr).is_some_and(|e| e.generation == seq) {
                self.entries.remove(&addr);
                self.remove_from_indices(addr);
            }
        }
        if self.order.len() > self.cap.saturating_mul(4) {
            self.order.retain(|&(addr, seq)| {
                self.entries.get(&addr).is_some_and(|e| e.generation == seq)
            });
        }
    }

    fn get(&self, peer: &SocketAddr) -> Option<&PreauthCookieEntry> {
        self.entries.get(peer)
    }

    fn remove(&mut self, peer: &SocketAddr) -> Option<PreauthCookieEntry> {
        let removed = self.entries.remove(peer);
        if removed.is_some() {
            self.remove_from_indices(*peer);
        }
        removed
    }

    fn mark_outbound_initiated(&mut self, peer: SocketAddr) {
        if self.entries.contains_key(&peer) {
            return;
        }
        let seq = self.bump_gen();
        self.entries.insert(
            peer,
            PreauthCookieEntry {
                send_cookie: None,
                cookie_requested: None,
                generation: seq,
            },
        );
        self.order.push_back((peer, seq));
        self.evict_if_full();
    }

    fn set_send_cookie(&mut self, peer: SocketAddr, cookie: [u8; 8], now: Instant) {
        self.enforce_caps(peer);
        let seq = self.bump_gen();
        if let Some(entry) = self.entries.get_mut(&peer) {
            entry.send_cookie = Some((cookie, now));
            entry.generation = seq;
        } else {
            self.entries.insert(
                peer,
                PreauthCookieEntry {
                    send_cookie: Some((cookie, now)),
                    cookie_requested: None,
                    generation: seq,
                },
            );
        }
        self.order.push_back((peer, seq));
        self.record_caps(peer, seq);
        self.evict_if_full();
    }

    fn mark_cookie_requested(&mut self, peer: SocketAddr, now: Instant) -> bool {
        if let Some(entry) = self.entries.get(&peer)
            && entry
                .cookie_requested
                .is_some_and(|t| now.saturating_duration_since(t) < COOKIE_REQUEST_INTERVAL)
        {
            return false;
        }
        self.enforce_caps(peer);
        let seq = self.bump_gen();
        if let Some(entry) = self.entries.get_mut(&peer) {
            entry.cookie_requested = Some(now);
            entry.generation = seq;
        } else {
            self.entries.insert(
                peer,
                PreauthCookieEntry {
                    send_cookie: None,
                    cookie_requested: Some(now),
                    generation: seq,
                },
            );
        }
        self.order.push_back((peer, seq));
        self.record_caps(peer, seq);
        self.evict_if_full();
        true
    }
}

/// Most fragmented packets kept for sending again with a cookie, and their total size.
pub(crate) const MAX_STASHED_PACKETS: usize = 64;
pub(crate) const MAX_STASHED_BYTES: usize = 4 * 1024 * 1024;
/// How often a node asks one peer for a cookie at most.
pub(crate) const COOKIE_REQUEST_INTERVAL: Duration = Duration::from_secs(1);

/// Dedicated receive queue capacity reserved exclusively for active BFT committee peers
/// (`[S3-14]`): volumetric unauthenticated or non-committee floods can never drop a committee frame.
pub const COMMITTEE_RECEIVE_QUEUE_DATAGRAMS: usize = 4_096;
/// Dedicated receive queue capacity for authenticated non-committee peer sessions (`[S3-14]`).
pub const ESTABLISHED_RECEIVE_QUEUE_DATAGRAMS: usize = 8_192;
/// Bounded receive queue capacity for unauthenticated handshakes / client RPCs (`[S3-14]`).
pub const UNAUTH_RECEIVE_QUEUE_DATAGRAMS: usize = 4_096;

/// Aggregate datagram capacity across all three priority receive tiers (`16,384` total).
pub const RECEIVE_QUEUE_DATAGRAMS: usize = COMMITTEE_RECEIVE_QUEUE_DATAGRAMS
    + ESTABLISHED_RECEIVE_QUEUE_DATAGRAMS
    + UNAUTH_RECEIVE_QUEUE_DATAGRAMS;

/// Strict 3-tier receive priority (`Committee > Established > Unauthenticated`, `[S3-14]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReceivePriority {
    Committee = 0,
    Established = 1,
    Unauthenticated = 2,
}

/// Telemetry snapshot of the 3-tier priority UDP receive queues (`[S3-14]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiveQueueStats {
    pub committee_queued: usize,
    pub established_queued: usize,
    pub unauthenticated_queued: usize,
    pub dropped_committee: u64,
    pub dropped_established: u64,
    pub dropped_unauthenticated: u64,
}

/// Maximum queued datagrams buffered for any single committee peer inside the `4,096`-slot
/// `Committee` receive queue (`C-C09`), preventing one misbehaving peer from filling the queue.
pub const MAX_COMMITTEE_QUEUED_PER_PEER: usize = 512;

/// Maximum Phase-1 `Committee` datagrams drained per [`DatagramEndpoint::drain_pending_packets`]
/// tick (`C-C09`), preventing a flood from livelocking the main node event loop.
pub const MAX_PHASE1_PACKETS_PER_TICK: usize = 256;

/// Maximum Phase-1 `Committee` datagrams drained from any single peer per tick (`C-C09`),
/// enforcing per-peer fairness across active committee peers.
pub const MAX_PHASE1_PER_PEER_PER_TICK: usize = 128;

struct PriorityQueueInner {
    committee: HashMap<SocketAddr, VecDeque<Vec<u8>>>,
    committee_rr: VecDeque<SocketAddr>,
    committee_total: usize,
    established: VecDeque<(Vec<u8>, SocketAddr)>,
    unauthenticated: VecDeque<(Vec<u8>, SocketAddr)>,
    closed: bool,
}

enum PriorityRecvError {
    Timeout,
    Disconnected,
}

pub(crate) struct PriorityReceiveQueue {
    inner: Mutex<PriorityQueueInner>,
    cvar: Condvar,
    queued_total: AtomicUsize,
    dropped_committee: AtomicU64,
    dropped_established: AtomicU64,
    dropped_unauthenticated: AtomicU64,
}

impl PriorityReceiveQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(PriorityQueueInner {
                committee: HashMap::new(),
                committee_rr: VecDeque::new(),
                committee_total: 0,
                established: VecDeque::new(),
                unauthenticated: VecDeque::new(),
                closed: false,
            }),
            cvar: Condvar::new(),
            queued_total: AtomicUsize::new(0),
            dropped_committee: AtomicU64::new(0),
            dropped_established: AtomicU64::new(0),
            dropped_unauthenticated: AtomicU64::new(0),
        }
    }

    pub(crate) fn push(
        &self,
        priority: ReceivePriority,
        datagram: Vec<u8>,
        src: SocketAddr,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return false;
        }
        let was_empty = guard.committee_total == 0
            && guard.established.is_empty()
            && guard.unauthenticated.is_empty();
        let pushed = match priority {
            ReceivePriority::Committee => {
                let peer_len = guard.committee.get(&src).map_or(0, VecDeque::len);
                if guard.committee_total < COMMITTEE_RECEIVE_QUEUE_DATAGRAMS
                    && peer_len < MAX_COMMITTEE_QUEUED_PER_PEER
                {
                    if !guard.committee.contains_key(&src) {
                        guard.committee_rr.push_back(src);
                    }
                    guard.committee.entry(src).or_default().push_back(datagram);
                    guard.committee_total += 1;
                    true
                } else {
                    self.dropped_committee.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
            ReceivePriority::Established => {
                if guard.established.len() < ESTABLISHED_RECEIVE_QUEUE_DATAGRAMS {
                    guard.established.push_back((datagram, src));
                    true
                } else {
                    self.dropped_established.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
            ReceivePriority::Unauthenticated => {
                if guard.unauthenticated.len() < UNAUTH_RECEIVE_QUEUE_DATAGRAMS {
                    guard.unauthenticated.push_back((datagram, src));
                    true
                } else {
                    self.dropped_unauthenticated.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
        };
        if pushed {
            self.queued_total.fetch_add(1, Ordering::Relaxed);
            if was_empty {
                self.cvar.notify_one();
            }
        }
        pushed
    }

    fn pop_committee_fair_locked(guard: &mut PriorityQueueInner) -> Option<(Vec<u8>, SocketAddr)> {
        while let Some(peer) = guard.committee_rr.pop_front() {
            if let Some(q) = guard.committee.get_mut(&peer)
                && let Some(datagram) = q.pop_front()
            {
                guard.committee_total = guard.committee_total.saturating_sub(1);
                if q.is_empty() {
                    guard.committee.remove(&peer);
                } else {
                    guard.committee_rr.push_back(peer);
                }
                return Some((datagram, peer));
            }
            guard.committee.remove(&peer);
        }
        None
    }

    fn pop_highest_locked(guard: &mut PriorityQueueInner) -> Option<(Vec<u8>, SocketAddr)> {
        Self::pop_committee_fair_locked(guard)
            .or_else(|| guard.established.pop_front())
            .or_else(|| guard.unauthenticated.pop_front())
    }

    fn try_pop_committee_fair(
        &self,
        per_peer_counts: &mut HashMap<SocketAddr, usize>,
        per_peer_cap: usize,
    ) -> Option<(Vec<u8>, SocketAddr)> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let peers_to_scan = guard.committee_rr.len();
        for _ in 0..peers_to_scan {
            let Some(peer) = guard.committee_rr.pop_front() else {
                break;
            };
            if guard.committee.get(&peer).is_none_or(VecDeque::is_empty) {
                guard.committee.remove(&peer);
                continue;
            }
            if per_peer_counts.get(&peer).copied().unwrap_or(0) >= per_peer_cap {
                guard.committee_rr.push_back(peer);
                continue;
            }
            let datagram = guard
                .committee
                .get_mut(&peer)
                .and_then(VecDeque::pop_front)?;
            guard.committee_total = guard.committee_total.saturating_sub(1);
            if guard.committee.get(&peer).is_none_or(VecDeque::is_empty) {
                guard.committee.remove(&peer);
            } else {
                guard.committee_rr.push_back(peer);
            }
            *per_peer_counts.entry(peer).or_insert(0) += 1;
            self.queued_total.fetch_sub(1, Ordering::Relaxed);
            return Some((datagram, peer));
        }
        None
    }

    fn try_pop_non_committee(&self) -> Option<(Vec<u8>, SocketAddr)> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let item = guard
            .established
            .pop_front()
            .or_else(|| guard.unauthenticated.pop_front());
        if item.is_some() {
            self.queued_total.fetch_sub(1, Ordering::Relaxed);
        }
        item
    }

    fn pop_timeout(&self, timeout: Duration) -> Result<(Vec<u8>, SocketAddr), PriorityRecvError> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(item) = Self::pop_highest_locked(&mut guard) {
                self.queued_total.fetch_sub(1, Ordering::Relaxed);
                return Ok(item);
            }
            if guard.closed {
                return Err(PriorityRecvError::Disconnected);
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(PriorityRecvError::Timeout);
            };
            let (next_guard, wait_res) = self
                .cvar
                .wait_timeout(guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if wait_res.timed_out() {
                if let Some(item) = Self::pop_highest_locked(&mut guard) {
                    self.queued_total.fetch_sub(1, Ordering::Relaxed);
                    return Ok(item);
                }
                return if guard.closed {
                    Err(PriorityRecvError::Disconnected)
                } else {
                    Err(PriorityRecvError::Timeout)
                };
            }
        }
    }

    fn close(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        self.cvar.notify_all();
    }

    fn stats(&self) -> ReceiveQueueStats {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ReceiveQueueStats {
            committee_queued: guard.committee_total,
            established_queued: guard.established.len(),
            unauthenticated_queued: guard.unauthenticated.len(),
            dropped_committee: self.dropped_committee.load(Ordering::Relaxed),
            dropped_established: self.dropped_established.load(Ordering::Relaxed),
            dropped_unauthenticated: self.dropped_unauthenticated.load(Ordering::Relaxed),
        }
    }
}

/// A thread that drains the socket into 3 strict priority queues (`Committee > Established >
/// Unauthenticated`) as fast as datagrams arrive (`[S3-14]`). See
/// [`DatagramEndpoint::spawn_receive_thread`].
pub(crate) struct ReceiveThread {
    pub(super) queue: Arc<PriorityReceiveQueue>,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) read_timeout: Duration,
    wake_socket: UdpSocket,
    wake_addr: SocketAddr,
}

impl Drop for ReceiveThread {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.queue.close();
        // Wake the blocking `recv_from` immediately without needing `SO_RCVTIMEO` (on Windows,
        // `SO_RCVTIMEO` causes `afd.sys` to cancel an in-flight `AFD_RECV_DATAGRAM` IRP and
        // silently drop datagrams arriving right on the timeout boundary).
        let _ = self.wake_socket.send_to(&[0u8], self.wake_addr);
    }
}

/// Binds a UDP socket. An IPv6 socket is made dual-stack first: Windows creates one that
/// refuses an IPv4-mapped address, and [`crate::transport::fragments::wire_peer_addr`] writes
/// an IPv4 peer that way so a node bound to `[::]` can reach it. The flag has to be cleared
/// before the bind.
fn bind_udp(bind_addr: SocketAddr) -> io::Result<UdpSocket> {
    xcr_net_socket::bind_dual_stack_udp(bind_addr)
}

impl DatagramEndpoint {
    /// Starts a thread that reads every datagram from the socket into a queue, which
    /// [`Self::recv_packet`] then reads from. Without it, a burst that arrives while the caller
    /// is busy overflows the operating system's socket buffer, and the lost packets cost a
    /// retransmission timeout each (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.1). The thread
    /// stops when the endpoint is dropped.
    pub fn spawn_receive_thread(&mut self) -> io::Result<()> {
        if self.receiver.is_some() {
            return Ok(());
        }
        let read_timeout = self
            .socket
            .read_timeout()?
            .unwrap_or(Duration::from_millis(4));
        let socket = self.socket.try_clone()?;
        let wake_socket = self.socket.try_clone()?;
        let wake_addr = match self.local_addr {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                v4.port(),
            ),
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                v6.port(),
            ),
            other => other,
        };
        // Clear `SO_RCVTIMEO` on both the parent and receive-thread socket handles so blocking
        // `recv_from` never cancels an in-flight `AFD_RECV_DATAGRAM` IRP on Windows (`afd.sys`
        // silently consumes packets that arrive on the timeout edge); `ReceiveThread::drop`
        // unblocks `recv_from` immediately via a 1-byte loopback wakeup datagram after setting
        // `stop = true`.
        self.socket.set_read_timeout(None)?;
        socket.set_read_timeout(None)?;
        let queue = Arc::new(PriorityReceiveQueue::new());
        let stop = Arc::new(AtomicBool::new(false));
        let (thread_queue, thread_stop, thread_auth, thread_cookies) = (
            Arc::clone(&queue),
            Arc::clone(&stop),
            Arc::clone(&self.peer_receive_auth),
            Arc::clone(&self.cookie_guard),
        );
        thread::Builder::new()
            .name("xcr-udp-recv".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; 65_535];
                while !thread_stop.load(Ordering::Acquire) {
                    match socket.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            if thread_stop.load(Ordering::Acquire) {
                                break;
                            }
                            // Drop oversized datagrams before copying onto any queue.
                            if len == 0 || len > MAX_DATAGRAM_BYTES {
                                continue;
                            }
                            let src = canonical_peer_addr(src);
                            let datagram = &buf[..len];
                            let priority = thread_auth
                                .read()
                                .ok()
                                .map(|map| {
                                    classify_inbound_datagram(datagram, src, &map, &thread_cookies)
                                })
                                .unwrap_or(ReceivePriority::Unauthenticated);
                            let _ = thread_queue.push(priority, datagram.to_vec(), src);
                        }
                        // Timeouts, and Windows reporting ICMP "port unreachable" as a reset.
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::ConnectionReset
                            ) => {}
                        Err(_) => thread::sleep(Duration::from_millis(1)),
                    }
                }
                thread_queue.close();
            })?;
        self.receiver = Some(ReceiveThread {
            queue,
            stop,
            read_timeout,
            wake_socket,
            wake_addr,
        });
        Ok(())
    }

    /// Snapshot of waiting and dropped datagram counts across the 3 priority receive queues
    /// (`Committee`, `Established`, `Unauthenticated`, `[S3-14]`).
    #[must_use]
    pub fn receive_queue_stats(&self) -> ReceiveQueueStats {
        self.receiver
            .as_ref()
            .map(|r| r.queue.stats())
            .unwrap_or_default()
    }

    /// Number of entries currently stored in the isolated outbound pre-auth cookie cache (`[S3-07]`).
    #[must_use]
    pub fn outbound_preauth_cookie_count(&self) -> usize {
        self.outbound_preauth_cookies.len()
    }

    /// Number of entries currently stored in the isolated inbound pre-auth cookie cache (`[S3-07]`).
    #[must_use]
    pub fn inbound_preauth_cookie_count(&self) -> usize {
        self.inbound_preauth_cookies.len()
    }

    /// Datagrams waiting on the receive thread's queues, or 0 when that thread is not running.
    #[cfg(test)]
    pub(crate) fn receive_queue_len(&self) -> usize {
        self.receiver
            .as_ref()
            .map(|r| r.queue.queued_total.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Drains queued `Committee` datagrams first with strict per-tick ([`MAX_PHASE1_PACKETS_PER_TICK`])
    /// and per-peer ([`MAX_PHASE1_PER_PEER_PER_TICK`]) fairness caps (`C-C09`), followed by up to
    /// `max_non_committee` `Established`/`Unauthenticated` datagrams (`[S3-14]`).
    pub fn drain_pending_packets(
        &mut self,
        max_non_committee: usize,
    ) -> Vec<(SocketAddr, Xq02Header)> {
        let mut out = Vec::new();
        let Some(queue) = self.receiver.as_ref().map(|r| Arc::clone(&r.queue)) else {
            return out;
        };
        // Phase 1 (`C-C09`): Drain waiting Committee datagrams with strict per-tick and per-peer
        // round-robin fairness caps so a flood from a spoofed or misbehaving peer can NEVER
        // livelock the main event loop or starve honest committee peers.
        let mut phase1_processed = 0usize;
        let mut phase1_per_peer: HashMap<SocketAddr, usize> = HashMap::new();
        while phase1_processed < MAX_PHASE1_PACKETS_PER_TICK {
            let Some((datagram, src)) =
                queue.try_pop_committee_fair(&mut phase1_per_peer, MAX_PHASE1_PER_PEER_PER_TICK)
            else {
                break;
            };
            phase1_processed += 1;
            let now = Instant::now();
            if let Some(pkt) = self.on_datagram(src, &datagram, now) {
                if let Some(session) = self.peers.get_mut(&src) {
                    session.last_active = now;
                }
                out.push((src, pkt));
            }
        }
        // Phase 2: Drain up to `max_non_committee` remaining `Established > Unauthenticated`
        // datagrams so non-committee peers always make bounded forward progress.
        let mut processed = 0usize;
        while processed < max_non_committee {
            let Some((datagram, src)) = queue.try_pop_non_committee() else {
                break;
            };
            processed += 1;
            let now = Instant::now();
            if let Some(pkt) = self.on_datagram(src, &datagram, now) {
                if let Some(session) = self.peers.get_mut(&src) {
                    session.last_active = now;
                }
                out.push((src, pkt));
            }
        }
        out
    }

    /// Binds to `bind_addr` (e.g. `127.0.0.1:9400` or `0.0.0.0:9400`) with `read_timeout`.
    pub fn bind(
        bind_addr: SocketAddr,
        connection_id: u64,
        read_timeout: Duration,
    ) -> io::Result<Self> {
        let socket = bind_udp(bind_addr)?;
        socket.set_read_timeout(Some(read_timeout))?;
        let local_addr = socket.local_addr()?;
        let rx_buf = vec![0u8; 65_535];
        Ok(Self {
            socket,
            local_addr,
            connection_id,
            peers: HashMap::new(),
            tx_buf: Vec::with_capacity(1_500),
            rx_buf,
            per_peer_xqf2_ids: BTreeMap::new(),
            per_peer_xqf2_order: VecDeque::new(),
            reassembler: Reassembler::default(),
            cookie_guard: Arc::new(StatelessCookieGuard::new()),
            preauth_bytes: HashMap::new(),
            verified_rpc_cookies: HashMap::new(),
            outbound_preauth_cookies: PreauthCookieCache::new(MAX_PREAUTH_COOKIES, None, None),
            inbound_preauth_cookies: PreauthCookieCache::new(
                MAX_PREAUTH_COOKIES,
                Some(MAX_INBOUND_COOKIES_PER_IP),
                Some(MAX_INBOUND_COOKIES_PER_SUBNET),
            ),
            peer_receive_auth: Arc::new(RwLock::new(HashMap::new())),
            next_unauth_seq: 0,
            retry_stash: VecDeque::new(),
            receiver: None,
        })
    }

    /// Allocates the next per-peer outbound `XQF2` fragment `message_id` (`10 F-02`), bounding the
    /// tracking map to [`MAX_TRACKED_PEERS`].
    fn alloc_xqf2_msg_id(&mut self, peer: SocketAddr) -> u64 {
        let peer = canonical_peer_addr(peer);
        if let Some(id) = self.per_peer_xqf2_ids.get_mut(&peer) {
            let current = *id;
            *id = current.wrapping_add(1);
            return current;
        }
        while self.per_peer_xqf2_ids.len() >= MAX_TRACKED_PEERS {
            let Some(oldest) = self.per_peer_xqf2_order.pop_front() else {
                if let Some(&first) = self.per_peer_xqf2_ids.keys().next() {
                    self.per_peer_xqf2_ids.remove(&first);
                } else {
                    break;
                }
                continue;
            };
            self.per_peer_xqf2_ids.remove(&oldest);
        }
        let mut seed_bytes = [0u8; 8];
        xcr_crypto::os_random_fill(&mut seed_bytes);
        let initial = u64::from_le_bytes(seed_bytes);
        self.per_peer_xqf2_ids.insert(peer, initial.wrapping_add(1));
        self.per_peer_xqf2_order.push_back(peer);
        initial
    }

    /// Updates the underlying UDP socket read timeout (used by RPC clients enforcing exact caller
    /// deadlines without spawning a receive thread, `10 F-06`). When the receive thread is active,
    /// updates ONLY the priority-queue wait duration without setting `SO_RCVTIMEO` on the shared
    /// OS socket (preventing Windows `afd.sys` timeout-edge datagram drops).
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        if let Some(ref mut r) = self.receiver {
            if let Some(t) = timeout {
                r.read_timeout = t;
            }
            return Ok(());
        }
        self.socket.set_read_timeout(timeout)
    }

    /// Non-blocking drain of up to `max_packets` stale datagrams buffered in the OS socket receive
    /// queue before issuing a fresh RPC request on a persistent channel (`10 F-06`).
    pub(crate) fn drain_stale_nonblocking(&mut self, max_packets: usize) {
        if self.receiver.is_some() || max_packets == 0 {
            return;
        }
        if self.socket.set_nonblocking(true).is_err() {
            return;
        }
        let mut buf = std::mem::take(&mut self.rx_buf);
        for _ in 0..max_packets {
            match self.socket.recv_from(&mut buf) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(_) => break,
            }
        }
        self.rx_buf = buf;
        let _ = self.socket.set_nonblocking(false);
    }

    /// Binds an ephemeral local UDP port (`127.0.0.1:0`) with `read_timeout`.
    pub fn bind_loopback(connection_id: u64, read_timeout: Duration) -> io::Result<Self> {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        Self::bind(addr, connection_id, read_timeout)
    }

    #[inline]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns `true` iff this endpoint's local UDP socket is bound strictly to a loopback
    /// address (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback) rather than a wildcard (`0.0.0.0` /
    /// `::`) or external interface (`C-5`).
    #[inline]
    pub fn is_local_loopback_only(&self) -> bool {
        xcr_net_socket::is_loopback_addr(self.local_addr)
    }

    /// Returns `true` iff BOTH this endpoint's local socket is bound strictly to loopback AND
    /// `src` is a loopback address (`C-5`). Never returns `true` when bound to `0.0.0.0` or `::`,
    /// where a remote attacker could spoof a loopback source IP.
    #[inline]
    pub fn admin_received_on_loopback(&self, src: SocketAddr) -> bool {
        xcr_net_socket::received_strictly_on_loopback(self.local_addr, canonical_peer_addr(src))
    }

    #[inline]
    pub fn cookie_guard(&self) -> &StatelessCookieGuard {
        &self.cookie_guard
    }

    /// Computes a stateless 8-byte return-routability cookie for `src`.
    #[inline]
    pub fn cookie_for(&self, src: SocketAddr) -> [u8; 8] {
        self.cookie_guard.cookie_for(src)
    }

    /// Verifies a stateless 8-byte return-routability cookie for `src` across current + previous 60s windows.
    #[inline]
    pub fn verify_cookie(&self, src: SocketAddr, cookie: &[u8; 8]) -> bool {
        self.cookie_guard.verify_cookie(src, cookie)
    }

    /// Records that `peer`'s canonical IP proved return-routability by echoing a valid RPC cookie
    /// (`H-2`, `10 F-03`), lifting the pre-auth amplification cap for `ClientRpcResponse` during
    /// the cookie window without inserting an unauthenticated entry into `self.peers`.
    pub fn note_rpc_cookie_verified(&mut self, peer: SocketAddr) {
        let ip = canonical_peer_addr(peer).ip();
        let now = Instant::now();
        if !self.verified_rpc_cookies.contains_key(&ip)
            && self.verified_rpc_cookies.len() >= MAX_TRACKED_PEERS
        {
            self.verified_rpc_cookies
                .retain(|_, at| now.saturating_duration_since(*at) < COOKIE_ROTATION_WINDOW * 2);
            if self.verified_rpc_cookies.len() >= MAX_TRACKED_PEERS
                && let Some(oldest) = self
                    .verified_rpc_cookies
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(a, _)| *a)
            {
                self.verified_rpc_cookies.remove(&oldest);
            }
        }
        self.verified_rpc_cookies.insert(ip, now);
    }

    fn is_rpc_cookie_verified(&self, peer: &SocketAddr) -> bool {
        let ip = canonical_peer_addr(*peer).ip();
        self.verified_rpc_cookies
            .get(&ip)
            .is_some_and(|at| at.elapsed() < COOKIE_ROTATION_WINDOW * 2)
    }

    /// The cookie `peer` handed this endpoint, while it is certainly still valid there (it was
    /// received within one [`COOKIE_ROTATION_WINDOW`]); `None` means ask for one
    /// ([`Self::request_cookie`]). A handshake initiator echoes it in flight 1.
    pub fn peer_cookie(&self, peer: &SocketAddr) -> Option<[u8; 8]> {
        let peer = canonical_peer_addr(*peer);
        let (cookie, at) = self
            .peers
            .get(&peer)
            .and_then(|s| s.send_cookie)
            .or_else(|| {
                self.outbound_preauth_cookies
                    .get(&peer)
                    .and_then(|e| e.send_cookie)
            })
            .or_else(|| {
                self.inbound_preauth_cookies
                    .get(&peer)
                    .and_then(|e| e.send_cookie)
            })?;
        (at.elapsed() < COOKIE_ROTATION_WINDOW).then_some(cookie)
    }

    /// Asks `peer` for a return-routability cookie with one full-size datagram (`XQC1`), at
    /// most once per `COOKIE_REQUEST_INTERVAL` (`1s`). The answer is taken in by
    /// [`Self::recv_packet`] and is then readable with [`Self::peer_cookie`]. Returns whether
    /// a request went out.
    ///
    /// Outbound dials are tracked strictly in `self.outbound_preauth_cookies` (isolated from
    /// inbound floods and outside `self.peers`, `[S3-07]`).
    pub fn request_cookie(&mut self, peer: SocketAddr) -> io::Result<bool> {
        let peer = canonical_peer_addr(peer);
        if !Self::is_unicast_peer(&peer) {
            return Ok(false);
        }
        let now = Instant::now();
        if let Some(session) = self.peers.get_mut(&peer) {
            if session
                .cookie_requested
                .is_some_and(|t| now.saturating_duration_since(t) < COOKIE_REQUEST_INTERVAL)
            {
                return Ok(false);
            }
            session.cookie_requested = Some(now);
            session.last_active = now;
        } else if !self
            .outbound_preauth_cookies
            .mark_cookie_requested(peer, now)
        {
            return Ok(false);
        }
        let request = encode_cookie_request(self.cookie_guard.cookie_for(peer));
        send_to_peer(&self.socket, self.local_addr.is_ipv6(), &request, peer)?;
        Ok(true)
    }

    /// Records the cookie `peer` handed us. Only called once the cookie came with proof that
    /// it answers something we sent (our own cookie echoed back).
    ///
    /// Partitioned strictly (`[S3-07]`): updates `self.peers` if established, else updates
    /// `self.outbound_preauth_cookies` ONLY when this node initiated an outbound dial to `peer`;
    /// all other inbound cookie replies/fragments go exclusively into `self.inbound_preauth_cookies`
    /// with per-subnet fairness so an inbound SYN/cookie flood can NEVER evict outbound cookies.
    fn store_send_cookie(&mut self, peer: SocketAddr, cookie: [u8; 8], now: Instant) {
        if !Self::is_unicast_peer(&peer) {
            return;
        }
        if let Some(session) = self.peers.get_mut(&peer) {
            session.send_cookie = Some((cookie, now));
        } else if self.outbound_preauth_cookies.contains(&peer) {
            self.outbound_preauth_cookies
                .set_send_cookie(peer, cookie, now);
        } else {
            self.inbound_preauth_cookies
                .set_send_cookie(peer, cookie, now);
        }
    }

    fn stored_send_cookie(&self, peer: &SocketAddr) -> Option<[u8; 8]> {
        self.peers
            .get(peer)
            .and_then(|s| s.send_cookie)
            .or_else(|| {
                self.outbound_preauth_cookies
                    .get(peer)
                    .and_then(|e| e.send_cookie)
            })
            .or_else(|| {
                self.inbound_preauth_cookies
                    .get(peer)
                    .and_then(|e| e.send_cookie)
            })
            .map(|(c, _)| c)
    }

    fn fragment_cookies(&self, peer: SocketAddr) -> FragmentCookies {
        FragmentCookies {
            echo: self.stored_send_cookie(&peer).unwrap_or([0u8; 8]),
            ret: self.cookie_guard.cookie_for(peer),
        }
    }

    /// Keeps `packet` to send again once `peer` hands us a cookie: the latest one per peer,
    /// within [`MAX_STASHED_PACKETS`] and [`MAX_STASHED_BYTES`], the oldest going first.
    fn stash_for_retry(&mut self, peer: SocketAddr, packet: &[u8], now: Instant) {
        self.retry_stash.retain(|p| {
            p.peer != peer && now.saturating_duration_since(p.sent) < REASSEMBLY_TIMEOUT
        });
        let mut bytes: usize = self.retry_stash.iter().map(|p| p.packet.len()).sum();
        while !self.retry_stash.is_empty()
            && (self.retry_stash.len() >= MAX_STASHED_PACKETS
                || bytes + packet.len() > MAX_STASHED_BYTES)
        {
            if let Some(old) = self.retry_stash.pop_front() {
                bytes -= old.packet.len();
            }
        }
        if packet.len() <= MAX_STASHED_BYTES {
            self.retry_stash.push_back(StashedPacket {
                peer,
                packet: xcr_secrets::ZeroizingBytes::from(packet),
                sent: now,
            });
            if !self.peers.contains_key(&peer) && Self::is_unicast_peer(&peer) {
                self.outbound_preauth_cookies.mark_outbound_initiated(peer);
            }
        }
    }

    /// Lets this endpoint send to a broadcast address, for finding nodes on the local network.
    pub fn set_broadcast(&self, on: bool) -> io::Result<()> {
        self.socket.set_broadcast(on)
    }

    fn sync_peer_priority(&self, peer: SocketAddr) {
        let auth = self.peers.get(&peer).and_then(|s| {
            let priority = if s.committee {
                ReceivePriority::Committee
            } else if s.established {
                ReceivePriority::Established
            } else {
                return None;
            };
            Some(PeerReceiveAuth {
                priority,
                established: s.established,
                frag_rx_key: s.frag_rx_key,
                prev_frag_rx_key: s.prev_frag_rx_key,
                expected_connection_id: s.expected_connection_id,
                aead_rx_auth: s
                    .aead_rx_auth
                    .map(|(session_id, rx_key)| PeerAeadRxAuth { session_id, rx_key }),
            })
        });
        if let Ok(mut map) = self.peer_receive_auth.write() {
            if let Some(entry) = auth {
                map.insert(peer, entry);
            } else {
                map.remove(&peer);
            }
        }
    }

    /// Registers explicit ChaCha20-Poly1305 AEAD receive verification keys `(session_id, rx_key)`
    /// (and optional `expected_connection_id`) for `peer` so the background UDP receive thread
    /// cryptographically verifies single-datagram `XQ02` `P2pEncryptedMesh` packets before
    /// promoting them into `Committee` / `Established` priority queues (`C-C09`).
    pub fn set_peer_session_aead(
        &mut self,
        peer: SocketAddr,
        session_id: Hash32,
        rx_key: [u8; 32],
        expected_connection_id: Option<u64>,
    ) {
        let peer = canonical_peer_addr(peer);
        let now = Instant::now();
        if Self::is_unicast_peer(&peer) && self.ensure_peer_capacity(peer) {
            let session = self
                .peers
                .entry(peer)
                .or_insert_with(|| PeerSession::new(now));
            session.established = true;
            session.last_active = now;
            session.expected_connection_id = expected_connection_id;
            session.aead_rx_auth = Some((session_id.0, rx_key));
        } else if let Some(session) = self.peers.get_mut(&peer) {
            session.established = true;
            session.last_active = now;
            session.expected_connection_id = expected_connection_id;
            session.aead_rx_auth = Some((session_id.0, rx_key));
        }
        if self.is_known_peer(&peer) {
            self.preauth_bytes.remove(&peer.ip());
        }
        self.sync_peer_priority(peer);
    }

    /// Marks `peer` as cryptographically authenticated once a Noise P2P handshake completes,
    /// protecting its session and fragment reassembly pool from unauthenticated peer eviction.
    pub fn mark_peer_authenticated(&mut self, peer: SocketAddr) {
        let peer = canonical_peer_addr(peer);
        let now = Instant::now();
        let migrated = self
            .outbound_preauth_cookies
            .remove(&peer)
            .or_else(|| self.inbound_preauth_cookies.remove(&peer));
        if Self::is_unicast_peer(&peer) && self.ensure_peer_capacity(peer) {
            let session = self
                .peers
                .entry(peer)
                .or_insert_with(|| PeerSession::new(now));
            session.established = true;
            session.last_active = now;
            if let Some(entry) = migrated {
                if session.send_cookie.is_none() {
                    session.send_cookie = entry.send_cookie;
                }
                if session.cookie_requested.is_none() {
                    session.cookie_requested = entry.cookie_requested;
                }
            }
        } else if let Some(session) = self.peers.get_mut(&peer) {
            session.established = true;
            session.last_active = now;
            if let Some(entry) = migrated {
                if session.send_cookie.is_none() {
                    session.send_cookie = entry.send_cookie;
                }
                if session.cookie_requested.is_none() {
                    session.cookie_requested = entry.cookie_requested;
                }
            }
        }
        if self.is_known_peer(&peer) {
            self.preauth_bytes.remove(&peer.ip());
        }
        self.sync_peer_priority(peer);
        self.retry_stash.retain(|p| p.peer != peer);
    }

    /// Binds a secret 256-bit `SessionCipher` secret (`session_id`) to `peer` with directional
    /// `XQF3` fragment MAC keys (`i2r` / `r2i`) and a fresh sliding `message_id` replay window
    /// (`NODE-04`, `M-1`), defeating both off-path spoofing and on-path fragment reflection/replay.
    ///
    /// When updating keys for an already-established session (rekey), retains the prior
    /// `prev_frag_rx_key` + `prev_frag_replay` for `SESSION_REKEY_GRACE_MS` (`5,000 ms`, `MD-12`)
    /// so in-flight `XQF3` datagrams from the prior key epoch continue to authenticate & reassemble.
    pub fn set_peer_session_keys(
        &mut self,
        peer: SocketAddr,
        session_secret: [u8; 32],
        is_initiator: bool,
    ) {
        self.set_peer_session_keys_at(peer, session_secret, is_initiator, Instant::now());
    }

    /// Deterministic-clock companion to [`Self::set_peer_session_keys`] (`MD-12`).
    pub fn set_peer_session_keys_at(
        &mut self,
        peer: SocketAddr,
        session_secret: [u8; 32],
        is_initiator: bool,
        now: Instant,
    ) {
        let (tx_key, rx_key) = derive_xqf3_directional_keys(&session_secret, is_initiator);
        self.install_peer_frag_keys_at(peer, tx_key, rx_key, now);
    }

    /// Binds a secret 256-bit `SessionCipher` secret (`session_id`) to `peer` so all multi-datagram
    /// P2P payloads use per-fragment authenticated `XQF3` MACs verified before `Reassembler`
    /// insertion (`NODE-04`), defeating blind off-path IP-spoofed fragment eviction attacks.
    ///
    /// Prefer [`Self::set_peer_session_keys`] when the initiator/responder direction is known.
    pub fn set_peer_session_key(&mut self, peer: SocketAddr, session_secret: [u8; 32]) {
        let frag_key = derive_xqf3_key(&session_secret);
        self.install_peer_frag_keys_at(peer, frag_key, frag_key, Instant::now());
    }

    fn apply_peer_frag_keys(
        session: &mut PeerSession,
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        now: Instant,
        migrated: Option<PreauthCookieEntry>,
    ) -> bool {
        let is_rekey = session.established
            && session
                .frag_rx_key
                .is_some_and(|old_rx| !xcr_crypto::ct_eq_slice(&old_rx, &rx_key));
        if is_rekey {
            let old_rx = session.frag_rx_key.take();
            let old_epoch = session.frag_key_epoch;
            let old_replay = std::mem::take(&mut session.frag_replay);
            session.clear_prev_frag_key();
            if let Some(prev_rx) = old_rx {
                let grace_until = now + Duration::from_millis(super::SESSION_REKEY_GRACE_MS);
                session.prev_frag_rx_key = Some((prev_rx, grace_until));
                session.prev_frag_key_epoch = Some(old_epoch);
                session.prev_frag_replay = Some(old_replay);
            }
        } else {
            session.clear_prev_frag_key();
            if let Some(ref mut old_rx) = session.frag_rx_key {
                xcr_crypto::zeroize_bytes(old_rx);
            }
            session.frag_replay = Default::default();
        }
        if let Some(ref mut old_tx) = session.frag_tx_key {
            xcr_crypto::zeroize_bytes(old_tx);
        }
        session.established = true;
        session.reset_guard(now);
        session.frag_key_epoch = session.frag_key_epoch.wrapping_add(1).max(1);
        session.frag_tx_key = Some(tx_key);
        session.frag_rx_key = Some(rx_key);
        if let Some(entry) = migrated {
            if session.send_cookie.is_none() {
                session.send_cookie = entry.send_cookie;
            }
            if session.cookie_requested.is_none() {
                session.cookie_requested = entry.cookie_requested;
            }
        }
        is_rekey
    }

    fn install_peer_frag_keys_at(
        &mut self,
        peer: SocketAddr,
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        now: Instant,
    ) {
        let peer = canonical_peer_addr(peer);
        let migrated = self
            .outbound_preauth_cookies
            .remove(&peer)
            .or_else(|| self.inbound_preauth_cookies.remove(&peer));
        let is_rekey = if Self::is_unicast_peer(&peer) && self.ensure_peer_capacity(peer) {
            let session = self
                .peers
                .entry(peer)
                .or_insert_with(|| PeerSession::new(now));
            Self::apply_peer_frag_keys(session, tx_key, rx_key, now, migrated)
        } else if let Some(session) = self.peers.get_mut(&peer) {
            Self::apply_peer_frag_keys(session, tx_key, rx_key, now, migrated)
        } else {
            false
        };
        if !is_rekey {
            // Fresh session establishment (not a live overlap rekey): drop any stale fragments.
            self.reassembler.remove_peer(peer);
        }
        if self.is_known_peer(&peer) {
            self.preauth_bytes.remove(&peer.ip());
        }
        self.sync_peer_priority(peer);
        self.retry_stash.retain(|p| p.peer != peer);
    }

    /// Clears `peer`'s authenticated session state and zeroizes its fragment keys when disconnected.
    pub fn clear_peer_session(&mut self, peer: &SocketAddr) {
        let peer = canonical_peer_addr(*peer);
        if let Some(session) = self.peers.get_mut(&peer) {
            session.established = false;
            session.committee = false;
            if let Some(ref mut key) = session.frag_tx_key {
                xcr_crypto::zeroize_bytes(key);
            }
            if let Some(ref mut key) = session.frag_rx_key {
                xcr_crypto::zeroize_bytes(key);
            }
            session.clear_prev_frag_key();
            if let Some((ref mut sid, ref mut rx_key)) = session.aead_rx_auth {
                xcr_crypto::zeroize_bytes(sid);
                xcr_crypto::zeroize_bytes(rx_key);
            }
            session.frag_tx_key = None;
            session.frag_rx_key = None;
            session.expected_connection_id = None;
            session.aead_rx_auth = None;
            session.frag_replay = Default::default();
            session.reset_guard(Instant::now());
        }
        self.sync_peer_priority(peer);
        self.reassembler.remove_peer(peer);
    }

    /// Marks or unmarks `peer` as an active BFT consensus committee member (`[S3-07]`, `[S3-14]`),
    /// granting dedicated `Committee` priority UDP receive queue slots, isolated `16 MiB`
    /// reassembly memory, and eviction immunity while active.
    pub fn set_peer_committee(&mut self, peer: SocketAddr, is_committee: bool) -> bool {
        let peer = canonical_peer_addr(peer);
        if !is_committee {
            if let Some(session) = self.peers.get_mut(&peer) {
                session.committee = false;
            }
            self.sync_peer_priority(peer);
            return false;
        }
        if !Self::is_unicast_peer(&peer) || !self.ensure_peer_capacity(peer) {
            return false;
        }
        let session = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerSession::new(Instant::now()));
        session.committee = true;
        self.sync_peer_priority(peer);
        true
    }

    /// Atomically replaces the active BFT consensus committee peer set on epoch rotation
    /// (`[S3-07]`, `[S3-14]`).
    pub fn set_committee_peers(&mut self, peers: impl IntoIterator<Item = SocketAddr>) {
        let next: HashSet<SocketAddr> = peers
            .into_iter()
            .map(canonical_peer_addr)
            .filter(Self::is_unicast_peer)
            .collect();
        let existing_keys: Vec<SocketAddr> = self.peers.keys().copied().collect();
        for addr in existing_keys {
            let should_be_committee = next.contains(&addr);
            if let Some(session) = self.peers.get_mut(&addr)
                && session.committee != should_be_committee
            {
                session.committee = should_be_committee;
                self.sync_peer_priority(addr);
            }
        }
        for addr in next {
            if !self.peers.get(&addr).is_some_and(|s| s.committee) {
                let _ = self.set_peer_committee(addr, true);
            }
        }
    }

    /// Returns `true` iff `peer` is currently marked as an active consensus committee member.
    #[inline]
    #[must_use]
    pub fn is_committee_peer(&self, peer: &SocketAddr) -> bool {
        let peer = canonical_peer_addr(*peer);
        self.peers.get(&peer).is_some_and(|s| s.committee)
    }

    /// Protects `peer` from eviction when the peer table is full, or lifts that protection.
    /// A node protects the few long-standing outbound peers it keeps as anchors, so a flood of
    /// new peers, authenticated or not, cannot push them out. Protecting a peer not yet in the
    /// table adds it if there is room. Returns whether `peer` is now protected.
    pub fn set_peer_protected(&mut self, peer: SocketAddr, protected: bool) -> bool {
        let peer = canonical_peer_addr(peer);
        if !protected {
            if let Some(session) = self.peers.get_mut(&peer) {
                session.protected = false;
            }
            return false;
        }
        if !Self::is_unicast_peer(&peer) || !self.ensure_peer_capacity(peer) {
            return false;
        }
        self.peers
            .entry(peer)
            .or_insert_with(|| PeerSession::new(Instant::now()))
            .protected = true;
        true
    }

    pub(super) fn is_known_peer(&self, src: &SocketAddr) -> bool {
        self.peers.get(src).is_some_and(|s| s.established)
    }

    /// Ensures `peer` can be inserted into `self.peers` without exceeding [`MAX_TRACKED_PEERS`],
    /// evicting the oldest idle session: an unauthenticated one first. A protected peer is never
    /// evicted.
    pub(super) fn ensure_peer_capacity(&mut self, peer: SocketAddr) -> bool {
        if self.peers.contains_key(&peer) || self.peers.len() < MAX_TRACKED_PEERS {
            return true;
        }
        let oldest = |peers: &HashMap<SocketAddr, PeerSession>, any_established: bool| {
            peers
                .iter()
                .filter(|(_, s)| {
                    !s.protected && !s.committee && (any_established || !s.established)
                })
                .min_by_key(|(_, s)| s.last_active)
                .map(|(addr, _)| *addr)
        };
        let candidate = oldest(&self.peers, false).or_else(|| oldest(&self.peers, true));
        if let Some(evict_addr) = candidate {
            self.peers.remove(&evict_addr);
            if !self.peers.keys().any(|a| a.ip() == evict_addr.ip()) {
                self.preauth_bytes.remove(&evict_addr.ip());
            }
            self.reassembler.remove_peer(evict_addr);
            if let Ok(mut map) = self.peer_receive_auth.write() {
                map.remove(&evict_addr);
            }
            true
        } else {
            false
        }
    }

    /// Whether this endpoint can send to `peer` at all: a unicast address of a family its socket
    /// speaks.
    ///
    /// - An IPv4 socket reaches only IPv4 peers (mapped IPv4 unwrapped).
    /// - A specific-IPv6 socket (e.g. `[::1]` or `[2001:db8::1]`) reaches only native IPv6 peers,
    ///   because OS kernels refuse IPv4-mapped (`::ffff:a.b.c.d`) sends from a specific IPv6 bind.
    /// - An unspecified `[::]` dual-stack socket reaches both IPv4 (via IPv4-mapped addresses) and
    ///   native IPv6 peers.
    ///
    /// A multicast, broadcast or unspecified address is never a peer (an unspecified one would
    /// reach this very host).
    pub fn can_dial(&self, peer: &SocketAddr) -> bool {
        let socket_is_ipv6 = self.local_addr.is_ipv6();
        let socket_is_dual_stack = socket_is_ipv6 && self.local_addr.ip().is_unspecified();
        crate::transport::fragments::can_dial_mode(socket_is_ipv6, socket_is_dual_stack, *peer)
    }

    fn is_unicast_peer(peer: &SocketAddr) -> bool {
        crate::transport::fragments::is_unicast_peer(peer)
    }

    /// Oldest pre-auth counter. When `spare_slots_first` is set, IPs with active peer-table slots
    /// are kept and an IP that is only a counter is dropped first.
    fn oldest_preauth(&self, spare_slots_first: bool) -> Option<IpAddr> {
        self.preauth_bytes
            .iter()
            .filter(|(ip, _)| !spare_slots_first || !self.peers.keys().any(|a| a.ip() == **ip))
            .min_by_key(|(_, budget)| budget.touched)
            .map(|(ip, _)| *ip)
    }

    fn ensure_preauth(&mut self, peer: SocketAddr, now: Instant) {
        let ip = canonical_peer_addr(peer).ip();
        if self.preauth_bytes.contains_key(&ip) {
            if let Some(budget) = self.preauth_bytes.get_mut(&ip) {
                budget.touched = now;
            }
            return;
        }
        // Per-subnet cap on non-loopback preauth entries (`10 F-03`) so one /24 or /56 cannot
        // churn the global preauth table.
        let sb = subnet_bucket(&ip);
        if sb != SubnetBucket::Loopback {
            let mut same_subnet_count = 0usize;
            let mut oldest_in_subnet: Option<(IpAddr, Instant)> = None;
            for (&existing_ip, budget) in &self.preauth_bytes {
                if subnet_bucket(&existing_ip) == sb {
                    same_subnet_count += 1;
                    if oldest_in_subnet.is_none_or(|(_, t)| budget.touched < t) {
                        oldest_in_subnet = Some((existing_ip, budget.touched));
                    }
                }
            }
            if same_subnet_count >= MAX_PREAUTH_BYTES_PER_SUBNET
                && let Some((victim, _)) = oldest_in_subnet
            {
                self.preauth_bytes.remove(&victim);
            }
        }
        if self.preauth_bytes.len() >= MAX_TRACKED_PEERS {
            let victim = self
                .oldest_preauth(true)
                .or_else(|| self.oldest_preauth(false));
            if let Some(victim) = victim {
                self.preauth_bytes.remove(&victim);
            }
        }
        self.preauth_bytes.insert(
            ip,
            PreauthBytes {
                count: PreauthByteCount::default(),
                rpc_received: 0,
                rpc_sent: 0,
                touched: now,
            },
        );
    }

    fn note_preauth_received(&mut self, src: SocketAddr, len: usize, now: Instant) {
        if len == 0 {
            return;
        }
        let src = canonical_peer_addr(src);
        if self.is_known_peer(&src) {
            return;
        }
        let add = u64::try_from(len).unwrap_or(u64::MAX);
        self.ensure_preauth(src, now);
        if let Some(budget) = self.preauth_bytes.get_mut(&src.ip()) {
            budget.count.note_received(add);
            budget.rpc_received = budget.rpc_received.saturating_add(add);
        }
    }

    /// One stateless retry cookie, refused when it would send more than three times the bytes
    /// received. With nothing received, that cookie is the only send this check allows, and only
    /// while it stays under 100 bytes.
    fn allow_retry_cookie(&mut self, src: SocketAddr, nbytes: u64, now: Instant) -> bool {
        let src = canonical_peer_addr(src);
        if self.is_known_peer(&src) {
            return true;
        }
        self.ensure_preauth(src, now);
        self.preauth_bytes
            .get_mut(&src.ip())
            .is_some_and(|budget| budget.count.allow(nbytes, PreauthSend::RetryCookie))
    }

    fn send_retry_cookie(&mut self, src: SocketAddr, echo: [u8; 8], now: Instant) {
        let reply = encode_cookie_reply(echo, self.cookie_guard.cookie_for_at(src, now));
        let nbytes = u64::try_from(reply.len()).unwrap_or(u64::MAX);
        if !self.allow_retry_cookie(src, nbytes, now) {
            return;
        }
        let _ = send_to_peer(&self.socket, self.local_addr.is_ipv6(), &reply, src);
    }

    /// Whether a handshake datagram of `wire_bytes` on the wire may go to an address that has
    /// not finished the handshake.
    ///
    /// Authenticated peers and addresses we explicitly initiated a cookie exchange with
    /// (`cookie_requested.is_some()`) are exempt. Every other remote address must have an active
    /// `preauth_bytes` entry and stay inside `3 * received`; missing `preauth_bytes` entries
    /// fail CLOSED (`M-1`) for non-loopback addresses (while loopback test/dial endpoints with no
    /// inbound record are permitted; once any inbound datagram is recorded from loopback, the
    /// exact `3 * received` budget is enforced on loopback too).
    fn allow_preauth_handshake(&mut self, peer: SocketAddr, wire_bytes: u64) -> bool {
        let peer = canonical_peer_addr(peer);
        if wire_bytes == 0 || self.is_known_peer(&peer) {
            return true;
        }
        let has_cookie_exchange = self.peers.get(&peer).is_some_and(|session| {
            session.cookie_requested.is_some() || session.send_cookie.is_some()
        }) || self
            .outbound_preauth_cookies
            .get(&peer)
            .is_some_and(|entry| entry.cookie_requested.is_some() || entry.send_cookie.is_some())
            || self
                .inbound_preauth_cookies
                .get(&peer)
                .is_some_and(|entry| {
                    entry.cookie_requested.is_some() || entry.send_cookie.is_some()
                });
        if has_cookie_exchange {
            return true;
        }
        let Some(budget) = self.preauth_bytes.get_mut(&peer.ip()) else {
            return self.admin_received_on_loopback(peer);
        };
        budget.touched = Instant::now();
        budget.count.allow(wire_bytes, PreauthSend::Handshake)
    }

    /// Whether an unverified non-loopback `ClientRpcResponse` of `wire_bytes` may be sent (`C-5`).
    ///
    /// Strictly loopback-bound loopback callers (`admin_received_on_loopback`), authenticated P2P
    /// peers, and RPC callers that echoed a valid return-routability cookie
    /// (`note_rpc_cookie_verified`) are exempt. Every other caller fails CLOSED if `preauth_bytes`
    /// is absent and is otherwise capped at `<= 1x` (`PREAUTH_RPC_RESPONSE_AMPLIFICATION`), with
    /// only a single 8-byte slack for an initial 48-byte `RetryWithCookie` challenge answering a
    /// valid `>= 40`-byte `ClientRpcRequest`.
    fn allow_preauth_rpc_response(
        &mut self,
        peer: SocketAddr,
        wire_bytes: u64,
        payload: &[u8],
    ) -> bool {
        let peer = canonical_peer_addr(peer);
        if wire_bytes == 0
            || self.admin_received_on_loopback(peer)
            || self.is_known_peer(&peer)
            || self.is_rpc_cookie_verified(&peer)
        {
            return true;
        }
        let Some(budget) = self.preauth_bytes.get_mut(&peer.ip()) else {
            return false;
        };
        let min_valid_rpc_wire = xq02_packet_len(1).unwrap_or(40) as u64;
        // Delegate `RetryWithCookie` detection to the canonical `xcr-wire-protocol` RPC codec
        // (`10 F-15`, zero hardcoded tag literals).
        let is_retry_cookie = (1..=16).contains(&payload.len())
            && matches!(
                crate::rpc::NodeRpcResponse::decode(payload),
                Some(crate::rpc::NodeRpcResponse::RetryWithCookie { .. })
            );
        let base_limit = budget
            .rpc_received
            .saturating_mul(PREAUTH_RPC_RESPONSE_AMPLIFICATION);
        let limit = if is_retry_cookie && budget.rpc_received >= min_valid_rpc_wire {
            base_limit.saturating_add(PREAUTH_RETRY_COOKIE_CHALLENGE_SLACK)
        } else {
            base_limit
        };
        let Some(next_sent) = budget.rpc_sent.checked_add(wire_bytes) else {
            return false;
        };
        if next_sent > limit {
            return false;
        }
        budget.rpc_sent = next_sent;
        budget.touched = Instant::now();
        true
    }

    /// Sends an intentional outbound 53-byte NAT hole-punch probe (`HolePunchPlan::execute_punch`)
    /// without tripping the inbound pre-auth reply cap.
    pub fn send_hole_punch_probe(&mut self, peer: SocketAddr, probe: &[u8; 53]) -> io::Result<u64> {
        self.send_1rtt_raw_inner(peer, ChannelTag::P2pHandshake, probe, true)
    }

    /// Encodes and sends a 1-RTT UDP datagram directly into the endpoint's reusable `tx_buf`
    /// without allocating a `WireFrame` or cloning `payload`.
    pub fn send_1rtt_raw(
        &mut self,
        peer: SocketAddr,
        channel: ChannelTag,
        payload: &[u8],
    ) -> io::Result<u64> {
        self.send_1rtt_raw_inner(peer, channel, payload, false)
    }

    fn send_1rtt_raw_inner(
        &mut self,
        peer: SocketAddr,
        channel: ChannelTag,
        payload: &[u8],
        is_outbound_hole_punch: bool,
    ) -> io::Result<u64> {
        let peer = canonical_peer_addr(peer);
        if channel == ChannelTag::P2pHandshake && !is_outbound_hole_punch {
            let Some(packet_len) = xq02_packet_len(payload.len()) else {
                return Err(io::Error::other("pre-auth handshake packet is too large"));
            };
            if !self.allow_preauth_handshake(peer, datagrams_on_wire(packet_len)) {
                return Err(io::Error::other(
                    "pre-auth handshake would send more than 3 times the bytes received",
                ));
            }
        } else if channel == ChannelTag::ClientRpcResponse {
            let Some(packet_len) = xq02_packet_len(payload.len()) else {
                return Err(io::Error::other(
                    "pre-auth RPC response packet is too large",
                ));
            };
            if !self.allow_preauth_rpc_response(peer, datagrams_on_wire(packet_len), payload) {
                return Err(io::Error::other(
                    "pre-auth RPC response exceeds anti-amplification cap",
                ));
            }
        }
        let now = Instant::now();
        // M-1: Do NOT allocate a `self.peers` slot for an unauthenticated address on send.
        let pkt_num = if let Some(session) = self.peers.get_mut(&peer) {
            session.next_tx_seq(now)
        } else {
            self.next_unauth_seq = self.next_unauth_seq.wrapping_add(1);
            self.next_unauth_seq
        };

        self.tx_buf.clear();
        self.tx_buf.reserve(HEADER_LEN + 18 + payload.len());
        write_quic_header(&mut self.tx_buf, self.connection_id, pkt_num);
        WireFrame::encode_raw_into(channel, payload, &mut self.tx_buf);
        if let Some(packet_len) = xq02_packet_len(payload.len()) {
            debug_assert_eq!(self.tx_buf.len(), packet_len);
        }

        let is_session_channel = !matches!(
            channel,
            ChannelTag::P2pHandshake | ChannelTag::ClientRpcRequest | ChannelTag::ClientRpcResponse
        );
        let session_tx_key = if is_session_channel {
            self.peers.get(&peer).and_then(|s| s.frag_tx_key)
        } else {
            None
        };
        if let Some(tx_key) = session_tx_key {
            let wire_cid = compute_session_xq02_cid(&tx_key, pkt_num, &self.tx_buf[HEADER_LEN..]);
            self.tx_buf[5..13].copy_from_slice(&wire_cid.to_le_bytes());
        }

        let use_session_frag_auth =
            self.tx_buf.len() > MAX_DATAGRAM_BYTES && session_tx_key.is_some();

        if use_session_frag_auth {
            let (frag_key, msg_id) = {
                let session = self.peers.get_mut(&peer).expect("checked Some");
                let key = session.frag_tx_key.expect("checked Some");
                let id = session.alloc_xqf3_msg_id();
                (key, id)
            };
            send_packet_authenticated_with_id(
                &self.socket,
                self.local_addr.is_ipv6(),
                msg_id,
                &self.tx_buf,
                peer,
                &frag_key,
            )?;
            return Ok(pkt_num);
        }

        let (cookies, xqf2_msg_id) = if self.tx_buf.len() > MAX_DATAGRAM_BYTES {
            if !self.is_known_peer(&peer) || self.peer_cookie(&peer).is_none() {
                let packet = std::mem::take(&mut self.tx_buf);
                self.stash_for_retry(peer, &packet, now);
                self.tx_buf = packet;
            }
            (self.fragment_cookies(peer), self.alloc_xqf2_msg_id(peer))
        } else {
            (FragmentCookies::default(), 0)
        };
        let send_result = send_packet_with_id(
            &self.socket,
            self.local_addr.is_ipv6(),
            xqf2_msg_id,
            &self.tx_buf,
            peer,
            cookies,
        );
        if channel == ChannelTag::ClientRpcRequest {
            xcr_secrets::zeroize_bytes(&mut self.tx_buf);
            self.tx_buf.clear();
        }
        send_result?;
        Ok(pkt_num)
    }

    /// Sends a zero-head-of-line-blocking 1-RTT UDP datagram (`FastPathRequest` / `FastPathVote`).
    pub fn send_1rtt_datagram(&mut self, peer: SocketAddr, frame: &WireFrame) -> io::Result<u64> {
        self.send_1rtt_raw(peer, frame.channel, &frame.payload)
    }

    /// `true` if a datagram is already waiting to be read. Never blocks: used to decide whether
    /// the node is idle (sign a vote now) or busy (let more votes join the batch).
    pub fn has_pending_datagram(&self) -> bool {
        if let Some(r) = &self.receiver {
            return r.queue.queued_total.load(Ordering::Relaxed) > 0;
        }
        if self.socket.set_nonblocking(true).is_err() {
            return false;
        }
        let mut probe = [0u8; 1];
        let pending = match self.socket.peek_from(&mut probe) {
            Ok(_) => true,
            // Nothing queued, or a stale ICMP "port unreachable" (Windows) rather than data.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
                ) =>
            {
                false
            }
            // Windows reports a datagram larger than the 1-byte probe as an error: still data.
            Err(_) => true,
        };
        let _ = self.socket.set_nonblocking(false);
        pending
    }

    /// Receives the next packet, reassembling fragments; malformed datagrams are dropped.
    /// Cookie requests and replies are answered and taken in on the way.
    pub fn recv_packet(&mut self) -> io::Result<(SocketAddr, Xq02Header)> {
        loop {
            let (src, pkt, now) = if let Some(r) = &self.receiver {
                let queue = Arc::clone(&r.queue);
                let timeout = r.read_timeout;
                match queue.pop_timeout(timeout) {
                    Ok((datagram, src)) => {
                        let now = Instant::now();
                        (src, self.on_datagram(src, &datagram, now), now)
                    }
                    Err(PriorityRecvError::Timeout) => {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    Err(PriorityRecvError::Disconnected) => {
                        return Err(io::Error::other("UDP receive thread stopped"));
                    }
                }
            } else {
                let mut buf = std::mem::take(&mut self.rx_buf);
                let received = self.socket.recv_from(&mut buf);
                let out = match received {
                    Ok((len, src)) => {
                        let now = Instant::now();
                        let src = canonical_peer_addr(src);
                        Ok((src, self.on_datagram(src, &buf[..len], now), now))
                    }
                    Err(e) => Err(e),
                };
                self.rx_buf = buf;
                match out {
                    Ok(triple) => triple,
                    // On Windows, Winsock surfaces ICMP Port Unreachable from a closed remote UDP
                    // peer as `ConnectionReset` (WSAECONNRESET / 10054) on `recv_from`; ignore it.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e),
                }
            };
            let Some(pkt) = pkt else {
                continue;
            };
            // M-1: Do NOT insert an unauthenticated peer entry into `self.peers` on receive.
            if let Some(session) = self.peers.get_mut(&src) {
                session.last_active = now;
            }
            return Ok((src, pkt));
        }
    }

    /// Drains all timed-out authenticated `XQF3` reassembly entries from [`Reassembler`] and
    /// records each into the corresponding peer's [`FragReplayWindow`] (`S4-14`, `MD-12`).
    fn flush_expired_authenticated_fragments(&mut self, now: Instant) {
        for (exp_src, exp_msg_id, exp_epoch) in self.reassembler.expire_stale_authenticated(now) {
            if let Some(exp_session) = self.peers.get_mut(&exp_src) {
                if exp_epoch == exp_session.frag_key_epoch {
                    exp_session.frag_replay.mark_completed(exp_msg_id);
                } else if exp_session.prev_frag_key_epoch == Some(exp_epoch)
                    && let Some(prev_replay) = exp_session.prev_frag_replay.as_mut()
                {
                    prev_replay.mark_completed(exp_msg_id);
                }
            }
        }
    }

    /// One datagram from `src`: a whole packet, the packet its last fragment completes, or
    /// `None` (more fragments to come, a cookie exchange handled here, or something dropped).
    ///
    /// A fragment from a sender that is not an authenticated peer is kept only if it echoes the
    /// cookie this endpoint hands `src`; it is checked before any reassembly state exists. A
    /// full-size first fragment without one is answered with a cookie (`XQR1`), which makes the
    /// sender send the packet again with it. A datagram over [`MAX_DATAGRAM_BYTES`] that isn't
    /// a fragment is dropped: no sender of this format sends one.
    pub(crate) fn on_datagram(
        &mut self,
        src: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Option<Xq02Header> {
        let src = canonical_peer_addr(src);
        if datagram.len() < 4 || datagram.len() > MAX_DATAGRAM_BYTES {
            return None;
        }
        self.note_preauth_received(src, datagram.len(), now);
        if let Some(requester_cookie) = decode_cookie_request(datagram) {
            self.send_retry_cookie(src, requester_cookie, now);
            return None;
        }
        if let Some((echo, cookie)) = decode_cookie_reply(datagram) {
            self.on_cookie_reply(src, echo, cookie, now);
            return None;
        }
        if datagram.starts_with(&FRAG_AUTH_MAGIC) {
            let msg_id = fragment_message_id(datagram)?;
            // Expire timed-out authenticated entries first and mark them replayed (`S4-14`, `MD-12`)
            // so expired entries cannot be revived while active in-progress entries remain
            // protected even if `> 4,096` subsequent `message_id`s complete concurrently.
            self.flush_expired_authenticated_fragments(now);
            let purged_prev = self
                .peers
                .get_mut(&src)
                .is_some_and(|session| session.purge_expired_prev_frag_key(now));
            if purged_prev {
                self.sync_peer_priority(src);
            }
            let tier = if self.is_committee_peer(&src) {
                ReassemblyTier::Committee
            } else {
                ReassemblyTier::Established
            };
            let (frag_key, cur_epoch, prev_candidate) = {
                let session = self.peers.get(&src)?;
                let prev = session
                    .prev_frag_rx_key
                    .filter(|&(_, grace_until)| now < grace_until)
                    .and_then(|(k, _)| session.prev_frag_key_epoch.map(|ep| (k, ep)));
                (session.frag_rx_key?, session.frag_key_epoch, prev)
            };

            let (use_prev, matched_epoch) = if verify_authenticated_fragment(datagram, &frag_key) {
                let is_active = self
                    .reassembler
                    .has_active_authenticated_for_epoch(src, tier, msg_id, cur_epoch, now);
                if !is_active
                    && self
                        .peers
                        .get(&src)
                        .is_none_or(|s| s.frag_replay.is_replayed(msg_id))
                {
                    return None;
                }
                (false, cur_epoch)
            } else if let Some((prev_key, prev_epoch)) = prev_candidate
                && verify_authenticated_fragment(datagram, &prev_key)
            {
                let is_active = self
                    .reassembler
                    .has_active_authenticated_for_epoch(src, tier, msg_id, prev_epoch, now);
                if !is_active
                    && self.peers.get(&src).is_none_or(|s| {
                        s.prev_frag_replay
                            .as_ref()
                            .is_none_or(|r| r.is_replayed(msg_id))
                    })
                {
                    return None;
                }
                (true, prev_epoch)
            } else {
                return None;
            };

            let packet = self.reassembler.absorb_tiered_with_epoch(
                src,
                tier,
                datagram,
                matched_epoch,
                now,
            )?;
            if let Some(session) = self.peers.get_mut(&src) {
                if use_prev {
                    if let Some(prev_replay) = session.prev_frag_replay.as_mut() {
                        prev_replay.mark_completed(msg_id);
                    }
                } else {
                    session.frag_replay.mark_completed(msg_id);
                }
            }
            return Xq02Header::decode(&packet);
        }
        if datagram.starts_with(&FRAG_MAGIC) {
            let header = FragmentHeader::parse(datagram)?;
            // `RB2-L01` & `NODE-04`: `XQF2` fragments carry no cryptographic session MAC
            // (unlike `XQF3`), so EVERY `XQF2` datagram — including from an address marked
            // `established` without an active session key — MUST echo a valid stateless
            // return-routability cookie before allocating any reassembly state, and is isolated
            // in `ReassemblyTier::Unauthenticated` so unauthenticated `XQF2` traffic can never
            // evict `Committee` or `Established` (`XQF3`) reassembly pools.
            if !self
                .cookie_guard
                .verify_cookie_at(src, &header.cookies.echo, now)
            {
                if header.index == 0 && datagram.len() == MAX_DATAGRAM_BYTES {
                    self.send_retry_cookie(src, header.cookies.ret, now);
                }
                return None;
            }
            self.note_rpc_cookie_verified(src);
            if self.stored_send_cookie(&src) != Some(header.cookies.ret) {
                self.store_send_cookie(src, header.cookies.ret, now);
            }
            let packet =
                self.reassembler
                    .absorb_tiered(src, ReassemblyTier::Unauthenticated, datagram, now);
            // `MD-12`: Always flush any expired authenticated `XQF3` entries evicted during
            // `absorb_tiered` into their peers' `FragReplayWindow` so `XQF2` traffic can NEVER
            // bypass `S4-14` replay protection!
            self.flush_expired_authenticated_fragments(now);
            let packet = packet?;
            return Xq02Header::decode(&packet);
        }
        if datagram.len() > MAX_DATAGRAM_BYTES {
            return None;
        }
        let pkt = Xq02Header::decode(datagram)?;
        // C-5: Drop malformed unauthenticated `ClientRpcRequest` payloads silently at the
        // transport edge so spoofed 1-byte garbage never elicits a 65-byte error reply.
        if pkt.frame.channel == ChannelTag::ClientRpcRequest
            && !self.is_known_peer(&src)
            && !self.is_rpc_cookie_verified(&src)
            && crate::rpc::NodeRpcRequest::decode(&pkt.frame.payload).is_none()
        {
            return None;
        }
        Some(pkt)
    }

    /// A cookie from `src`, valid only if it echoes the cookie we hand `src`: proof that it
    /// answers a request or fragment we sent there. The packet kept for `src`, if any, goes out
    /// again at once with the new cookie.
    fn on_cookie_reply(&mut self, src: SocketAddr, echo: [u8; 8], cookie: [u8; 8], now: Instant) {
        if !self.cookie_guard.verify_cookie_at(src, &echo, now) {
            return;
        }
        self.note_rpc_cookie_verified(src);
        self.store_send_cookie(src, cookie, now);
        let Some(i) = self.retry_stash.iter().position(|p| p.peer == src) else {
            return;
        };
        let fresh = now.saturating_duration_since(self.retry_stash[i].sent) < REASSEMBLY_TIMEOUT;
        if fresh && packet_channel(&self.retry_stash[i].packet) == Some(ChannelTag::P2pHandshake) {
            let wire = datagrams_on_wire(self.retry_stash[i].packet.len());
            if !self.allow_preauth_handshake(src, wire) {
                return;
            }
        }
        if let Some(stashed) = self.retry_stash.remove(i)
            && fresh
        {
            let cookies = self.fragment_cookies(src);
            let msg_id = self.alloc_xqf2_msg_id(src);
            let _ = send_packet_with_id(
                &self.socket,
                self.local_addr.is_ipv6(),
                msg_id,
                &stashed.packet,
                src,
                cookies,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, UdpSocket};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::ChannelTag;
    use crate::transport::MAX_TRACKED_PEERS;
    use crate::transport::retry_cookie::encode_cookie_request;
    use crate::transport::session::PeerSession;

    fn recv_until_quiet(sock: &UdpSocket) -> Vec<u8> {
        sock.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 2_048];
        while let Ok((n, _)) = sock.recv_from(&mut buf) {
            out.extend_from_slice(&buf[..n]);
            sock.set_read_timeout(Some(Duration::from_millis(40)))
                .unwrap();
        }
        out
    }

    #[test]
    fn a_tiny_probe_cannot_pull_a_large_preauth_retry_reply() {
        let mut ep = DatagramEndpoint::bind_loopback(0x11, Duration::from_millis(30)).unwrap();
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let src = probe.local_addr().unwrap();
        assert!(ep.on_datagram(src, &[0x5a; 8], Instant::now()).is_none());
        let err = ep
            .send_1rtt_raw(src, ChannelTag::P2pHandshake, &vec![0u8; 2_000])
            .unwrap_err();
        assert!(
            err.to_string().contains("3 times"),
            "refused for another reason: {err}"
        );
        assert!(
            recv_until_quiet(&probe).is_empty(),
            "a tiny probe pulled a datagram"
        );
        assert!(
            !ep.peers.contains_key(&src),
            "refusing the send allocated a peer slot"
        );
    }

    #[test]
    fn preauth_retry_budget_allows_up_to_three_times_bytes_received() {
        let mut ep = DatagramEndpoint::bind_loopback(0x12, Duration::from_millis(30)).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let src = peer.local_addr().unwrap();
        let received = 80usize;
        assert!(
            ep.on_datagram(src, &vec![0x3c; received], Instant::now())
                .is_none()
        );
        let limit = received * 3;
        let overhead = xq02_packet_len(0).unwrap();
        assert!(limit > overhead);
        let exact = limit - overhead;
        assert_eq!(
            datagrams_on_wire(xq02_packet_len(exact).unwrap()),
            limit as u64
        );
        let too_big = exact + 1;
        assert!(
            ep.send_1rtt_raw(src, ChannelTag::P2pHandshake, &vec![0u8; too_big])
                .is_err()
        );
        assert!(recv_until_quiet(&peer).is_empty());
        ep.send_1rtt_raw(src, ChannelTag::P2pHandshake, &vec![0x22; exact])
            .unwrap();
        assert_eq!(recv_until_quiet(&peer).len(), limit);
        assert!(
            ep.send_1rtt_raw(src, ChannelTag::P2pHandshake, &[0u8; 1])
                .is_err()
        );
        assert!(recv_until_quiet(&peer).is_empty());
    }

    #[test]
    fn authenticated_peers_are_not_capped_by_the_preauth_retry_counter() {
        let mut ep = DatagramEndpoint::bind_loopback(0x13, Duration::from_millis(30)).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let src = peer.local_addr().unwrap();
        assert!(ep.on_datagram(src, &[0x5a; 8], Instant::now()).is_none());
        assert!(ep.preauth_bytes.contains_key(&src.ip()));
        assert!(
            ep.send_1rtt_raw(src, ChannelTag::P2pHandshake, &vec![0u8; 2_000])
                .is_err()
        );
        ep.mark_peer_authenticated(src);
        assert!(!ep.preauth_bytes.contains_key(&src.ip()));
        assert!(ep.is_known_peer(&src));
        ep.send_1rtt_raw(src, ChannelTag::P2pHandshake, &vec![0u8; 2_000])
            .unwrap();
        assert!(!recv_until_quiet(&peer).is_empty());
    }

    #[test]
    fn a_padded_cookie_request_still_receives_one_20_byte_retry_cookie() {
        let mut ep = DatagramEndpoint::bind_loopback(0x14, Duration::from_millis(40)).unwrap();
        let asker = UdpSocket::bind("127.0.0.1:0").unwrap();
        asker
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let request = encode_cookie_request([9; 8]);
        asker.send_to(&request, ep.local_addr()).unwrap();
        assert!(ep.recv_packet().is_err());
        let mut buf = [0u8; 64];
        let (n, _) = asker.recv_from(&mut buf).unwrap();
        assert_eq!(n, 20);
        assert_eq!(&buf[..4], b"XQR1");
        assert_eq!(&buf[4..12], &[9; 8]);
        assert!(ep.peers.is_empty());
    }

    #[test]
    fn preauth_retry_counters_drop_when_the_peer_slot_is_evicted() {
        let mut ep = DatagramEndpoint::bind_loopback(0x15, Duration::from_millis(20)).unwrap();
        let victim: SocketAddr = "198.51.100.40:9400".parse().unwrap();
        assert!(ep.on_datagram(victim, &[7u8; 40], Instant::now()).is_none());
        assert!(ep.preauth_bytes.contains_key(&victim.ip()));
        ep.peers.insert(victim, PeerSession::new(Instant::now()));
        thread::sleep(Duration::from_millis(20));
        for i in 0..MAX_TRACKED_PEERS {
            let addr = SocketAddr::from(([198, 51, 100, 41], 1_000 + i as u16));
            ep.peers.insert(addr, PeerSession::new(Instant::now()));
        }
        let newcomer: SocketAddr = "198.51.100.42:9".parse().unwrap();
        assert!(ep.ensure_peer_capacity(newcomer));
        assert!(!ep.peers.contains_key(&victim));
        assert!(!ep.preauth_bytes.contains_key(&victim.ip()));
    }

    #[test]
    fn volumetric_unauth_udp_flood_cannot_drop_committee_datagrams_and_drains_committee_first() {
        let mut ep = DatagramEndpoint::bind_loopback(0x8500, Duration::from_millis(20)).unwrap();
        ep.spawn_receive_thread().unwrap();

        let committee_peer = SocketAddr::from(([198, 51, 100, 11], 9501));
        let established_peer = SocketAddr::from(([198, 51, 100, 12], 9501));
        let attacker_peer = SocketAddr::from(([203, 0, 113, 99], 40_000));

        ep.mark_peer_authenticated(committee_peer);
        assert!(ep.set_peer_committee(committee_peer, true));
        assert!(ep.is_committee_peer(&committee_peer));
        ep.mark_peer_authenticated(established_peer);

        let queue = Arc::clone(&ep.receiver.as_ref().unwrap().queue);

        let make_pkt = |cid: u64, seq: u64, channel: ChannelTag, tag: &[u8]| -> Vec<u8> {
            Xq02Header {
                connection_id: cid,
                packet_number: seq,
                frame: WireFrame {
                    channel,
                    payload: tag.to_vec(),
                },
            }
            .encode()
        };

        // 1. Overflow the `Unauthenticated` queue far beyond `UNAUTH_RECEIVE_QUEUE_DATAGRAMS`
        // (4,096) with 6,000 volumetric flood datagrams!
        let flood_pkt = make_pkt(99, 1, ChannelTag::P2pHandshake, b"unauth-flood");
        for _ in 0..(UNAUTH_RECEIVE_QUEUE_DATAGRAMS + 2_000) {
            let _ = queue.push(
                ReceivePriority::Unauthenticated,
                flood_pkt.clone(),
                attacker_peer,
            );
        }
        let stats_mid = ep.receive_queue_stats();
        assert_eq!(
            stats_mid.unauthenticated_queued,
            UNAUTH_RECEIVE_QUEUE_DATAGRAMS
        );
        assert_eq!(stats_mid.dropped_unauthenticated, 2_000);
        assert_eq!(stats_mid.dropped_committee, 0);

        // 2. While the unauthenticated queue is completely saturated and dropping packets, push
        // 32 Established datagrams and 120 Committee BFT votes (`> 64` legacy step cap!).
        for seq in 1..=32u64 {
            assert!(queue.push(
                ReceivePriority::Established,
                make_pkt(2, seq, ChannelTag::ShareDagGossip, b"established"),
                established_peer,
            ));
        }
        for seq in 1..=120u64 {
            assert!(queue.push(
                ReceivePriority::Committee,
                make_pkt(1, seq, ChannelTag::FastPathVote, b"committee-vote"),
                committee_peer,
            ));
        }
        let stats_full = ep.receive_queue_stats();
        assert_eq!(stats_full.committee_queued, 120);
        assert_eq!(stats_full.established_queued, 32);
        assert_eq!(stats_full.dropped_committee, 0);
        assert_eq!(stats_full.dropped_established, 0);

        // 3. `drain_pending_packets(64)` MUST drain ALL 120 Committee datagrams FIRST (never
        // throttled by the 64 non-committee budget), followed by all 32 Established datagrams,
        // and only then at most 32 Unauthenticated datagrams (64 total non-committee)!
        let drained = ep.drain_pending_packets(64);
        assert_eq!(drained.len(), 120 + 64);
        for (idx, (src, pkt)) in drained[..120].iter().enumerate() {
            assert_eq!(*src, committee_peer);
            assert_eq!(pkt.frame.channel, ChannelTag::FastPathVote);
            assert_eq!(pkt.packet_number, (idx + 1) as u64);
        }
        for (src, pkt) in &drained[120..152] {
            assert_eq!(*src, established_peer);
            assert_eq!(pkt.frame.channel, ChannelTag::ShareDagGossip);
        }
        for (src, _) in &drained[152..] {
            assert_eq!(*src, attacker_peer);
        }
        assert_eq!(ep.receive_queue_stats().dropped_committee, 0);
        assert_eq!(ep.receive_queue_stats().committee_queued, 0);
    }

    #[test]
    fn spoofed_committee_ip_unauthenticated_udp_flood_never_enters_committee_queue_c_c09() {
        let mut ep = DatagramEndpoint::bind_loopback(0x8501, Duration::from_millis(20)).unwrap();
        ep.spawn_receive_thread().unwrap();
        let ep_addr = ep.local_addr();

        // Bind a real loopback peer acting as a committee validator socket.
        let mut committee_ep =
            DatagramEndpoint::bind_loopback(0x8502, Duration::from_millis(20)).unwrap();
        let committee_addr = committee_ep.local_addr();
        let secret = [0x6bu8; 32];
        let aead_sid = Hash32([0x7cu8; 32]);
        let aead_key = [0x8du8; 32];

        // Register `committee_addr` as authenticated + committee on `ep` (and matching keys on sender).
        ep.set_peer_session_keys(committee_addr, secret, false);
        ep.set_peer_session_aead(committee_addr, aead_sid, aead_key, Some(0x9999));
        assert!(ep.set_peer_committee(committee_addr, true));
        committee_ep.set_peer_session_keys(ep_addr, secret, true);

        // 1. Send 250 UNAUTHENTICATED UDP datagrams from `committee_addr` (simulating an off-path
        //    attacker spoofing `committee_addr` without possessing session keys or our cookie):
        //    - Raw `XQ02` with static `connection_id` (wrong MAC, wrong AEAD)
        //    - Forged `XQF3` with wrong key
        //    - Uncookied `XQF2`
        //    - Arbitrary garbage bytes
        let spoof_xq02 = Xq02Header {
            connection_id: 0x7270_0001,
            packet_number: 1,
            frame: WireFrame {
                channel: ChannelTag::P2pEncryptedMesh,
                payload: vec![0xaa; 64],
            },
        }
        .encode();
        let chunk_len = super::super::fragments::FRAG_CHUNK_BYTES;
        let forged_xqf3 = super::super::fragments::encode_xqf3_fragment(
            &[0xee; 32],
            77,
            0,
            2,
            &vec![0xbb; chunk_len],
        )
        .unwrap();
        let uncookied_xqf2 = super::super::fragments::encode_xqf2_fragment(
            FragmentCookies::default(),
            88,
            0,
            2,
            &vec![0xcc; chunk_len],
        )
        .unwrap();
        for _ in 0..60 {
            committee_ep.socket.send_to(&spoof_xq02, ep_addr).unwrap();
            committee_ep.socket.send_to(&forged_xqf3, ep_addr).unwrap();
            committee_ep
                .socket
                .send_to(&uncookied_xqf2, ep_addr)
                .unwrap();
            committee_ep.socket.send_to(b"spoof-junk", ep_addr).unwrap();
        }
        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while ep.receive_queue_stats().unauthenticated_queued < 200
            && Instant::now() < wait_deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
        let spoof_stats = ep.receive_queue_stats();
        assert_eq!(
            spoof_stats.committee_queued, 0,
            "spoofed/unauthenticated UDP flood claiming committee IP MUST NEVER enter Committee queue! stats={spoof_stats:?}"
        );
        assert_eq!(spoof_stats.established_queued, 0);
        assert!(spoof_stats.unauthenticated_queued >= 200);

        // 2. Now send 4 CRYPTOGRAPHICALLY AUTHENTICATED datagrams from `committee_addr`:
        //    (a) Keyed `XQ02` sent via `committee_ep.send_1rtt_raw` (authenticated `connection_id` MAC)
        committee_ep
            .send_1rtt_raw(ep_addr, ChannelTag::P2pEncryptedMesh, b"auth-cid-mac")
            .unwrap();
        //    (b) Authenticated `XQF3` fragment with valid MAC under `frag_rx_key`
        let rx_key = ep.peers.get(&committee_addr).unwrap().frag_rx_key.unwrap();
        let valid_xqf3 = super::super::fragments::encode_xqf3_fragment(
            &rx_key,
            500,
            0,
            2,
            &vec![0x44; chunk_len],
        )
        .unwrap();
        committee_ep.socket.send_to(&valid_xqf3, ep_addr).unwrap();
        //    (c) Valid ChaCha20-Poly1305 AEAD `XQ02` matching `set_peer_session_aead`
        let mut aead_sender = xcr_crypto::SessionCipher::new(aead_sid, aead_key, [0x11; 32]);
        let sealed = aead_sender.seal(b"auth-aead-vote");
        let aead_xq02 = Xq02Header {
            connection_id: 0x9999,
            packet_number: 2,
            frame: WireFrame {
                channel: ChannelTag::P2pEncryptedMesh,
                payload: sealed,
            },
        }
        .encode();
        committee_ep.socket.send_to(&aead_xq02, ep_addr).unwrap();
        //    (d) Valid stateless-cookie-verified `XQF2` fragment
        let valid_cookie = ep.cookie_for(committee_addr);
        let cookied_xqf2 = super::super::fragments::encode_xqf2_fragment(
            FragmentCookies {
                echo: valid_cookie,
                ret: [0x12; 8],
            },
            501,
            0,
            2,
            &vec![0x55; chunk_len],
        )
        .unwrap();
        committee_ep.socket.send_to(&cookied_xqf2, ep_addr).unwrap();

        let wait_auth = Instant::now() + Duration::from_secs(1);
        while ep.receive_queue_stats().committee_queued < 4 && Instant::now() < wait_auth {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            ep.receive_queue_stats().committee_queued,
            4,
            "all 4 cryptographically authenticated datagrams must enter Committee queue"
        );
    }

    #[test]
    fn phase1_drain_cap_and_per_peer_fairness_prevent_committee_livelock_c_c09() {
        let mut ep = DatagramEndpoint::bind_loopback(0x8503, Duration::from_millis(20)).unwrap();
        ep.spawn_receive_thread().unwrap();

        let flood_peer = SocketAddr::from(([198, 51, 100, 21], 9501));
        let honest_peer = SocketAddr::from(([198, 51, 100, 22], 9501));
        let established_peer = SocketAddr::from(([198, 51, 100, 23], 9501));

        ep.mark_peer_authenticated(flood_peer);
        ep.set_peer_committee(flood_peer, true);
        ep.mark_peer_authenticated(honest_peer);
        ep.set_peer_committee(honest_peer, true);
        ep.mark_peer_authenticated(established_peer);

        let queue = Arc::clone(&ep.receiver.as_ref().unwrap().queue);
        let make_pkt = |seq: u64, channel: ChannelTag| -> Vec<u8> {
            Xq02Header {
                connection_id: 1,
                packet_number: seq,
                frame: WireFrame {
                    channel,
                    payload: b"vote".to_vec(),
                },
            }
            .encode()
        };

        // 1. Misbehaving committee peer pushes 1,000 datagrams — capped at
        //    `MAX_COMMITTEE_QUEUED_PER_PEER` (`512`) so it CANNOT fill the 4,096-slot queue!
        for seq in 1..=1_000u64 {
            let _ = queue.push(
                ReceivePriority::Committee,
                make_pkt(seq, ChannelTag::FastPathVote),
                flood_peer,
            );
        }
        assert_eq!(
            ep.receive_queue_stats().committee_queued,
            MAX_COMMITTEE_QUEUED_PER_PEER
        );
        assert_eq!(
            ep.receive_queue_stats().dropped_committee,
            (1_000 - MAX_COMMITTEE_QUEUED_PER_PEER) as u64
        );

        // 2. Honest committee peer pushes 20 votes + Established peer pushes 16 messages:
        //    ZERO honest committee votes are dropped!
        for seq in 1..=20u64 {
            assert!(queue.push(
                ReceivePriority::Committee,
                make_pkt(seq, ChannelTag::FastPathVote),
                honest_peer,
            ));
        }
        for seq in 1..=16u64 {
            assert!(queue.push(
                ReceivePriority::Established,
                make_pkt(seq, ChannelTag::ShareDagGossip),
                established_peer,
            ));
        }

        // 3. Single `drain_pending_packets(32)` tick MUST:
        //    - Terminate promptly with <= `MAX_PHASE1_PACKETS_PER_TICK` Phase-1 packets,
        //    - Cap `flood_peer` at <= `MAX_PHASE1_PER_PEER_PER_TICK` (`128`),
        //    - Deliver ALL 20 of `honest_peer`'s votes in this VERY FIRST tick (fairness!), AND
        //    - Still deliver all 16 `established_peer` packets in Phase 2!
        let drained = ep.drain_pending_packets(32);
        let flood_count = drained.iter().filter(|(s, _)| *s == flood_peer).count();
        let honest_count = drained.iter().filter(|(s, _)| *s == honest_peer).count();
        let est_count = drained
            .iter()
            .filter(|(s, _)| *s == established_peer)
            .count();

        assert_eq!(
            flood_count, MAX_PHASE1_PER_PEER_PER_TICK,
            "flooding committee peer must be capped at MAX_PHASE1_PER_PEER_PER_TICK per tick"
        );
        assert_eq!(
            honest_count, 20,
            "honest committee peer must NEVER be starved by flooding peer"
        );
        assert!(flood_count + honest_count <= MAX_PHASE1_PACKETS_PER_TICK);
        assert_eq!(
            est_count, 16,
            "Phase 2 must still make forward progress for Established peers even when Committee peer floods"
        );
    }

    #[test]
    fn rb2_l01_known_peer_without_session_key_cannot_bypass_xqf2_cookie_gate() {
        let mut ep = DatagramEndpoint::bind_loopback(0x8504, Duration::from_millis(20)).unwrap();
        let spoofed_peer = SocketAddr::from(([198, 51, 100, 77], 9501));
        ep.mark_peer_authenticated(spoofed_peer);
        assert!(ep.is_known_peer(&spoofed_peer));
        assert!(ep.peers.get(&spoofed_peer).unwrap().frag_rx_key.is_none());

        let now = Instant::now();
        let uncookied_xqf2 = super::super::fragments::encode_xqf2_fragment(
            FragmentCookies::default(),
            42,
            0,
            2,
            &vec![0xaa; super::super::fragments::FRAG_CHUNK_BYTES],
        )
        .unwrap();
        assert!(ep.on_datagram(spoofed_peer, &uncookied_xqf2, now).is_none());
        assert_eq!(
            ep.reassembler.pending_count(),
            0,
            "uncookied XQF2 MUST NOT allocate reassembly state even when mark_peer_authenticated was called without session keys"
        );

        // Once the peer echoes a valid return-routability cookie, XQF2 is accepted ONLY into
        // `unknown_pending` (`ReassemblyTier::Unauthenticated`), never `known_pending`!
        let valid_cookie = ep.cookie_for(spoofed_peer);
        let cookied_xqf2 = super::super::fragments::encode_xqf2_fragment(
            FragmentCookies {
                echo: valid_cookie,
                ret: [0x33; 8],
            },
            43,
            0,
            2,
            &vec![0xbb; super::super::fragments::FRAG_CHUNK_BYTES],
        )
        .unwrap();
        assert!(ep.on_datagram(spoofed_peer, &cookied_xqf2, now).is_none());
        assert_eq!(ep.reassembler.known_pending.len(), 0);
        assert_eq!(ep.reassembler.unknown_pending.len(), 1);
    }

    #[test]
    fn rb2_l02_stashed_retry_packets_use_zeroizing_bytes() {
        let mut ep = DatagramEndpoint::bind_loopback(0x8505, Duration::from_millis(20)).unwrap();
        let peer = SocketAddr::from(([198, 51, 100, 78], 9501));
        let now = Instant::now();
        let secret_payload = vec![0x5a; MAX_DATAGRAM_BYTES + 256];
        ep.stash_for_retry(peer, &secret_payload, now);
        assert_eq!(ep.retry_stash.len(), 1);
        let stashed: &xcr_secrets::ZeroizingBytes = &ep.retry_stash[0].packet;
        assert_eq!(stashed.as_slice(), secret_payload.as_slice());
        // Eviction / drop cleans out the retry stash cleanly.
        ep.mark_peer_authenticated(peer);
        assert!(ep.retry_stash.is_empty());
    }

    #[test]
    fn active_xqf3_reassembly_survives_4096_replay_window_advance_and_marks_expired_s4_14() {
        let mut ep = DatagramEndpoint::bind_loopback(0x8506, Duration::from_millis(20)).unwrap();
        let peer = SocketAddr::from(([198, 51, 100, 79], 9501));
        let secret = [0x44u8; 32];
        ep.set_peer_session_keys(peer, secret, false);
        let rx_key = ep.peers.get(&peer).unwrap().frag_rx_key.unwrap();

        let big_payload = vec![0x7au8; super::super::fragments::FRAG_CHUNK_BYTES + 200];
        let raw_pkt = Xq02Header {
            connection_id: 1,
            packet_number: 1,
            frame: WireFrame {
                channel: ChannelTag::P2pEncryptedMesh,
                payload: big_payload.clone(),
            },
        }
        .encode();
        let frags =
            super::super::fragments::fragment_packet_authenticated(100, &rx_key, &raw_pkt).unwrap();
        assert_eq!(frags.len(), 2);

        let t0 = Instant::now();
        // 1. Fragment 0 opens active in-progress reassembly `(peer, 100)`.
        assert!(ep.on_datagram(peer, &frags[0], t0).is_none());
        assert!(ep.reassembler.has_active_authenticated(
            peer,
            ReassemblyTier::Established,
            100,
            t0
        ));

        // 2. Advance `frag_replay` by 4,200 completed IDs (`> FRAG_REPLAY_WINDOW_IDS = 4,096`),
        //    pushing `msg_id = 100` behind the 4,096-ID replay horizon.
        {
            let session = ep.peers.get_mut(&peer).unwrap();
            for completed_id in 101..=4_300u64 {
                session.frag_replay.mark_completed(completed_id);
            }
            assert!(session.frag_replay.is_replayed(100));
        }

        // 3. Fragment 1 of active entry `100` MUST still complete cleanly!
        let completed = ep
            .on_datagram(peer, &frags[1], t0 + Duration::from_millis(500))
            .expect(
                "active in-progress XQF3 reassembly must never be rejected by FragReplayWindow",
            );
        assert_eq!(completed.frame.payload, big_payload);

        // 4. After completion, replaying `msg_id = 100` MUST be rejected!
        assert!(
            ep.on_datagram(peer, &frags[0], t0 + Duration::from_millis(600))
                .is_none()
        );
        assert!(!ep.reassembler.has_active_authenticated(
            peer,
            ReassemblyTier::Established,
            100,
            t0 + Duration::from_millis(600)
        ));

        // 5. An incomplete entry that expires (`>= REASSEMBLY_TIMEOUT`) MUST be marked replayed so
        //    late fragments cannot revive it after timeout!
        let frags_exp =
            super::super::fragments::fragment_packet_authenticated(5_000, &rx_key, &raw_pkt)
                .unwrap();
        assert!(ep.on_datagram(peer, &frags_exp[0], t0).is_none());
        let after_timeout = t0 + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
        assert!(ep.on_datagram(peer, &frags_exp[1], after_timeout).is_none());
        assert!(
            ep.peers.get(&peer).unwrap().frag_replay.is_replayed(5_000),
            "expired authenticated XQF3 reassembly must be marked replayed"
        );
    }

    #[test]
    fn xqf2_triggered_xqf3_expiry_still_records_replay_and_rekey_grace_accepts_inflight_md_12() {
        let mut ep = DatagramEndpoint::bind_loopback(0x8512, Duration::from_millis(20)).unwrap();
        let peer = SocketAddr::from(([198, 51, 100, 81], 9501));
        let unauth_sender = SocketAddr::from(([198, 51, 100, 99], 9502));
        let t0 = Instant::now();

        let secret1 = [0x11u8; 32];
        ep.set_peer_session_keys_at(peer, secret1, false, t0);
        let rx_key1 = ep.peers.get(&peer).unwrap().frag_rx_key.unwrap();

        let big_payload = vec![0x6bu8; super::super::fragments::FRAG_CHUNK_BYTES + 200];
        let raw_pkt = Xq02Header {
            connection_id: 1,
            packet_number: 1,
            frame: WireFrame {
                channel: ChannelTag::P2pEncryptedMesh,
                payload: big_payload.clone(),
            },
        }
        .encode();

        // 1. Open an incomplete authenticated XQF3 assembly (`msg_id = 777`) at `t0`.
        let frags_exp =
            super::super::fragments::fragment_packet_authenticated(777, &rx_key1, &raw_pkt)
                .unwrap();
        assert_eq!(frags_exp.len(), 2);
        assert!(ep.on_datagram(peer, &frags_exp[0], t0).is_none());

        // 2. After `REASSEMBLY_TIMEOUT`, an unauthenticated `XQF2` datagram arrives first!
        //    Previously `absorb_tiered` expired `(peer, 777)` with `expired_auth = None`,
        //    bypassing `FragReplayWindow` completely!
        let after_timeout = t0 + REASSEMBLY_TIMEOUT + Duration::from_millis(50);
        let valid_cookie = ep.cookie_guard.cookie_for_at(unauth_sender, after_timeout);
        let xqf2_frags = super::super::fragments::fragment_packet(
            999,
            FragmentCookies {
                echo: valid_cookie,
                ret: [0x22; 8],
            },
            &raw_pkt,
        )
        .unwrap();
        assert!(
            ep.on_datagram(unauth_sender, &xqf2_frags[0], after_timeout)
                .is_none()
        );
        assert!(
            ep.peers.get(&peer).unwrap().frag_replay.is_replayed(777),
            "XQF2-triggered expiry of authenticated XQF3 entry MUST still record replay in FragReplayWindow"
        );
        // Replaying the full expired XQF3 message `777` MUST fail!
        assert!(
            ep.on_datagram(
                peer,
                &frags_exp[0],
                after_timeout + Duration::from_millis(10)
            )
            .is_none()
        );
        assert!(
            ep.on_datagram(
                peer,
                &frags_exp[1],
                after_timeout + Duration::from_millis(20)
            )
            .is_none()
        );

        // 3. 5-second `XQF3` rekey grace (`SESSION_REKEY_GRACE_MS`):
        //    Start an in-flight `XQF3` message under `rx_key1` right before rekeying to `secret2`.
        let t_rekey = after_timeout + Duration::from_secs(1);
        let inflight_frags =
            super::super::fragments::fragment_packet_authenticated(888, &rx_key1, &raw_pkt)
                .unwrap();
        let late_frags =
            super::super::fragments::fragment_packet_authenticated(889, &rx_key1, &raw_pkt)
                .unwrap();
        assert!(ep.on_datagram(peer, &inflight_frags[0], t_rekey).is_none());

        // Rekey peer session to `secret2`: retains `rx_key1` in `prev_frag_rx_key` for 5s!
        let secret2 = [0x22u8; 32];
        ep.set_peer_session_keys_at(peer, secret2, false, t_rekey);
        let rx_key2 = ep.peers.get(&peer).unwrap().frag_rx_key.unwrap();
        assert_ne!(rx_key1, rx_key2);
        assert!(ep.peers.get(&peer).unwrap().prev_frag_rx_key.is_some());

        // Within 5s grace (`+2,500 ms`): fragment 1 of in-flight `888` under `rx_key1` MUST
        // authenticate and complete reassembly!
        let t_in_grace = t_rekey + Duration::from_millis(2_500);
        let completed = ep
            .on_datagram(peer, &inflight_frags[1], t_in_grace)
            .expect("in-flight XQF3 packet under prior key must complete within 5s rekey grace");
        assert_eq!(completed.frame.payload, big_payload);

        // Replaying `888` under `rx_key1` during grace MUST be rejected by `prev_frag_replay`!
        assert!(
            ep.on_datagram(peer, &inflight_frags[0], t_in_grace)
                .is_none()
        );
        assert!(
            ep.on_datagram(peer, &inflight_frags[1], t_in_grace)
                .is_none()
        );

        // New key `rx_key2` works concurrently during grace!
        let new_frags =
            super::super::fragments::fragment_packet_authenticated(900, &rx_key2, &raw_pkt)
                .unwrap();
        assert!(ep.on_datagram(peer, &new_frags[0], t_in_grace).is_none());
        let completed_new = ep
            .on_datagram(peer, &new_frags[1], t_in_grace)
            .expect("new XQF3 key must authenticate immediately after rekey");
        assert_eq!(completed_new.frame.payload, big_payload);

        // Past 5s grace (`+5,000 ms`): `prev_frag_rx_key` MUST be purged/zeroized and `late_frags`
        // under `rx_key1` MUST be rejected!
        let t_past_grace = t_rekey + Duration::from_millis(crate::SESSION_REKEY_GRACE_MS);
        assert!(ep.on_datagram(peer, &late_frags[0], t_past_grace).is_none());
        assert!(ep.on_datagram(peer, &late_frags[1], t_past_grace).is_none());
        assert!(
            ep.peers.get(&peer).unwrap().prev_frag_rx_key.is_none(),
            "prev_frag_rx_key must be zeroized and purged past 5s grace"
        );
    }

    #[test]
    fn receive_thread_clears_so_rcvtimeo_and_delivers_every_packet_across_50ms_boundary() {
        let mut rx = DatagramEndpoint::bind_loopback(1, Duration::from_millis(20)).unwrap();
        rx.spawn_receive_thread().unwrap();
        // Calling `set_read_timeout` while the receive thread is running must ONLY update the
        // queue pop timeout and NEVER re-arm `SO_RCVTIMEO` on the OS UDP socket.
        rx.set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        assert_eq!(rx.socket.read_timeout().unwrap(), None);

        let mut tx = DatagramEndpoint::bind_loopback(2, Duration::from_millis(20)).unwrap();
        let target = rx.local_addr();
        for round in 0..20u8 {
            // Pace sends across the historical 50ms `SO_RCVTIMEO` boundary where Windows `afd.sys`
            // previously cancelled pending IRPs and silently dropped Packet #0.
            thread::sleep(Duration::from_millis(48 + u64::from(round % 5)));
            for seq in 0..3u8 {
                tx.send_1rtt_raw(target, ChannelTag::P2pHandshake, &[round, seq])
                    .unwrap();
            }
            let mut got = Vec::with_capacity(3);
            let deadline = Instant::now() + Duration::from_secs(2);
            while got.len() < 3 && Instant::now() < deadline {
                if let Ok((_, pkt)) = rx.recv_packet() {
                    got.push(pkt.frame.payload);
                }
            }
            assert_eq!(
                got,
                vec![vec![round, 0], vec![round, 1], vec![round, 2]],
                "round {round} must deliver all 3 packets with zero SO_RCVTIMEO drops"
            );
        }
        // Dropping `rx` must wake and exit the receive thread cleanly without hanging.
        drop(rx);
    }
}
