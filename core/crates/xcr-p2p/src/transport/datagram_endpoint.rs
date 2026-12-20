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

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};
use std::{io, thread};

use crate::kademlia_table::{SubnetBucket, subnet_bucket};
use crate::transport::fragments::{
    FRAG_AUTH_MAGIC, FRAG_MAGIC, FragmentCookies, FragmentHeader, MAX_DATAGRAM_BYTES,
    REASSEMBLY_TIMEOUT, Reassembler, ReassemblyTier, canonical_peer_addr, fragment_message_id,
    send_packet, send_packet_authenticated, send_to_peer, verify_authenticated_fragment,
};
use crate::transport::retry_cookie::{
    PREAUTH_RETRY_COOKIE_CHALLENGE_SLACK, PREAUTH_RPC_RESPONSE_AMPLIFICATION, PreauthByteCount,
    PreauthSend, StatelessCookieGuard, decode_cookie_reply, decode_cookie_request,
    encode_cookie_reply, encode_cookie_request,
};
use crate::transport::session::PeerSession;
use crate::transport::xq02_header::{Xq02Header, write_quic_header};
use crate::transport::{
    COOKIE_ROTATION_WINDOW, HEADER_LEN, MAX_PREAUTH_COOKIES, MAX_TRACKED_PEERS,
};
use crate::{ChannelTag, WireFrame};
use xcr_wire_protocol::transport_frame::{
    datagrams_on_wire, derive_xqf3_directional_keys, derive_xqf3_key, packet_channel,
    xq02_packet_len,
};

/// UDP endpoint sending and receiving 1-RTT datagrams, fragmented when they don't fit one.
pub struct DatagramEndpoint {
    pub(super) socket: UdpSocket,
    local_addr: SocketAddr,
    connection_id: u64,
    pub(super) peers: HashMap<SocketAddr, PeerSession>,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    next_fragment_id: u64,
    pub(crate) reassembler: Reassembler,
    pub(super) cookie_guard: StatelessCookieGuard,
    /// Bytes received and sent per address until that address finishes the handshake.
    /// Evicted with the peer slot, and dropped when the handshake completes. Not handshake state.
    preauth_bytes: HashMap<SocketAddr, PreauthBytes>,
    /// Non-loopback RPC callers that have proven return-routability by echoing a valid cookie
    /// within [`COOKIE_ROTATION_WINDOW`], tracked outside `self.peers` so RPC clients never
    /// allocate P2P peer slots (`H-2`, `M-1`).
    verified_rpc_cookies: HashMap<SocketAddr, Instant>,
    /// Fixed-cap LRU cache (`<= MAX_PREAUTH_COOKIES = 2,048`) strictly isolated for OUTBOUND
    /// handshakes/dials initiated by this node (`[S3-07]`). Inbound SYN/cookie floods NEVER
    /// allocate into or evict entries from this cache.
    pub(super) outbound_preauth_cookies: PreauthCookieCache,
    /// Fixed-cap per-subnet-fair LRU cache (`<= MAX_PREAUTH_COOKIES = 2,048`, `<= 4` per `/24`
    /// IPv4 or `/56` IPv6) strictly isolated for INBOUND unauthenticated cookie exchanges
    /// (`[S3-07]`, `[S3-12]`).
    pub(super) inbound_preauth_cookies: PreauthCookieCache,
    /// Shared peer priority registry read by the background receive thread to route incoming UDP
    /// datagrams directly into `Committee > Established > Unauthenticated` queues (`[S3-14]`).
    peer_priorities: Arc<RwLock<HashMap<SocketAddr, ReceivePriority>>>,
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
    pub(super) packet: Vec<u8>,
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
/// `/24` IPv4 or `/56` IPv6 subnet (`[S3-07]`, `[S3-12]`).
pub const MAX_INBOUND_COOKIES_PER_SUBNET: usize = 4;

/// O(1) amortized fixed-capacity LRU cache for unauthenticated return-routability cookies, with
/// optional per-subnet (`/24` IPv4 / `/56` IPv6) fairness cap for inbound traffic (`C-5`, `[S3-07]`).
pub(super) struct PreauthCookieCache {
    entries: HashMap<SocketAddr, PreauthCookieEntry>,
    order: VecDeque<(SocketAddr, u64)>,
    per_subnet: HashMap<SubnetBucket, VecDeque<(SocketAddr, u64)>>,
    per_subnet_cap: Option<usize>,
    next_gen: u64,
    cap: usize,
}

impl PreauthCookieCache {
    fn new(cap: usize, per_subnet_cap: Option<usize>) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            per_subnet: HashMap::new(),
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

    fn remove_from_subnet_index(&mut self, addr: SocketAddr) {
        let sb = subnet_bucket(&addr.ip());
        if sb != SubnetBucket::Loopback
            && let Some(q) = self.per_subnet.get_mut(&sb)
        {
            q.retain(|&(a, _)| a != addr);
            if q.is_empty() {
                self.per_subnet.remove(&sb);
            }
        }
    }

    fn enforce_subnet_cap(&mut self, peer: SocketAddr) {
        let Some(sub_cap) = self.per_subnet_cap else {
            return;
        };
        if self.entries.contains_key(&peer) {
            return;
        }
        let sb = subnet_bucket(&peer.ip());
        if sb == SubnetBucket::Loopback {
            return;
        }
        let Some(q) = self.per_subnet.get_mut(&sb) else {
            return;
        };
        // Prune stale tombstones from head first, then count live entries in this subnet.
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
            }
        }
        if q.is_empty() {
            self.per_subnet.remove(&sb);
        }
    }

    fn record_subnet(&mut self, peer: SocketAddr, seq: u64) {
        if self.per_subnet_cap.is_none() {
            return;
        }
        let sb = subnet_bucket(&peer.ip());
        if sb == SubnetBucket::Loopback {
            return;
        }
        let q = self.per_subnet.entry(sb).or_default();
        q.retain(|&(a, _)| a != peer);
        q.push_back((peer, seq));
    }

    fn evict_if_full(&mut self) {
        while self.entries.len() > self.cap {
            let Some((addr, seq)) = self.order.pop_front() else {
                if let Some(&k) = self.entries.keys().next() {
                    self.entries.remove(&k);
                    self.remove_from_subnet_index(k);
                } else {
                    break;
                }
                continue;
            };
            if self.entries.get(&addr).is_some_and(|e| e.generation == seq) {
                self.entries.remove(&addr);
                self.remove_from_subnet_index(addr);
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
            self.remove_from_subnet_index(*peer);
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
        self.enforce_subnet_cap(peer);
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
        self.record_subnet(peer, seq);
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
        self.enforce_subnet_cap(peer);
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
        self.record_subnet(peer, seq);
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

struct PriorityQueueInner {
    committee: VecDeque<(Vec<u8>, SocketAddr)>,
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
                committee: VecDeque::new(),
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
        let was_empty = guard.committee.is_empty()
            && guard.established.is_empty()
            && guard.unauthenticated.is_empty();
        let pushed = match priority {
            ReceivePriority::Committee => {
                if guard.committee.len() < COMMITTEE_RECEIVE_QUEUE_DATAGRAMS {
                    guard.committee.push_back((datagram, src));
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

    fn pop_highest_locked(guard: &mut PriorityQueueInner) -> Option<(Vec<u8>, SocketAddr)> {
        guard
            .committee
            .pop_front()
            .or_else(|| guard.established.pop_front())
            .or_else(|| guard.unauthenticated.pop_front())
    }

    fn try_pop(&self, committee_only: bool) -> Option<(Vec<u8>, SocketAddr)> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let item = if committee_only {
            guard.committee.pop_front()
        } else {
            Self::pop_highest_locked(&mut guard)
        };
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
            committee_queued: guard.committee.len(),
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
}

impl Drop for ReceiveThread {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.queue.close();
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
        // The clone shares the socket: its timeout only bounds how long the thread takes to
        // notice that it should stop.
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        let queue = Arc::new(PriorityReceiveQueue::new());
        let stop = Arc::new(AtomicBool::new(false));
        let (thread_queue, thread_stop, thread_priorities) = (
            Arc::clone(&queue),
            Arc::clone(&stop),
            Arc::clone(&self.peer_priorities),
        );
        thread::Builder::new()
            .name("xcr-udp-recv".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; 65_535];
                while !thread_stop.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            // Drop oversized datagrams before copying onto any queue.
                            if len == 0 || len > MAX_DATAGRAM_BYTES {
                                continue;
                            }
                            let src = canonical_peer_addr(src);
                            let priority = thread_priorities
                                .read()
                                .ok()
                                .and_then(|map| map.get(&src).copied())
                                .unwrap_or(ReceivePriority::Unauthenticated);
                            let _ = thread_queue.push(priority, buf[..len].to_vec(), src);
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

    /// Drains ALL queued `Committee` datagrams first (unbounded by non-committee batch caps)
    /// followed by up to `max_non_committee` `Established`/`Unauthenticated` datagrams (`[S3-14]`).
    pub fn drain_pending_packets(
        &mut self,
        max_non_committee: usize,
    ) -> Vec<(SocketAddr, Xq02Header)> {
        let mut out = Vec::new();
        let Some(queue) = self.receiver.as_ref().map(|r| Arc::clone(&r.queue)) else {
            return out;
        };
        // Phase 1: Drain EVERY waiting Committee datagram first so consensus BFT traffic is never
        // starved by volumetric non-committee floods.
        while let Some((datagram, src)) = queue.try_pop(true) {
            let now = Instant::now();
            if let Some(pkt) = self.on_datagram(src, &datagram, now) {
                if let Some(session) = self.peers.get_mut(&src) {
                    session.last_active = now;
                }
                out.push((src, pkt));
            }
        }
        // Phase 2: Drain up to `max_non_committee` remaining datagrams in `Committee > Established
        // > Unauthenticated` order.
        let mut processed = 0usize;
        while processed < max_non_committee {
            let Some((datagram, src)) = queue.try_pop(false) else {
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
            // Random start so fragments from before a restart can't be mistaken for new ones.
            next_fragment_id: {
                let mut b = [0u8; 8];
                xcr_crypto::os_random_fill(&mut b);
                u64::from_le_bytes(b)
            },
            reassembler: Reassembler::default(),
            cookie_guard: StatelessCookieGuard::new(),
            preauth_bytes: HashMap::new(),
            verified_rpc_cookies: HashMap::new(),
            outbound_preauth_cookies: PreauthCookieCache::new(MAX_PREAUTH_COOKIES, None),
            inbound_preauth_cookies: PreauthCookieCache::new(
                MAX_PREAUTH_COOKIES,
                Some(MAX_INBOUND_COOKIES_PER_SUBNET),
            ),
            peer_priorities: Arc::new(RwLock::new(HashMap::new())),
            next_unauth_seq: 0,
            retry_stash: VecDeque::new(),
            receiver: None,
        })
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
    pub const fn cookie_guard(&self) -> &StatelessCookieGuard {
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

    /// Records that `peer` proved return-routability by echoing a valid RPC cookie (`H-2`),
    /// lifting the pre-auth amplification cap for `ClientRpcResponse` during the cookie window
    /// without inserting an unauthenticated entry into `self.peers`.
    pub fn note_rpc_cookie_verified(&mut self, peer: SocketAddr) {
        let peer = canonical_peer_addr(peer);
        let now = Instant::now();
        if !self.verified_rpc_cookies.contains_key(&peer)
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
        self.verified_rpc_cookies.insert(peer, now);
    }

    fn is_rpc_cookie_verified(&self, peer: &SocketAddr) -> bool {
        self.verified_rpc_cookies
            .get(peer)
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
    /// most once per [`COOKIE_REQUEST_INTERVAL`]. The answer is taken in by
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
                packet: packet.to_vec(),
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
        let priority = self.peers.get(&peer).and_then(|s| {
            if s.committee {
                Some(ReceivePriority::Committee)
            } else if s.established {
                Some(ReceivePriority::Established)
            } else {
                None
            }
        });
        if let Ok(mut map) = self.peer_priorities.write() {
            if let Some(p) = priority {
                map.insert(peer, p);
            } else {
                map.remove(&peer);
            }
        }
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
            self.preauth_bytes.remove(&peer);
        }
        self.sync_peer_priority(peer);
        self.retry_stash.retain(|p| p.peer != peer);
    }

    /// Binds a secret 256-bit `SessionCipher` secret (`session_id`) to `peer` with directional
    /// `XQF3` fragment MAC keys (`i2r` / `r2i`) and a fresh sliding `message_id` replay window
    /// (`NODE-04`, `M-1`), defeating both off-path spoofing and on-path fragment reflection/replay.
    pub fn set_peer_session_keys(
        &mut self,
        peer: SocketAddr,
        session_secret: [u8; 32],
        is_initiator: bool,
    ) {
        let (tx_key, rx_key) = derive_xqf3_directional_keys(&session_secret, is_initiator);
        self.install_peer_frag_keys(peer, tx_key, rx_key);
    }

    /// Binds a secret 256-bit `SessionCipher` secret (`session_id`) to `peer` so all multi-datagram
    /// P2P payloads use per-fragment authenticated `XQF3` MACs verified before `Reassembler`
    /// insertion (`NODE-04`), defeating blind off-path IP-spoofed fragment eviction attacks.
    ///
    /// Prefer [`Self::set_peer_session_keys`] when the initiator/responder direction is known.
    pub fn set_peer_session_key(&mut self, peer: SocketAddr, session_secret: [u8; 32]) {
        let frag_key = derive_xqf3_key(&session_secret);
        self.install_peer_frag_keys(peer, frag_key, frag_key);
    }

    fn install_peer_frag_keys(&mut self, peer: SocketAddr, tx_key: [u8; 32], rx_key: [u8; 32]) {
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
            session.reset_guard(now);
            session.frag_tx_key = Some(tx_key);
            session.frag_rx_key = Some(rx_key);
            session.frag_replay = Default::default();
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
            session.reset_guard(now);
            session.frag_tx_key = Some(tx_key);
            session.frag_rx_key = Some(rx_key);
            session.frag_replay = Default::default();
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
            self.preauth_bytes.remove(&peer);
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
            session.frag_tx_key = None;
            session.frag_rx_key = None;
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
            self.preauth_bytes.remove(&evict_addr);
            if let Ok(mut map) = self.peer_priorities.write() {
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

    /// Oldest pre-auth counter. When `spare_slots_first` is set, peer-table slots are kept
    /// and an address that is only a counter is dropped first.
    fn oldest_preauth(&self, spare_slots_first: bool) -> Option<SocketAddr> {
        self.preauth_bytes
            .iter()
            .filter(|(addr, _)| !spare_slots_first || !self.peers.contains_key(addr))
            .min_by_key(|(_, budget)| budget.touched)
            .map(|(addr, _)| *addr)
    }

    fn ensure_preauth(&mut self, peer: SocketAddr, now: Instant) {
        let peer = canonical_peer_addr(peer);
        if self.preauth_bytes.contains_key(&peer) {
            if let Some(budget) = self.preauth_bytes.get_mut(&peer) {
                budget.touched = now;
            }
            return;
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
            peer,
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
        if let Some(budget) = self.preauth_bytes.get_mut(&src) {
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
            .get_mut(&src)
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
        let Some(budget) = self.preauth_bytes.get_mut(&peer) else {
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
        let Some(budget) = self.preauth_bytes.get_mut(&peer) else {
            return false;
        };
        let min_valid_rpc_wire = xq02_packet_len(1).unwrap_or(40) as u64;
        // `NodeRpcResponse::RetryWithCookie` encodes as `[105, cookie: 8 bytes]` (9 bytes payload).
        let is_retry_cookie = payload.len() == 9 && payload[0] == 105;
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

        let use_session_frag_auth = self.tx_buf.len() > MAX_DATAGRAM_BYTES
            && !matches!(
                channel,
                ChannelTag::P2pHandshake
                    | ChannelTag::ClientRpcRequest
                    | ChannelTag::ClientRpcResponse
            )
            && self.peers.get(&peer).and_then(|s| s.frag_tx_key).is_some();

        if use_session_frag_auth {
            let frag_key = self
                .peers
                .get(&peer)
                .and_then(|s| s.frag_tx_key)
                .expect("checked Some");
            send_packet_authenticated(
                &self.socket,
                self.local_addr.is_ipv6(),
                &mut self.next_fragment_id,
                &self.tx_buf,
                peer,
                &frag_key,
            )?;
            return Ok(pkt_num);
        }

        let cookies = if self.tx_buf.len() > MAX_DATAGRAM_BYTES {
            if !self.is_known_peer(&peer) || self.peer_cookie(&peer).is_none() {
                let packet = std::mem::take(&mut self.tx_buf);
                self.stash_for_retry(peer, &packet, now);
                self.tx_buf = packet;
            }
            self.fragment_cookies(peer)
        } else {
            FragmentCookies::default()
        };
        let send_result = send_packet(
            &self.socket,
            self.local_addr.is_ipv6(),
            &mut self.next_fragment_id,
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
            let frag_key = {
                let session = self.peers.get(&src)?;
                if session.frag_replay.is_replayed(msg_id) {
                    return None;
                }
                session.frag_rx_key?
            };
            if !verify_authenticated_fragment(datagram, &frag_key) {
                return None;
            }
            let tier = if self.is_committee_peer(&src) {
                ReassemblyTier::Committee
            } else {
                ReassemblyTier::Established
            };
            let packet = self.reassembler.absorb_tiered(src, tier, datagram, now)?;
            if let Some(session) = self.peers.get_mut(&src) {
                session.frag_replay.mark_completed(msg_id);
            }
            return Xq02Header::decode(&packet);
        }
        if datagram.starts_with(&FRAG_MAGIC) {
            let header = FragmentHeader::parse(datagram)?;
            let has_session_key = self
                .peers
                .get(&src)
                .is_some_and(|s| s.frag_rx_key.is_some());
            if has_session_key {
                // `NODE-04`: Once `src` has an active `SessionCipher` (`XQF3`), unauthenticated
                // `XQF2` datagrams without a valid return-routability cookie are dropped before
                // touching `Reassembler`, and cookie-verified `XQF2` datagrams (e.g. re-handshake
                // or co-hosted RPC) use `Unauthenticated` so they can never evict committee or
                // established pools.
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
                self.store_send_cookie(src, header.cookies.ret, now);
                let packet = self.reassembler.absorb_tiered(
                    src,
                    ReassemblyTier::Unauthenticated,
                    datagram,
                    now,
                )?;
                return Xq02Header::decode(&packet);
            }
            let known = self.is_known_peer(&src);
            let stored = self.stored_send_cookie(&src);
            if !known || stored != Some(header.cookies.ret) {
                if self
                    .cookie_guard
                    .verify_cookie_at(src, &header.cookies.echo, now)
                {
                    self.note_rpc_cookie_verified(src);
                    if stored != Some(header.cookies.ret) {
                        self.store_send_cookie(src, header.cookies.ret, now);
                    }
                } else if !known {
                    if header.index == 0 && datagram.len() == MAX_DATAGRAM_BYTES {
                        self.send_retry_cookie(src, header.cookies.ret, now);
                    }
                    return None;
                }
            }
            let tier = if known && self.is_committee_peer(&src) {
                ReassemblyTier::Committee
            } else if known {
                ReassemblyTier::Established
            } else {
                ReassemblyTier::Unauthenticated
            };
            let packet = self.reassembler.absorb_tiered(src, tier, datagram, now)?;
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
            let _ = send_packet(
                &self.socket,
                self.local_addr.is_ipv6(),
                &mut self.next_fragment_id,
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
        assert!(ep.preauth_bytes.contains_key(&src));
        assert!(
            ep.send_1rtt_raw(src, ChannelTag::P2pHandshake, &vec![0u8; 2_000])
                .is_err()
        );
        ep.mark_peer_authenticated(src);
        assert!(!ep.preauth_bytes.contains_key(&src));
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
        assert!(ep.preauth_bytes.contains_key(&victim));
        ep.peers.insert(victim, PeerSession::new(Instant::now()));
        thread::sleep(Duration::from_millis(20));
        for i in 0..MAX_TRACKED_PEERS {
            let addr = SocketAddr::from(([198, 51, 100, 41], 1_000 + i as u16));
            ep.peers.insert(addr, PeerSession::new(Instant::now()));
        }
        let newcomer: SocketAddr = "198.51.100.42:9".parse().unwrap();
        assert!(ep.ensure_peer_capacity(newcomer));
        assert!(!ep.peers.contains_key(&victim));
        assert!(!ep.preauth_bytes.contains_key(&victim));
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
}
