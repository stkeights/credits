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

//! **A wallet's own list of nodes.**
//!
//! A wallet that doesn't run a node (Credits Mobile, the command line, Credits Desktop while it
//! isn't earning) still shouldn't depend on any particular server. It keeps its own list:
//!
//! - **Introductions from several places.** Nodes it already knows, nodes on the same network,
//!   nodes added by hand, and only then the built-in list. Each is asked for peers
//!   ([`NodeRpcRequest::GetPeers`]); no one introducer supplies more than a few, and no network
//!   range more than a couple, so a single bad node can't surround the wallet with its friends.
//! - **Built-in nodes only introduce.** Requests go to the nodes the wallet was introduced to;
//!   a built-in node is used for requests only while nothing else is known.
//! - **A second opinion.** [`PeerBook::second_opinion`] picks a node from a different range,
//!   introduced by someone else, to check an answer against.
//! - **Saved.** The list is written to a file, so the next start needs no introductions at all.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::kademlia_table::{is_public_ip, subnet_bucket, varied_sample};
use crate::rpc::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use crate::{ChannelTag, DatagramEndpoint};

/// Where a wallet heard of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSource {
    /// Built into the app: for introductions only.
    BuiltIn,
    /// Added by the user (typed or scanned).
    AddedByHand,
    /// Found on the same local network.
    Nearby,
    /// Introduced by the node at this address.
    IntroducedBy(SocketAddr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WalletPeer {
    addr: SocketAddr,
    source: PeerSource,
    /// Failures in a row; a node that fails [`DROP_AFTER_FAILURES`] times is forgotten (unless
    /// built in or added by hand).
    failures: u32,
}

/// Enough peers that no introduction is needed.
pub const ENOUGH_PEERS: usize = 6;
/// Most peers kept.
const MAX_PEERS: usize = 64;
/// Most peers taken from one introducer at a time.
const PER_INTRODUCER: usize = 8;
/// Most public peers from one network range.
const PER_RANGE: usize = 2;
/// Most introducers asked at a time.
const INTRODUCERS: usize = 3;
const DROP_AFTER_FAILURES: u32 = 3;
/// Hard cap on peer-book file size read from disk (`64 KiB`, `10 F-13`).
const MAX_PEER_BOOK_FILE_BYTES: u64 = 64 * 1024;
/// Maximum concurrent DNS host specs resolved per bootstrap call (`10 F-13`).
const MAX_DNS_BOOTSTRAP_JOBS: usize = 16;
/// Global cap on live background DNS resolver threads across concurrent callers (`10 F-13`).
const MAX_ACTIVE_DNS_WORKERS: usize = 32;
static ACTIVE_DNS_WORKERS: AtomicUsize = AtomicUsize::new(0);

struct DnsWorkerGuard;

impl Drop for DnsWorkerGuard {
    fn drop(&mut self) {
        ACTIVE_DNS_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn read_bounded_utf8(path: &std::path::Path, max_bytes: u64) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut raw = Vec::with_capacity((meta.len() as usize).min(max_bytes as usize));
    file.take(max_bytes + 1).read_to_end(&mut raw).ok()?;
    if raw.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(raw).ok()
}

/// A wallet's list of nodes on one network. Not shared between threads by itself: wrap it in a
/// mutex where several need it.
#[derive(Clone, Debug)]
pub struct PeerBook {
    file: Option<PathBuf>,
    built_in: Vec<SocketAddr>,
    peers: Vec<WalletPeer>,
    current: Option<SocketAddr>,
}

impl PeerBook {
    /// The list saved in `file` (if any), with `built_in` for introductions. With no file the
    /// list lives only in memory.
    pub fn open(file: Option<PathBuf>, built_in: &[SocketAddr]) -> Self {
        let canonical_built_in: Vec<SocketAddr> = built_in
            .iter()
            .map(|&a| crate::canonical_peer_addr(a))
            .filter(crate::transport::is_unicast_peer)
            .collect();
        let mut book = Self {
            file,
            built_in: canonical_built_in.clone(),
            peers: Vec::new(),
            current: None,
        };
        if let Some(text) = book
            .file
            .as_ref()
            .and_then(|f| read_bounded_utf8(f, MAX_PEER_BOOK_FILE_BYTES))
        {
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                let (Some(addr), source) =
                    (parts.next().and_then(|a| a.parse().ok()), parts.next())
                else {
                    continue;
                };
                let source = match source {
                    Some("hand") => PeerSource::AddedByHand,
                    Some("nearby") => PeerSource::Nearby,
                    Some(by) => by
                        .strip_prefix("via=")
                        .and_then(|a| a.parse::<SocketAddr>().ok())
                        .map(crate::canonical_peer_addr)
                        .filter(crate::transport::is_unicast_peer)
                        .map_or(PeerSource::Nearby, PeerSource::IntroducedBy),
                    None => PeerSource::Nearby,
                };
                book.insert(addr, source);
            }
        }
        for addr in canonical_built_in {
            book.insert(addr, PeerSource::BuiltIn);
        }
        book
    }

    fn insert(&mut self, addr: SocketAddr, source: PeerSource) -> bool {
        let addr = crate::canonical_peer_addr(addr);
        if !crate::transport::is_unicast_peer(&addr) {
            return false;
        }
        let source = match source {
            PeerSource::IntroducedBy(by) => {
                PeerSource::IntroducedBy(crate::canonical_peer_addr(by))
            }
            other => other,
        };
        if let Some(p) = self.peers.iter_mut().find(|p| p.addr == addr) {
            // Being added by hand outranks any other way of hearing of a node.
            if source == PeerSource::AddedByHand {
                p.source = source;
            }
            return false;
        }
        if self.peers.len() >= MAX_PEERS && source != PeerSource::AddedByHand {
            return false;
        }
        self.peers.push(WalletPeer {
            addr,
            source,
            failures: 0,
        });
        true
    }

    /// Adds a node the user typed or scanned. It's kept even after failures.
    pub fn add_by_hand(&mut self, addr: SocketAddr) {
        self.insert(addr, PeerSource::AddedByHand);
        self.save();
    }

    /// Adds a node found on the same local network.
    pub fn add_nearby(&mut self, addr: SocketAddr) {
        if self.insert(addr, PeerSource::Nearby) {
            self.save();
        }
    }

    /// Every node on the list, built-in ones last.
    pub fn known(&self) -> Vec<(SocketAddr, PeerSource)> {
        let mut out: Vec<_> = self.peers.iter().map(|p| (p.addr, p.source)).collect();
        out.sort_by_key(|(_, s)| *s == PeerSource::BuiltIn);
        out
    }

    fn usable(&self) -> impl Iterator<Item = &WalletPeer> {
        self.peers
            .iter()
            .filter(|p| p.source != PeerSource::BuiltIn && p.failures < DROP_AFTER_FAILURES)
    }

    /// Whether the list is short enough to ask for introductions.
    pub fn needs_introductions(&self) -> bool {
        self.usable().count() < ENOUGH_PEERS
    }

    /// Asks up to `INTRODUCERS` (`3`) nodes for peers with `ask`, nodes already introduced or added
    /// first and the built-in ones last, and keeps a varied few from each answer. Returns how
    /// many new peers it learned.
    pub fn introduce(
        &mut self,
        mut ask: impl FnMut(SocketAddr) -> Option<Vec<SocketAddr>>,
    ) -> usize {
        let mut introducers: Vec<SocketAddr> = self.usable().map(|p| p.addr).collect();
        introducers.extend(self.built_in.iter().copied());
        introducers.dedup();
        let mut learned = 0;
        let mut asked = 0;
        for introducer in introducers {
            if asked >= INTRODUCERS {
                break;
            }
            let Some(offered) = ask(introducer) else {
                self.failed(introducer);
                continue;
            };
            asked += 1;
            self.worked(introducer);
            let mut taken = 0;
            for addr in offered {
                if taken >= PER_INTRODUCER {
                    break;
                }
                // A node on the public internet only hears of public nodes; a few per range.
                if is_public_ip(&introducer.ip()) && !is_public_ip(&addr.ip()) {
                    continue;
                }
                if is_public_ip(&addr.ip()) && self.in_range(&addr) >= PER_RANGE {
                    continue;
                }
                if self.insert(addr, PeerSource::IntroducedBy(introducer)) {
                    taken += 1;
                    learned += 1;
                }
            }
        }
        if learned > 0 {
            self.save();
        }
        learned
    }

    /// [`Self::introduce`], asking over the network.
    pub fn introduce_over_rpc(&mut self, timeout: Duration) -> usize {
        self.introduce(|node| {
            match rpc_call(
                node,
                &NodeRpcRequest::GetPeers {
                    limit: crate::rpc::MAX_PEERS_IN_REPLY as u16,
                },
                timeout,
            ) {
                Ok(NodeRpcResponse::Peers { peers }) => Some(peers),
                _ => None,
            }
        })
    }

    fn in_range(&self, addr: &SocketAddr) -> usize {
        let range = subnet_bucket(&addr.ip());
        self.peers
            .iter()
            .filter(|p| p.source != PeerSource::BuiltIn && subnet_bucket(&p.addr.ip()) == range)
            .count()
    }

    /// The node to send requests to: the one in use if it still works, else one the wallet was
    /// introduced to or added (spread over ranges by `entropy`), else a built-in one.
    pub fn current(&mut self, entropy: &[u8; 32]) -> Option<SocketAddr> {
        if let Some(c) = self.current
            && self.usable().any(|p| p.addr == c)
        {
            return Some(c);
        }
        let candidates: Vec<SocketAddr> = self.usable().map(|p| p.addr).collect();
        let pick = varied_sample(&candidates, 1, None, entropy)
            .first()
            .copied()
            .or_else(|| self.built_in.first().copied());
        self.current = pick;
        pick
    }

    /// A node to check an answer from `than` against: introduced by someone else and in another
    /// network range where possible.
    pub fn second_opinion(&self, than: SocketAddr, entropy: &[u8; 32]) -> Option<SocketAddr> {
        let than = crate::canonical_peer_addr(than);
        let source_of = |a: SocketAddr| self.peers.iter().find(|p| p.addr == a).map(|p| p.source);
        let than_source = source_of(than);
        let than_range = subnet_bucket(&than.ip());
        let others: Vec<&WalletPeer> = self
            .usable()
            .filter(|p| p.addr != than && p.addr != than_source_addr(than_source))
            .collect();
        let best: Vec<SocketAddr> = others
            .iter()
            .filter(|p| {
                Some(p.source) != than_source
                    && (!is_public_ip(&p.addr.ip()) || subnet_bucket(&p.addr.ip()) != than_range)
            })
            .map(|p| p.addr)
            .collect();
        let pool: Vec<SocketAddr> = if best.is_empty() {
            others.iter().map(|p| p.addr).collect()
        } else {
            best
        };
        varied_sample(&pool, 1, None, entropy).first().copied()
    }

    /// `addr` answered.
    pub fn worked(&mut self, addr: SocketAddr) {
        let addr = crate::canonical_peer_addr(addr);
        if let Some(p) = self.peers.iter_mut().find(|p| p.addr == addr) {
            p.failures = 0;
        }
    }

    /// Records that `addr` answered cleanly, clearing its failure count and pinning it as `current`
    /// (for non-built-in peers or when no other usable peer exists). Callers may follow up with
    /// [`Self::save`] to persist.
    pub fn succeeded(&mut self, addr: SocketAddr) {
        let addr = crate::canonical_peer_addr(addr);
        let mut is_non_builtin = false;
        if let Some(p) = self.peers.iter_mut().find(|p| p.addr == addr) {
            p.failures = 0;
            is_non_builtin = p.source != PeerSource::BuiltIn;
        }
        if is_non_builtin || self.usable().next().is_none() {
            self.current = Some(addr);
        }
    }

    /// Returns candidate peers in deterministic failover priority order (`H11`):
    /// 1. The active `current` peer (if still usable).
    /// 2. Remaining usable non-built-in peers, ordered by lowest consecutive failures first and
    ///    shuffled across network ranges using `entropy`.
    /// 3. Set-aside hand-added peers (lowest failures first).
    /// 4. Built-in bootstrap peers (shuffled by `entropy`) as last resort.
    pub fn candidate_peers(&self, entropy: &[u8; 32]) -> Vec<SocketAddr> {
        let mut out = Vec::with_capacity(self.peers.len() + self.built_in.len());
        let mut push_unique = |addr: SocketAddr| {
            if !out.contains(&addr) {
                out.push(addr);
            }
        };

        if let Some(cur) = self.current
            && self.usable().any(|p| p.addr == cur)
        {
            push_unique(cur);
        }

        // Usable non-built-in peers ordered by failure tier (`0`, `1`, ..., `DROP_AFTER_FAILURES - 1`).
        for failures_tier in 0..DROP_AFTER_FAILURES {
            let tier: Vec<SocketAddr> = self
                .usable()
                .filter(|p| p.failures == failures_tier)
                .map(|p| p.addr)
                .collect();
            for addr in varied_sample(&tier, tier.len(), None, entropy) {
                push_unique(addr);
            }
        }

        // Hand-added peers that exceeded `DROP_AFTER_FAILURES` are still retried before built-ins.
        let mut hand_fallback: Vec<(u32, SocketAddr)> = self
            .peers
            .iter()
            .filter(|p| p.source == PeerSource::AddedByHand && p.failures >= DROP_AFTER_FAILURES)
            .map(|p| (p.failures, p.addr))
            .collect();
        hand_fallback.sort_by_key(|(f, _)| *f);
        for (_, addr) in hand_fallback {
            push_unique(addr);
        }

        // Built-in seeds last, shuffled by `entropy`.
        for addr in varied_sample(&self.built_in, self.built_in.len(), None, entropy) {
            push_unique(addr);
        }

        out
    }

    /// `addr` didn't answer, or answered wrongly: move off it, and forget it after a few times
    /// (built-in and hand-added nodes are only set aside).
    pub fn failed(&mut self, addr: SocketAddr) {
        let addr = crate::canonical_peer_addr(addr);
        if self.current == Some(addr) {
            self.current = None;
        }
        let Some(i) = self.peers.iter().position(|p| p.addr == addr) else {
            return;
        };
        self.peers[i].failures += 1;
        let p = &self.peers[i];
        if p.failures >= DROP_AFTER_FAILURES
            && !matches!(p.source, PeerSource::BuiltIn | PeerSource::AddedByHand)
        {
            self.peers.remove(i);
            self.save();
        }
    }

    /// Writes the list (built-in nodes aside) to its file atomically via
    /// [`xcr_secrets::write_owner_only_file`] (exclusive randomized temp + `0600`/owner-only ACL +
    /// `fsync` + durable rename), eliminating predictable `.tmp` race/symlink hazards (`H11`).
    pub fn save(&self) {
        let Some(file) = &self.file else {
            return;
        };
        let text: String = self
            .peers
            .iter()
            .filter(|p| p.source != PeerSource::BuiltIn)
            .map(|p| {
                let source = match p.source {
                    PeerSource::AddedByHand => "hand".to_owned(),
                    PeerSource::Nearby | PeerSource::BuiltIn => "nearby".to_owned(),
                    PeerSource::IntroducedBy(by) => format!("via={by}"),
                };
                format!("{} {source}\n", p.addr)
            })
            .collect();
        let _ = xcr_secrets::write_owner_only_file(file, text.as_bytes());
    }

    /// How many peers each introducer supplied, for display and tests.
    pub fn introduced_counts(&self) -> BTreeMap<SocketAddr, usize> {
        let mut out = BTreeMap::new();
        for p in &self.peers {
            if let PeerSource::IntroducedBy(by) = p.source {
                *out.entry(by).or_insert(0) += 1;
            }
        }
        out
    }
}

/// Maximum LAN nodes returned by a single [`find_nearby_nodes`] broadcast sweep (`M-1`).
pub const MAX_NEARBY_NODES: usize = 32;
/// Maximum UDP packets drained during a single [`find_nearby_nodes`] sweep (`M-1`).
const MAX_NEARBY_RX_PACKETS: usize = 256;
/// Maximum distinct ports probed in a single [`find_nearby_nodes`] sweep.
const MAX_NEARBY_PROBE_PORTS: usize = 16;
/// Maximum unicast `WithCookie` follow-up challenges issued during a single LAN sweep (`10 F-05`).
const MAX_NEARBY_COOKIE_CHALLENGES: usize = MAX_NEARBY_NODES;

/// Outcome of classifying a single LAN discovery reply (`M-1`, `10 F-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NearbyReplyOutcome {
    /// Reject: non-LAN source IP, unprobed port, wrong channel, or unexpected response.
    Reject,
    /// Honest LAN node issued a return-routability cookie challenge (`RetryWithCookie`).
    RetryWithCookie([u8; 8]),
    /// Node replied with `NodeRpcResponse::Peers`.
    Peers,
}

/// Classifies a single LAN discovery reply (`M-1`, `10 F-05`):
/// - Source IP MUST be strictly LAN / RFC 1918 / link-local / loopback (rejects all WAN/public IPs).
/// - Source port MUST be non-zero and match one of the probed `ports`.
/// - Frame MUST use explicit `XQ02`/`XCR1` `ClientRpcResponse` framing carrying either
///   `NodeRpcResponse::Peers` or `NodeRpcResponse::RetryWithCookie`.
pub(crate) fn classify_nearby_reply(
    src: SocketAddr,
    frame: &crate::WireFrame,
    probed_ports: &[u16],
) -> NearbyReplyOutcome {
    let src = crate::canonical_peer_addr(src);
    if src.port() == 0
        || !crate::discovery::is_lan_or_loopback_ip(src.ip())
        || !probed_ports.contains(&src.port())
    {
        return NearbyReplyOutcome::Reject;
    }
    if frame.channel != ChannelTag::ClientRpcResponse {
        return NearbyReplyOutcome::Reject;
    }
    match NodeRpcResponse::decode(&frame.payload) {
        Some(NodeRpcResponse::Peers { .. }) => NearbyReplyOutcome::Peers,
        Some(NodeRpcResponse::RetryWithCookie { cookie }) => {
            NearbyReplyOutcome::RetryWithCookie(cookie)
        }
        _ => NearbyReplyOutcome::Reject,
    }
}

/// Validates a single LAN discovery `Peers` reply (`M-1`).
#[cfg(test)]
pub(crate) fn accept_nearby_reply(
    src: SocketAddr,
    frame: &crate::WireFrame,
    probed_ports: &[u16],
) -> bool {
    classify_nearby_reply(src, frame, probed_ports) == NearbyReplyOutcome::Peers
}

/// Runs the bounded LAN discovery probe/cookie-challenge sweep against `probe_targets`, returning
/// cookie-verified LAN peers ranked ahead of unchallenged LAN replies (`10 F-05`).
fn find_nearby_nodes_with_targets(
    ep: &mut DatagramEndpoint,
    probe_targets: &[SocketAddr],
    probed_ports: &[u16],
    wait: Duration,
) -> Vec<SocketAddr> {
    // Asking for no peers: the answer itself shows a node is there.
    let payload = NodeRpcRequest::GetPeers { limit: 0 }.encode();
    for &target in probe_targets {
        let _ = ep.send_1rtt_raw(target, ChannelTag::ClientRpcRequest, &payload);
    }
    let deadline = std::time::Instant::now() + wait;
    let mut verified_found: Vec<SocketAddr> = Vec::new();
    let mut unchallenged_found: Vec<SocketAddr> = Vec::new();
    let mut challenged: HashSet<SocketAddr> = HashSet::new();
    let mut rx_packets = 0usize;
    while std::time::Instant::now() < deadline
        && verified_found.len() < MAX_NEARBY_NODES
        && rx_packets < MAX_NEARBY_RX_PACKETS
    {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let _ = ep.set_read_timeout(Some(remaining.min(Duration::from_millis(80))));
        let Ok((src, pkt)) = ep.recv_packet() else {
            continue;
        };
        rx_packets += 1;
        let src = crate::canonical_peer_addr(src);
        match classify_nearby_reply(src, &pkt.frame, probed_ports) {
            NearbyReplyOutcome::Reject => {}
            NearbyReplyOutcome::RetryWithCookie(cookie) => {
                // Complete the return-routability challenge once per honest LAN responder
                // (`10 F-05`) so cookie-enforcing LAN nodes are discovered reliably!
                if challenged.len() < MAX_NEARBY_COOKIE_CHALLENGES && challenged.insert(src) {
                    let retry_req = NodeRpcRequest::WithCookie {
                        cookie,
                        inner: Box::new(NodeRpcRequest::GetPeers { limit: 0 }),
                    }
                    .encode();
                    let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcRequest, &retry_req);
                }
            }
            NearbyReplyOutcome::Peers => {
                if challenged.contains(&src) {
                    if !verified_found.contains(&src) {
                        verified_found.push(src);
                    }
                    unchallenged_found.retain(|a| *a != src);
                } else if !verified_found.contains(&src)
                    && !unchallenged_found.contains(&src)
                    && unchallenged_found.len() < MAX_NEARBY_NODES
                {
                    unchallenged_found.push(src);
                }
            }
        }
    }
    // Rank cookie-verified LAN peers strictly ahead of unchallenged LAN replies (`10 F-05`).
    shuffle_addrs(&mut verified_found);
    shuffle_addrs(&mut unchallenged_found);
    verified_found.extend(unchallenged_found);
    verified_found.truncate(MAX_NEARBY_NODES);
    verified_found
}

/// Asks every node on the local network for introductions (an IPv4 broadcast to `ports`),
/// completes `RetryWithCookie` return-routability challenges against honest LAN nodes (`10 F-05`),
/// and returns up to [`MAX_NEARBY_NODES`] LAN/RFC1918/link-local nodes that answered within
/// `wait`, ranking cookie-verified peers ahead of unchallenged replies.
///
/// Uses explicit `XQ02`/`XCR1` `ChannelTag::ClientRpcRequest` framing (`GetPeers { limit: 0 }`)
/// cleanly separated from `ChannelTag::P2p*` mesh traffic and from `LAN_RENDEZVOUS_PORT` (`9509`,
/// `XCL1`/`XCL2` multicast beacons), and strictly rejects non-LAN source IPs (`M-1`).
pub fn find_nearby_nodes(ports: &[u16], wait: Duration) -> Vec<SocketAddr> {
    let probed_ports: Vec<u16> = ports
        .iter()
        .copied()
        .filter(|&p| p != 0)
        .take(MAX_NEARBY_PROBE_PORTS)
        .collect();
    if probed_ports.is_empty() || wait.is_zero() {
        return Vec::new();
    }
    let read_timeout = wait.clamp(Duration::from_millis(10), Duration::from_millis(80));
    let Ok(mut ep) = DatagramEndpoint::bind(
        SocketAddr::from(([0, 0, 0, 0], 0)),
        0xc11e_0002,
        read_timeout,
    ) else {
        return Vec::new();
    };
    if ep.set_broadcast(true).is_err() {
        return Vec::new();
    }
    let targets: Vec<SocketAddr> = probed_ports
        .iter()
        .map(|&port| SocketAddr::from(([255, 255, 255, 255], port)))
        .collect();
    find_nearby_nodes_with_targets(&mut ep, &targets, &probed_ports, wait)
}

/// Shuffles `addrs` in place using OS randomness so fresh installs spread across live peers
/// instead of all dialing index `0` first.
pub fn shuffle_addrs(addrs: &mut [SocketAddr]) {
    if addrs.len() <= 1 {
        return;
    }
    let seed = xcr_crypto::os_random_32();
    let mut state = u64::from_le_bytes([
        seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7],
    ]) ^ u64::from_le_bytes([
        seed[8], seed[9], seed[10], seed[11], seed[12], seed[13], seed[14], seed[15],
    ]) ^ 0x9e37_79b9_7f4a_7c15;
    if state == 0 {
        state = 0x2545_f491_4f6c_dd1d;
    }
    for i in (1..addrs.len()).rev() {
        // xorshift64* mixing for unbiased index selection.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let r = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let j = (r as usize) % (i + 1);
        addrs.swap(i, j);
    }
}

/// Resolves decentralized DNS seed specs and extra operator `XCR_SEED_PEERS` in parallel within
/// `timeout`, shuffles the resolved community addresses, and appends shuffled `fallback_specs`
/// last (deduplicated) so hardcoded IP hints are only last-resort cold-boot fallbacks.
pub fn resolve_bootstrap_specs_bounded(
    dns_specs: &[&str],
    extra_specs: &[String],
    fallback_specs: &[&str],
    timeout: Duration,
) -> Vec<SocketAddr> {
    use std::net::ToSocketAddrs;
    use std::sync::mpsc;
    use std::time::Instant;

    let mut primary_literals = Vec::new();
    let mut dns_jobs = Vec::new();
    for raw in dns_specs
        .iter()
        .copied()
        .chain(extra_specs.iter().map(String::as_str))
    {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(raw_addr) = trimmed.parse::<SocketAddr>() {
            let addr = crate::canonical_peer_addr(raw_addr);
            if crate::transport::is_unicast_peer(&addr) && !primary_literals.contains(&addr) {
                primary_literals.push(addr);
            }
        } else if dns_jobs.len() < MAX_DNS_BOOTSTRAP_JOBS
            && !dns_jobs.iter().any(|s: &String| s == trimmed)
        {
            dns_jobs.push(trimmed.to_owned());
        }
    }

    let mut dns_resolved = Vec::new();
    if !dns_jobs.is_empty() && !timeout.is_zero() {
        let (tx, rx) = mpsc::channel::<(usize, Vec<SocketAddr>)>();
        let mut spawned = 0usize;
        let total_slots = dns_jobs.len();
        for (idx, host_spec) in dns_jobs.into_iter().enumerate() {
            // Bound global live DNS worker threads (`10 F-13`) so stalled resolvers cannot exhaust
            // OS thread quotas.
            let prev = ACTIVE_DNS_WORKERS.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_ACTIVE_DNS_WORKERS {
                ACTIVE_DNS_WORKERS.fetch_sub(1, Ordering::AcqRel);
                break;
            }
            let worker_tx = tx.clone();
            if std::thread::Builder::new()
                .name("xcr-dns".to_owned())
                .spawn(move || {
                    let _guard = DnsWorkerGuard;
                    let addrs = host_spec
                        .to_socket_addrs()
                        .map(|it| {
                            it.map(crate::canonical_peer_addr)
                                .filter(crate::transport::is_unicast_peer)
                                .collect()
                        })
                        .unwrap_or_default();
                    let _ = worker_tx.send((idx, addrs));
                })
                .is_ok()
            {
                spawned += 1;
            } else {
                ACTIVE_DNS_WORKERS.fetch_sub(1, Ordering::AcqRel);
            }
        }
        drop(tx);
        let deadline = Instant::now() + timeout;
        let mut slots: Vec<Option<Vec<SocketAddr>>> = vec![None; total_slots];
        let mut received = 0usize;
        while received < spawned {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            match rx.recv_timeout(deadline - now) {
                Ok((idx, addrs)) => {
                    if idx < slots.len() {
                        slots[idx] = Some(addrs);
                    }
                    received += 1;
                }
                Err(_) => break,
            }
        }
        for addrs in slots.into_iter().flatten() {
            for addr in addrs {
                if !dns_resolved.contains(&addr) {
                    dns_resolved.push(addr);
                }
            }
        }
    }

    for addr in primary_literals {
        if !dns_resolved.contains(&addr) {
            dns_resolved.push(addr);
        }
    }
    shuffle_addrs(&mut dns_resolved);

    let mut fallbacks: Vec<SocketAddr> = fallback_specs
        .iter()
        .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
        .collect();
    shuffle_addrs(&mut fallbacks);

    for addr in fallbacks {
        if !dns_resolved.contains(&addr) {
            dns_resolved.push(addr);
        }
    }
    dns_resolved
}

/// Default UDP ports probed via LAN broadcast (`255.255.255.255`) for `network` (`[CRIT-2]`).
///
/// Mainnet probes BOTH `9500` and `9501` (matching `xcr-console`'s default Mainnet bind `9501`
/// and standalone Mainnet nodes on `9500`, plus `9502`/`9504`), while TestnetBeta probes
/// `9501, 9503, 9505`. All are distinct from the multicast `XCL1`/`XCL2` beacon port
/// [`crate::LAN_RENDEZVOUS_PORT`] (`9509`), and cross-network isolation is cryptographically
/// enforced by `network_id` and `Hello::chain_id_hash`.
pub fn network_lan_discovery_ports(network: xcr_consensus::NetworkProfile) -> &'static [u16] {
    match network {
        xcr_consensus::NetworkProfile::Mainnet => &[9500, 9501, 9502, 9504],
        xcr_consensus::NetworkProfile::TestnetBeta => &[9501, 9503, 9505],
        xcr_consensus::NetworkProfile::LocalDevnet => &[],
    }
}

/// Returns the LAN discovery port list for `network`, appending `active_local_port` (when nonzero
/// and distinct from [`crate::LAN_RENDEZVOUS_PORT`]) so nodes bound to a fallback or custom local
/// port also discover and respond cleanly on the LAN (`[CRIT-2]`).
#[must_use]
pub fn network_lan_discovery_ports_with_local(
    network: xcr_consensus::NetworkProfile,
    active_local_port: Option<u16>,
) -> Vec<u16> {
    let mut ports = network_lan_discovery_ports(network).to_vec();
    if let Some(p) = active_local_port
        && p != 0
        && p != crate::LAN_RENDEZVOUS_PORT
        && !ports.contains(&p)
    {
        ports.push(p);
    }
    ports
}

/// Convenience wrapper around [`find_nearby_nodes`] probing both the canonical ports for
/// `network` (including Mainnet `9500` & `9501`) and `active_local_port` (`[CRIT-2]`).
pub fn find_nearby_nodes_for_network(
    network: xcr_consensus::NetworkProfile,
    active_local_port: Option<u16>,
    wait: Duration,
) -> Vec<SocketAddr> {
    let ports = network_lan_discovery_ports_with_local(network, active_local_port);
    find_nearby_nodes(&ports, wait)
}

/// Discovers peers for `network` without any hardcoded Credits seed servers or Credits DNS domains:
/// 1. Any explicit operator-supplied peers in `XCR_SEED_PEERS` (if set).
/// 2. Live global peers discovered via the ownerless BitTorrent Mainline DHT
///    ([`crate::mainline_dht::find_and_announce_mainline_dht_peers`]).
/// 3. Live peers discovered on the local network via LAN UDP broadcast ([`find_nearby_nodes`]),
///    placed after global DHT peers so an unauthenticated hostile Wi-Fi responder cannot outrank
///    diverse public DHT peers (`10 F-05`).
///
/// Returns empty on `LocalDevnet`.
pub fn resolve_network_bootstrap_peers(
    network: xcr_consensus::NetworkProfile,
    timeout: Duration,
) -> Vec<SocketAddr> {
    if matches!(network, xcr_consensus::NetworkProfile::LocalDevnet) || timeout.is_zero() {
        return Vec::new();
    }
    let deadline = std::time::Instant::now() + timeout;
    let extra: Vec<String> = std::env::var("XCR_SEED_PEERS")
        .ok()
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut peers = if extra.is_empty() {
        Vec::new()
    } else {
        resolve_bootstrap_specs_bounded(&[], &extra, &[], timeout)
    };
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    let lan_wait = remaining.min(Duration::from_millis(500));
    let (dht_peers, nearby_peers) = std::thread::scope(|scope| {
        let lan_handle = scope.spawn(move || {
            if lan_wait.is_zero() {
                Vec::new()
            } else {
                find_nearby_nodes(network_lan_discovery_ports(network), lan_wait)
            }
        });
        let dht = if remaining.is_zero() {
            Vec::new()
        } else {
            crate::mainline_dht::find_and_announce_mainline_dht_peers(network, None, remaining)
        };
        let lan = lan_handle.join().unwrap_or_default();
        (dht, lan)
    });
    for addr in dht_peers {
        if !peers.contains(&addr) {
            peers.push(addr);
        }
    }
    for addr in nearby_peers {
        if !peers.contains(&addr) {
            peers.push(addr);
        }
    }
    peers
}

fn than_source_addr(source: Option<PeerSource>) -> SocketAddr {
    match source {
        // Don't ask the node that introduced the one being checked.
        Some(PeerSource::IntroducedBy(by)) => by,
        _ => SocketAddr::from(([0, 0, 0, 0], 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn built_in_nodes_only_introduce_once_others_are_known() {
        let seed = a("1.1.1.1:9501");
        let mut book = PeerBook::open(None, &[seed]);
        // Nothing else known: the built-in node is all there is.
        assert_eq!(book.current(&[0; 32]), Some(seed));
        assert!(book.needs_introductions());
        let learned = book.introduce(|n| {
            (n == seed).then(|| {
                vec![
                    a("8.8.8.1:9501"),
                    a("9.9.9.1:9501"),
                    a("149.112.112.9:9501"),
                ]
            })
        });
        assert_eq!(learned, 3);
        // From now on requests go to introduced nodes, never the built-in one.
        for i in 0..16u8 {
            let c = book.current(&[i; 32]).unwrap();
            assert_ne!(c, seed);
            book.failed(c);
            book.worked(c);
        }
    }

    #[test]
    fn one_introducer_cannot_fill_the_list() {
        let bad = a("1.1.1.1:9501");
        let mut book = PeerBook::open(None, &[bad]);
        // The introducer offers thirty friends, twenty of them in one /16, plus private
        // addresses a public node has no business handing out.
        book.introduce(|_| {
            let mut v: Vec<SocketAddr> = (0..20)
                .map(|i| SocketAddr::from(([8, 8, 4, i], 9501)))
                .collect();
            v.extend((0..10).map(|i| SocketAddr::from(([167, 172 + i, 2, 1], 9501))));
            v.push(a("10.0.0.5:9501"));
            v.push(a("127.0.0.1:9501"));
            Some(v)
        });
        let got: Vec<SocketAddr> = book
            .known()
            .into_iter()
            .filter(|(_, s)| *s != PeerSource::BuiltIn)
            .map(|(a, _)| a)
            .collect();
        assert!(got.len() <= PER_INTRODUCER, "{got:?}");
        let crowded = got
            .iter()
            .filter(|p| p.to_string().starts_with("8.8."))
            .count();
        assert!(crowded <= PER_RANGE, "{got:?}");
        assert!(got.iter().all(|p| is_public_ip(&p.ip())), "{got:?}");
    }

    #[test]
    fn a_second_opinion_comes_from_someone_else() {
        let (i1, i2) = (a("1.1.1.1:9501"), a("8.8.8.1:9501"));
        let mut book = PeerBook::open(None, &[i1, i2]);
        book.introduce(|n| {
            Some(if n == i1 {
                vec![a("9.9.9.10:9501"), a("9.9.9.11:9501")]
            } else {
                vec![a("149.112.112.10:9501")]
            })
        });
        let checked = a("9.9.9.10:9501");
        for i in 0..8u8 {
            let other = book.second_opinion(checked, &[i; 32]).unwrap();
            // Not the node itself, not its introducer, not its sibling from the same
            // introducer and range.
            assert_eq!(other, a("149.112.112.10:9501"));
        }
    }

    #[test]
    fn the_list_is_saved_and_failing_nodes_are_forgotten() {
        let dir = std::env::temp_dir().join(format!("xcr-wallet-peers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("peers-testnet.txt");
        let seed = a("1.1.1.1:9501");
        let mine = a("8.8.8.77:9501");
        let mut book = PeerBook::open(Some(file.clone()), &[seed]);
        book.add_by_hand(mine);
        book.introduce(|_| Some(vec![a("9.9.9.1:9501")]));
        let reopened = PeerBook::open(Some(file.clone()), &[seed]);
        let known: Vec<_> = reopened.known();
        assert!(known.contains(&(mine, PeerSource::AddedByHand)));
        assert!(known.contains(&(a("9.9.9.1:9501"), PeerSource::IntroducedBy(mine))));
        // Three failures and an introduced node is gone; a hand-added one stays.
        let mut book = reopened;
        for _ in 0..DROP_AFTER_FAILURES {
            book.failed(a("9.9.9.1:9501"));
            book.failed(mine);
        }
        let known: Vec<_> = PeerBook::open(Some(file.clone()), &[seed]).known();
        assert!(!known.iter().any(|(p, _)| *p == a("9.9.9.1:9501")));
        assert!(known.iter().any(|(p, _)| *p == mine));
        // H11: saved peer file is owner-only and leaves no predictable `.tmp` file behind.
        assert!(xcr_secrets::is_owner_only(&file));
        assert!(!file.with_extension("tmp").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_book_candidate_peers_orders_by_priority_and_tracks_succeeded_failed_h11() {
        let seed = a("1.1.1.1:9501");
        let p1 = a("8.8.8.1:9501");
        let p2 = a("9.9.9.1:9501");
        let p3 = a("149.112.112.9:9501");
        let mut book = PeerBook::open(None, &[seed]);
        book.add_by_hand(p1);
        book.introduce(|_| Some(vec![p2, p3]));

        // Pin p2 as succeeded -> p2 must appear first in `candidate_peers`, built-in seed last!
        book.succeeded(p2);
        let cands = book.candidate_peers(&[0x42; 32]);
        assert_eq!(cands.first().copied(), Some(p2));
        assert_eq!(cands.last().copied(), Some(seed));
        assert_eq!(cands.len(), 4);

        // Fail p2 once -> p2 drops behind healthy 0-failure peers (p1, p3), still ahead of seed.
        book.failed(p2);
        let cands_after_fail = book.candidate_peers(&[0x42; 32]);
        assert_ne!(cands_after_fail[0], p2);
        assert_eq!(cands_after_fail.last().copied(), Some(seed));
        let pos_p2 = cands_after_fail.iter().position(|&x| x == p2).unwrap();
        let pos_seed = cands_after_fail.iter().position(|&x| x == seed).unwrap();
        assert!(pos_p2 < pos_seed);
    }

    #[test]
    fn nearby_node_filter_rejects_public_wan_and_separates_network_ports_m1() {
        let peers_frame = crate::WireFrame {
            channel: ChannelTag::ClientRpcResponse,
            payload: NodeRpcResponse::Peers { peers: Vec::new() }.encode(),
        };
        let wrong_channel = crate::WireFrame {
            channel: ChannelTag::ShareDagGossip,
            payload: peers_frame.payload.clone(),
        };
        let wrong_payload = crate::WireFrame {
            channel: ChannelTag::ClientRpcResponse,
            payload: NodeRpcResponse::AckShutdown.encode(),
        };
        let main_ports = network_lan_discovery_ports(xcr_consensus::NetworkProfile::Mainnet);
        let test_ports = network_lan_discovery_ports(xcr_consensus::NetworkProfile::TestnetBeta);

        // Mainnet covers BOTH 9500 and 9501 (`[CRIT-2]` default `xcr-console` Mainnet port), and
        // neither network collides with the multicast beacon port 9509.
        assert!(main_ports.contains(&9500));
        assert!(main_ports.contains(&9501));
        assert!(!main_ports.contains(&crate::LAN_RENDEZVOUS_PORT));
        assert!(!test_ports.contains(&crate::LAN_RENDEZVOUS_PORT));
        let with_custom = network_lan_discovery_ports_with_local(
            xcr_consensus::NetworkProfile::Mainnet,
            Some(9507),
        );
        assert!(with_custom.contains(&9500));
        assert!(with_custom.contains(&9501));
        assert!(with_custom.contains(&9507));

        // RFC 1918 / link-local / loopback sources on a probed port are accepted.
        for ok in [
            "192.168.1.20:9500",
            "192.168.1.21:9501",
            "10.0.0.15:9502",
            "172.16.4.9:9504",
            "169.254.12.34:9500",
            "127.0.0.1:9500",
        ] {
            assert!(
                accept_nearby_reply(ok.parse().unwrap(), &peers_frame, main_ports),
                "expected LAN source accepted: {ok}"
            );
        }

        // Public WAN IPs, wrong ports, and wrong framing/channels are strictly rejected!
        for bad in [
            "8.8.8.8:9500",
            "1.1.1.1:9500",
            "203.0.113.5:9500",
            "100.64.0.1:9500",
            "192.168.1.20:9503", // Unprobed Testnet-only port when probing Mainnet
            "192.168.1.20:0",
        ] {
            assert!(
                !accept_nearby_reply(bad.parse().unwrap(), &peers_frame, main_ports),
                "expected non-LAN/wrong-port source rejected: {bad}"
            );
        }
        assert!(!accept_nearby_reply(
            "192.168.1.20:9500".parse().unwrap(),
            &wrong_channel,
            main_ports
        ));
        assert!(!accept_nearby_reply(
            "192.168.1.20:9500".parse().unwrap(),
            &wrong_payload,
            main_ports
        ));

        // `10 F-05`: `RetryWithCookie` from a LAN node is recognized as a cookie challenge!
        let cookie_frame = crate::WireFrame {
            channel: ChannelTag::ClientRpcResponse,
            payload: NodeRpcResponse::RetryWithCookie { cookie: [0x5a; 8] }.encode(),
        };
        assert_eq!(
            classify_nearby_reply(
                "192.168.1.20:9500".parse().unwrap(),
                &cookie_frame,
                main_ports
            ),
            NearbyReplyOutcome::RetryWithCookie([0x5a; 8])
        );
        // Public WAN `RetryWithCookie` is still rejected!
        assert_eq!(
            classify_nearby_reply("8.8.8.8:9500".parse().unwrap(), &cookie_frame, main_ports),
            NearbyReplyOutcome::Reject
        );
    }

    #[test]
    fn find_nearby_nodes_completes_retry_with_cookie_and_ranks_verified_above_unchallenged_10_f05()
    {
        let mut honest_cookie_node =
            DatagramEndpoint::bind_loopback(0x7001, Duration::from_millis(400)).unwrap();
        let mut unchallenged_node =
            DatagramEndpoint::bind_loopback(0x7002, Duration::from_millis(400)).unwrap();
        let honest_addr = honest_cookie_node.local_addr();
        let unchallenged_addr = unchallenged_node.local_addr();

        let t1 = std::thread::spawn(move || {
            // 1. Initial GetPeers -> reply with `RetryWithCookie` (simulating real wildcard node!).
            let (src1, pkt1) = honest_cookie_node.recv_packet().unwrap();
            assert!(matches!(
                NodeRpcRequest::decode(&pkt1.frame.payload),
                Some(NodeRpcRequest::GetPeers { limit: 0 })
            ));
            let challenge = NodeRpcResponse::RetryWithCookie { cookie: [0x77; 8] }.encode();
            honest_cookie_node
                .send_1rtt_raw(src1, ChannelTag::ClientRpcResponse, &challenge)
                .unwrap();

            // 2. Client completes `WithCookie { cookie: [0x77; 8], GetPeers }` -> reply `Peers`!
            let (src2, pkt2) = honest_cookie_node.recv_packet().unwrap();
            match NodeRpcRequest::decode(&pkt2.frame.payload) {
                Some(NodeRpcRequest::WithCookie { cookie, inner }) => {
                    assert_eq!(cookie, [0x77; 8]);
                    assert!(matches!(*inner, NodeRpcRequest::GetPeers { limit: 0 }));
                }
                other => panic!("expected WithCookie follow-up, got {other:?}"),
            }
            let reply = NodeRpcResponse::Peers { peers: Vec::new() }.encode();
            honest_cookie_node
                .send_1rtt_raw(src2, ChannelTag::ClientRpcResponse, &reply)
                .unwrap();
        });

        let t2 = std::thread::spawn(move || {
            // Unchallenged LAN responder immediately replies `Peers` without cookie challenge.
            let (src, pkt) = unchallenged_node.recv_packet().unwrap();
            assert!(matches!(
                NodeRpcRequest::decode(&pkt.frame.payload),
                Some(NodeRpcRequest::GetPeers { limit: 0 })
            ));
            let reply = NodeRpcResponse::Peers { peers: Vec::new() }.encode();
            unchallenged_node
                .send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &reply)
                .unwrap();
        });

        let mut client =
            DatagramEndpoint::bind_loopback(0x7003, Duration::from_millis(50)).unwrap();
        let probed_ports = [unchallenged_addr.port(), honest_addr.port()];
        let discovered = find_nearby_nodes_with_targets(
            &mut client,
            &[unchallenged_addr, honest_addr],
            &probed_ports,
            Duration::from_millis(350),
        );
        t1.join().unwrap();
        t2.join().unwrap();

        assert_eq!(
            discovered,
            vec![honest_addr, unchallenged_addr],
            "cookie-verified LAN peer MUST be discovered and ranked ahead of unchallenged reply"
        );
    }

    #[test]
    fn peer_book_canonicalizes_and_rejects_non_unicast_addrs_10_f13() {
        let mut book = PeerBook::open(
            None,
            &[
                "0.0.0.0:9501".parse().unwrap(),
                "255.255.255.255:9501".parse().unwrap(),
                "8.8.8.8:0".parse().unwrap(),
                "[::ffff:1.1.1.1]:9501".parse().unwrap(),
            ],
        );
        assert_eq!(
            book.known(),
            vec![("1.1.1.1:9501".parse().unwrap(), PeerSource::BuiltIn)]
        );
        book.add_nearby("239.255.88.67:9509".parse().unwrap());
        book.add_nearby("[::ffff:8.8.8.8]:9501".parse().unwrap());
        book.add_nearby("8.8.8.8:9501".parse().unwrap());
        assert_eq!(
            book.known(),
            vec![
                ("8.8.8.8:9501".parse().unwrap(), PeerSource::Nearby),
                ("1.1.1.1:9501".parse().unwrap(), PeerSource::BuiltIn),
            ]
        );
    }
}
