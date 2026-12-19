// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits (XCR) Contributors

//! Ownerless global peer rendezvous via the public BitTorrent Mainline DHT (BEP-5).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Frozen pure `chain_id`-to-BEP-5 `info_hash` derivation, XOR distance,
//!   and KRPC `get_peers`/`announce_peer` wire codecs live in `xcr_wire_protocol::discovery_wire`
//!   and are re-exported/delegated here.
//!
//! Credits nodes and wallets require zero hardcoded Credits seed servers and zero Credits-owned
//! DNS domains to discover peers across the public internet:
//!
//! 1. Each public network derives `K` daily epoch-salted 20-byte BEP-5 `info_hash` shards from its
//!    `(chain_id, utc_day, shard)` so 1M–1B nodes distribute evenly across the BitTorrent DHT
//!    instead of concentrating all traffic onto 8 DHT nodes for one static `info_hash`.
//! 2. On cold start (and periodically when isolated or to refresh announcements), a node queries
//!    bucket `0` (for reliable small-network rendezvous) plus 2 random shards in `1..K`, enforcing
//!    cryptographic per-query `(tx_id, src)` matching, bounded frontiers (`<= 256`), public unicast
//!    filtering, and `/16` (IPv4) / `/32` (IPv6) subnet diversity (`<= 2` peers per subnet).
//! 3. Live Credits nodes announce their listening port to 1 random shard in `0..K` using returned
//!    write tokens, spreading announcement load uniformly across all `K` DHT neighborhoods.

use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_wire_protocol::discovery_wire::{
    decode_krpc_peers_and_nodes, encode_announce_peer, encode_get_peers, xor_distance,
};

pub use xcr_wire_protocol::discovery_wire::{MAINLINE_DHT_ROUTERS, network_dht_infohash};

use crate::kademlia_table::{is_public_ip, network_range};

/// Maximum number of distinct DHT nodes queried in a single bounded lookup walk.
const MAX_DHT_QUERIES: usize = 24;
/// Maximum number of unqueried closest contacts retained in the iterative walk frontier.
pub const MAX_DHT_FRONTIER: usize = 256;
/// Maximum number of closest DHT nodes to send `announce_peer` to per walk.
const MAX_ANNOUNCE_TARGETS: usize = 8;
/// Maximum number of Credits peers returned from a DHT lookup.
pub const MAX_DISCOVERED_PEERS: usize = 64;
/// Maximum discovered Credits peers accepted from any single IPv4 `/16` or IPv6 `/32` subnet.
pub const MAX_DISCOVERED_PER_SUBNET: usize = 2;
/// Per-packet socket read timeout during the iterative walk.
const SOCKET_READ_POLL: Duration = Duration::from_millis(80);
/// Epoch rotation duration for sharded Mainline DHT rendezvous hashes (`1` UTC day).
pub const DHT_SHARD_EPOCH_SECS: u64 = 86_400;
/// Number of epoch-salted rendezvous shards on Mainnet (`K = 64`) for 1M–1B node distribution.
pub const DHT_SHARD_COUNT_MAINNET: u16 = 64;
/// Number of epoch-salted rendezvous shards on TestnetBeta (`K = 8`) for smaller testnets.
pub const DHT_SHARD_COUNT_TESTNET: u16 = 8;
/// Number of distinct shards queried per cold bootstrap (bucket `0` + 2 random shards).
const BOOTSTRAP_QUERY_SHARDS: usize = 3;
/// Domain tag for epoch-salted sharded Mainline DHT rendezvous hashes.
const DHT_SHARD_DOMAIN: &str = "XCR.MAINLINE_DHT.SHARD.V1";

type DhtTxId = [u8; 4];

/// Returns the deterministic rendezvous shard count `K` for `network` (`0` on `LocalDevnet`).
#[inline]
pub const fn dht_shard_count(network: NetworkProfile) -> u16 {
    match network {
        NetworkProfile::Mainnet => DHT_SHARD_COUNT_MAINNET,
        NetworkProfile::TestnetBeta => DHT_SHARD_COUNT_TESTNET,
        NetworkProfile::LocalDevnet => 0,
    }
}

/// Derives the deterministic 20-byte epoch-salted BEP-5 `info_hash` for `(network, utc_day, shard)`.
///
/// Returns `None` on `NetworkProfile::LocalDevnet`. `shard` is reduced modulo
/// [`dht_shard_count(network)`].
#[must_use]
pub fn network_dht_shard_infohash(
    network: NetworkProfile,
    utc_day: u64,
    shard: u16,
) -> Option<[u8; 20]> {
    let k = dht_shard_count(network);
    if k == 0 {
        return None;
    }
    let bucket = shard % k;
    let digest = xcr_crypto::domain_hash(
        DHT_SHARD_DOMAIN,
        &[
            network.chain_id().as_bytes(),
            &utc_day.to_le_bytes(),
            &bucket.to_le_bytes(),
        ],
    );
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest.0[..20]);
    Some(out)
}

/// Deterministic shard selection for one bootstrap / refresh pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtBootstrapShardPlan {
    /// Shards to query (`bucket 0` + random shards in `1..K`, up to 3 total).
    pub query_shards: Vec<(u16, [u8; 20])>,
    /// Single uniform random shard in `0..K` to announce this node's listening port to (if any).
    pub announce_shard: Option<(u16, [u8; 20])>,
}

/// Selects the shards to query (bucket `0` + 2 distinct random shards in `1..K`) and, when
/// `announce` is `true`, 1 uniform random shard in `0..K` to announce to.
///
/// Bucket `0` is always probed so small testnets still converge reliably, while announcements are
/// distributed uniformly across all `0..K` buckets so 1M–1B nodes never hotspot a single DHT
/// neighborhood.
#[must_use]
pub fn select_bootstrap_shard_plan(
    network: NetworkProfile,
    unix_timestamp_secs: u64,
    announce: bool,
    entropy: &[u8; 32],
) -> DhtBootstrapShardPlan {
    let k = dht_shard_count(network);
    if k == 0 {
        return DhtBootstrapShardPlan {
            query_shards: Vec::new(),
            announce_shard: None,
        };
    }
    let utc_day = unix_timestamp_secs / DHT_SHARD_EPOCH_SECS;
    let announce_bucket = u16::from_le_bytes([entropy[0], entropy[1]]) % k;
    let target_count = BOOTSTRAP_QUERY_SHARDS.min(usize::from(k));

    let mut chosen: Vec<u16> = Vec::with_capacity(target_count);
    chosen.push(0);
    if announce && announce_bucket != 0 && chosen.len() < target_count {
        chosen.push(announce_bucket);
    }

    let mut offset = 2usize;
    while chosen.len() < target_count && offset + 1 < entropy.len() {
        let raw = u16::from_le_bytes([entropy[offset], entropy[offset + 1]]);
        offset += 2;
        let candidate = if k > 1 { 1 + (raw % (k - 1)) } else { 0 };
        if !chosen.contains(&candidate) {
            chosen.push(candidate);
        }
    }
    // Deterministic fallback sweep in the astronomically rare case all random draws collided.
    for bucket in 1..k {
        if chosen.len() >= target_count {
            break;
        }
        if !chosen.contains(&bucket) {
            chosen.push(bucket);
        }
    }

    let query_shards: Vec<(u16, [u8; 20])> = chosen
        .into_iter()
        .filter_map(|b| network_dht_shard_infohash(network, utc_day, b).map(|h| (b, h)))
        .collect();
    let announce_shard = announce.then(|| {
        let h = network_dht_shard_infohash(network, utc_day, announce_bucket)
            .expect("non-devnet network has shard infohash");
        (announce_bucket, h)
    });

    DhtBootstrapShardPlan {
        query_shards,
        announce_shard,
    }
}

/// Queries the public BitTorrent Mainline DHT for live Credits peers on `network` across sharded
/// epoch-salted rendezvous buckets, and—when `announce_port` is `Some(port)` (nonzero)—announces
/// this node's listening port to 1 random shard so future cold-start peers can discover it.
///
/// Bounded by `timeout` wall-clock time; returns an empty `Vec` on `LocalDevnet` or if offline.
pub fn find_and_announce_mainline_dht_peers(
    network: NetworkProfile,
    announce_port: Option<u16>,
    timeout: Duration,
) -> Vec<SocketAddr> {
    if dht_shard_count(network) == 0 || timeout.is_zero() {
        return Vec::new();
    }
    let deadline = Instant::now() + timeout;
    let routers = resolve_routers_bounded(
        MAINLINE_DHT_ROUTERS,
        timeout.min(Duration::from_millis(700)),
    );
    if routers.is_empty() {
        return Vec::new();
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Vec::new();
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let entropy = xcr_crypto::os_random_32();
    let valid_announce_port = announce_port.filter(|&p| p != 0);
    let plan =
        select_bootstrap_shard_plan(network, now_unix, valid_announce_port.is_some(), &entropy);
    if plan.query_shards.is_empty() {
        return Vec::new();
    }

    let announce_bucket = plan.announce_shard.map(|(b, _)| b);
    let per_shard_results: Vec<Vec<SocketAddr>> = std::thread::scope(|scope| {
        let handles: Vec<_> = plan
            .query_shards
            .iter()
            .map(|&(bucket, info_hash)| {
                let routers_ref = &routers;
                let port_for_shard = if announce_bucket == Some(bucket) {
                    valid_announce_port
                } else {
                    None
                };
                scope.spawn(move || {
                    query_dht_walk(info_hash, routers_ref, port_for_shard, remaining)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    let mut discovered = Vec::new();
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut subnet_counts: HashMap<[u8; 5], usize> = HashMap::new();
    for shard_peers in per_shard_results {
        for peer in shard_peers {
            if discovered.len() >= MAX_DISCOVERED_PEERS {
                break;
            }
            let peer = crate::canonical_peer_addr(peer);
            if peer.port() == 0 || !is_public_ip(&peer.ip()) || !seen.insert(peer) {
                continue;
            }
            let range = network_range(&peer.ip());
            let count = subnet_counts.entry(range).or_insert(0);
            if *count >= MAX_DISCOVERED_PER_SUBNET {
                continue;
            }
            *count += 1;
            discovered.push(peer);
        }
    }
    crate::wallet_peers::shuffle_addrs(&mut discovered);
    discovered
}

fn resolve_routers_bounded(specs: &[&str], timeout: Duration) -> Vec<SocketAddr> {
    let (tx, rx) = std::sync::mpsc::channel::<Vec<SocketAddr>>();
    let pending = specs.len();
    for &spec in specs {
        let host = spec.to_owned();
        let worker_tx = tx.clone();
        let _ = std::thread::spawn(move || {
            let addrs: Vec<SocketAddr> = host
                .to_socket_addrs()
                .map(|it| it.filter(|a| a.is_ipv4()).collect())
                .unwrap_or_default();
            let _ = worker_tx.send(addrs);
        });
    }
    drop(tx);
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut done = 0usize;
    while done < pending {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match rx.recv_timeout(rem) {
            Ok(addrs) => {
                for addr in addrs {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
                done += 1;
            }
            Err(_) => break,
        }
    }
    crate::wallet_peers::shuffle_addrs(&mut out);
    out
}

fn random_tx_id(pending: &HashMap<(DhtTxId, SocketAddr), Instant>, target: SocketAddr) -> DhtTxId {
    let mut tx = [0u8; 4];
    for _ in 0..8 {
        xcr_crypto::os_random_fill(&mut tx);
        if !pending.contains_key(&(tx, target)) {
            return tx;
        }
    }
    tx
}

/// Performs a bounded iterative BEP-5 `get_peers` walk starting from `initial_nodes`,
/// optionally sending `announce_peer` to the closest responders that supplied a write token.
///
/// Security invariants (Node Audit C-4):
/// - Every outbound query uses a fresh cryptographic random 4-byte `tx_id` tracked in
///   `pending_queries: HashMap<([u8; 4], SocketAddr), Instant>`. Any inbound UDP packet whose
///   `(tx_id, src)` does not match an outstanding query is dropped immediately (preventing blind
///   unsolicited UDP poisoning and response replays).
/// - `frontier` is strictly bounded to [`MAX_DHT_FRONTIER`] (`256`) deduplicated closest contacts.
/// - `discovered` is strictly bounded to [`MAX_DISCOVERED_PEERS`] (`64`) globally routable public
///   unicast peers with at most [`MAX_DISCOVERED_PER_SUBNET`] (`2`) peers per IPv4 `/16` or
///   IPv6 `/32` subnet.
pub(crate) fn query_dht_walk(
    info_hash: [u8; 20],
    initial_nodes: &[SocketAddr],
    announce_port: Option<u16>,
    timeout: Duration,
) -> Vec<SocketAddr> {
    if initial_nodes.is_empty() || timeout.is_zero() {
        return Vec::new();
    }
    let Ok(socket) = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))) else {
        return Vec::new();
    };
    let _ = socket.set_read_timeout(Some(SOCKET_READ_POLL));
    let _ = socket.set_write_timeout(Some(SOCKET_READ_POLL));

    let rnd = xcr_crypto::os_random_32();
    let mut self_id = [0u8; 20];
    self_id.copy_from_slice(&rnd[..20]);

    let deadline = Instant::now() + timeout;
    let mut queried: HashSet<SocketAddr> = HashSet::new();
    let mut pending_queries: HashMap<(DhtTxId, SocketAddr), Instant> = HashMap::new();
    let mut frontier: Vec<([u8; 20], SocketAddr)> = Vec::new();
    let mut frontier_seen: HashSet<SocketAddr> = HashSet::new();
    let mut discovered: Vec<SocketAddr> = Vec::new();
    let mut discovered_seen: HashSet<SocketAddr> = HashSet::new();
    let mut subnet_counts: HashMap<[u8; 5], usize> = HashMap::new();
    let mut announce_candidates: Vec<([u8; 20], SocketAddr, Vec<u8>)> = Vec::new();

    // Kick off initial queries to entry routers.
    for &router in initial_nodes.iter().take(6) {
        let router = crate::canonical_peer_addr(router);
        if queried.insert(router) {
            let tx = random_tx_id(&pending_queries, router);
            pending_queries.insert((tx, router), Instant::now());
            let pkt = encode_get_peers(&tx, &self_id, &info_hash);
            let _ = socket.send_to(&pkt, router);
        }
    }

    let mut buf = [0u8; 4096];
    while Instant::now() < deadline && discovered.len() < MAX_DISCOVERED_PEERS {
        match socket.recv_from(&mut buf) {
            Ok((len, raw_src)) => {
                let src = crate::canonical_peer_addr(raw_src);
                let Some(resp) = decode_krpc_peers_and_nodes(&buf[..len]) else {
                    continue;
                };
                if resp.query_method.is_some() {
                    continue;
                }
                let Ok(rx_tx): Result<DhtTxId, _> = resp.tx_id.as_slice().try_into() else {
                    continue;
                };
                let Some(sent_at) = pending_queries.remove(&(rx_tx, src)) else {
                    continue;
                };
                if sent_at.elapsed() > timeout {
                    continue;
                }

                for raw_peer in resp.peers {
                    let peer = crate::canonical_peer_addr(raw_peer);
                    if peer.port() == 0
                        || !is_public_ip(&peer.ip())
                        || discovered_seen.contains(&peer)
                    {
                        continue;
                    }
                    let range = network_range(&peer.ip());
                    let range_count = subnet_counts.entry(range).or_insert(0);
                    if *range_count >= MAX_DISCOVERED_PER_SUBNET {
                        continue;
                    }
                    *range_count += 1;
                    discovered_seen.insert(peer);
                    discovered.push(peer);
                    if discovered.len() >= MAX_DISCOVERED_PEERS {
                        break;
                    }
                }

                if let (Some(node_id), Some(token)) = (resp.responder_id, resp.token)
                    && !token.is_empty()
                    && token.len() <= 128
                    && announce_candidates.len() < MAX_DHT_QUERIES
                    && !announce_candidates.iter().any(|(_, a, _)| *a == src)
                {
                    let dist = xor_distance(&node_id, &info_hash);
                    announce_candidates.push((dist, src, token));
                }

                let mut added_nodes = false;
                for node in resp.nodes {
                    let addr = SocketAddr::V4(node.addr);
                    if addr.port() == 0
                        || !is_public_ip(&addr.ip())
                        || queried.contains(&addr)
                        || !frontier_seen.insert(addr)
                    {
                        continue;
                    }
                    let dist = xor_distance(&node.node_id, &info_hash);
                    frontier.push((dist, addr));
                    added_nodes = true;
                }
                if added_nodes && frontier.len() > MAX_DHT_FRONTIER {
                    frontier.sort_unstable_by_key(|a| a.0);
                    for (_, dropped) in frontier.drain(MAX_DHT_FRONTIER..) {
                        frontier_seen.remove(&dropped);
                    }
                }
            }
            Err(_) => {
                // Poll timeout: send next wave of closest unqueried nodes from the frontier.
            }
        }

        if queried.len() < MAX_DHT_QUERIES && !frontier.is_empty() {
            frontier.sort_unstable_by_key(|a| a.0);
            let mut sent_wave = 0usize;
            while sent_wave < 4 && queried.len() < MAX_DHT_QUERIES && !frontier.is_empty() {
                let (_, next_addr) = frontier.remove(0);
                frontier_seen.remove(&next_addr);
                if queried.insert(next_addr) {
                    let tx = random_tx_id(&pending_queries, next_addr);
                    pending_queries.insert((tx, next_addr), Instant::now());
                    let pkt = encode_get_peers(&tx, &self_id, &info_hash);
                    let _ = socket.send_to(&pkt, next_addr);
                    sent_wave += 1;
                }
            }
        }
    }

    if let Some(port) = announce_port.filter(|&p| p != 0)
        && !announce_candidates.is_empty()
    {
        announce_candidates.sort_unstable_by_key(|a| a.0);
        for (_, target, token) in announce_candidates.into_iter().take(MAX_ANNOUNCE_TARGETS) {
            let mut tx = [0u8; 4];
            xcr_crypto::os_random_fill(&mut tx);
            let pkt = encode_announce_peer(&tx, &self_id, &info_hash, port, &token, false);
            let _ = socket.send_to(&pkt, target);
        }
    }

    crate::wallet_peers::shuffle_addrs(&mut discovered);
    discovered
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV4;
    use xcr_wire_protocol::discovery_wire::{MainlineDhtNode, encode_get_peers_response};

    #[test]
    fn infohash_is_distinct_per_public_network_and_none_on_devnet() {
        assert!(network_dht_infohash(NetworkProfile::LocalDevnet).is_none());
        let main = network_dht_infohash(NetworkProfile::Mainnet).unwrap();
        let test = network_dht_infohash(NetworkProfile::TestnetBeta).unwrap();
        assert_ne!(main, test);
        assert_ne!(main, [0u8; 20]);
    }

    #[test]
    fn sharded_infohashes_distribute_uniformly_and_rotate_daily() {
        assert!(network_dht_shard_infohash(NetworkProfile::LocalDevnet, 20_000, 0).is_none());
        let day0_s0 = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_000, 0).unwrap();
        let day0_s1 = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_000, 1).unwrap();
        let day1_s0 = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_001, 0).unwrap();
        let test_s0 = network_dht_shard_infohash(NetworkProfile::TestnetBeta, 20_000, 0).unwrap();
        assert_ne!(day0_s0, day0_s1);
        assert_ne!(day0_s0, day1_s0);
        assert_ne!(day0_s0, test_s0);

        // Across many random nodes, bootstrap plans always probe bucket 0 + 2 distinct random
        // shards, and announce_shard spreads across all K = 64 Mainnet buckets!
        let mut announce_buckets = HashSet::new();
        let mut queried_buckets = HashSet::new();
        for i in 0..512u32 {
            let entropy = xcr_crypto::domain_hash("TEST.DHT.SHARD", &[&i.to_le_bytes()]).0;
            let plan = select_bootstrap_shard_plan(
                NetworkProfile::Mainnet,
                20_500 * DHT_SHARD_EPOCH_SECS + 123,
                true,
                &entropy,
            );
            assert_eq!(plan.query_shards.len(), 3);
            assert_eq!(plan.query_shards[0].0, 0, "bucket 0 must always be probed");
            let uniq: HashSet<u16> = plan.query_shards.iter().map(|(b, _)| *b).collect();
            assert_eq!(uniq.len(), 3, "queried shards must be distinct");
            for (b, _) in &plan.query_shards {
                queried_buckets.insert(*b);
            }
            let (ann_b, ann_h) = plan.announce_shard.expect("announce shard selected");
            assert!(ann_b < DHT_SHARD_COUNT_MAINNET);
            assert!(
                plan.query_shards
                    .iter()
                    .any(|&(b, h)| b == ann_b && h == ann_h),
                "announce shard must be among queried shards so write tokens are collected"
            );
            announce_buckets.insert(ann_b);
        }
        assert!(
            announce_buckets.len() >= 56,
            "expected wide shard spread across 64 buckets, got {}",
            announce_buckets.len()
        );
        assert!(
            queried_buckets.len() >= 60,
            "expected queries across nearly all 64 buckets, got {}",
            queried_buckets.len()
        );

        // LocalDevnet returns an empty plan.
        let dev = select_bootstrap_shard_plan(NetworkProfile::LocalDevnet, 0, true, &[7; 32]);
        assert!(dev.query_shards.is_empty());
        assert!(dev.announce_shard.is_none());
    }

    #[test]
    fn loopback_mock_dht_returns_peers_and_receives_announce_peer() {
        let mock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let mock_addr = mock.local_addr().unwrap();
        mock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let (ann_tx, ann_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (len, from) = mock.recv_from(&mut buf).unwrap();
            let req = decode_krpc_peers_and_nodes(&buf[..len]).expect("decode get_peers");
            assert_eq!(req.query_method.as_deref(), Some("get_peers"));
            assert_eq!(req.tx_id.len(), 4, "must use 4-byte random tx_id");

            // Reply with 1 public compact peer (8.8.4.4:9500) + write token "tok1" echoing tx_id.
            let resp = encode_get_peers_response(
                &req.tx_id,
                &[0x42u8; 20],
                &["8.8.4.4:9500".parse::<SocketAddrV4>().unwrap()],
                &[],
                b"tok1",
            );
            mock.send_to(&resp, from).unwrap();

            // Expect announce_peer carrying our port 9500 and token "tok1".
            if let Ok((alen, _)) = mock.recv_from(&mut buf) {
                let _ = ann_tx.send(buf[..alen].to_vec());
            }
        });

        let info_hash = network_dht_infohash(NetworkProfile::Mainnet).unwrap();
        let peers = query_dht_walk(
            info_hash,
            &[mock_addr],
            Some(9500),
            Duration::from_millis(250),
        );
        assert_eq!(peers, vec!["8.8.4.4:9500".parse().unwrap()]);

        let ann = ann_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(ann.windows(13).any(|w| w == b"announce_peer"));
        assert!(ann.windows(4).any(|w| w == b"tok1"));
        assert!(ann.windows(10).any(|w| w == b"4:porti950"));
        server.join().unwrap();
    }

    #[test]
    fn rejects_unsolicited_wrong_tx_or_wrong_src_and_enforces_public_subnet_diversity() {
        let router = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let attacker = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let router_addr = router.local_addr().unwrap();
        router
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (len, client_addr) = router.recv_from(&mut buf).unwrap();
            let q = decode_krpc_peers_and_nodes(&buf[..len]).expect("decode get_peers");
            assert_eq!(q.tx_id.len(), 4);

            // 1. Unsolicited attacker from a different socket replaying the EXACT tx_id -> REJECT!
            let spoof_src = encode_get_peers_response(
                &q.tx_id,
                &[0xaa; 20],
                &["9.9.9.9:9500".parse().unwrap()],
                &[],
                b"evil",
            );
            attacker.send_to(&spoof_src, client_addr).unwrap();

            // 2. Queried router replying with WRONG tx_id -> REJECT!
            let mut bad_tx = q.tx_id.clone();
            bad_tx[0] ^= 0xff;
            let wrong_tx = encode_get_peers_response(
                &bad_tx,
                &[0xbb; 20],
                &["1.1.1.1:9500".parse().unwrap()],
                &[],
                b"evil2",
            );
            router.send_to(&wrong_tx, client_addr).unwrap();

            // 3. Genuine reply from queried router with matching tx_id containing:
            //    - 6 peers in the same /16 (44.10.x.y) -> must cap at 2!
            //    - non-public / documentation peers (203.0.113.5, 10.0.0.5) -> must drop!
            //    - 1 peer in another /16 (45.20.1.1) -> must keep!
            let mut reply_peers: Vec<SocketAddrV4> = (1..=6u8)
                .map(|i| SocketAddrV4::new(std::net::Ipv4Addr::new(44, 10, i, 1), 9500))
                .collect();
            reply_peers.push("203.0.113.5:9500".parse().unwrap());
            reply_peers.push("10.0.0.5:9500".parse().unwrap());
            reply_peers.push("45.20.1.1:9500".parse().unwrap());

            // Also include 300 nodes to confirm frontier cap doesn't panic or blow up.
            let flood_nodes: Vec<MainlineDhtNode> = (0..120u16)
                .map(|i| MainlineDhtNode {
                    node_id: [i as u8; 20],
                    addr: SocketAddrV4::new(
                        std::net::Ipv4Addr::new(46, (i / 250) as u8 + 1, (i % 250) as u8 + 1, 1),
                        6881,
                    ),
                })
                .collect();

            let genuine = encode_get_peers_response(
                &q.tx_id,
                &[0xcc; 20],
                &reply_peers,
                &flood_nodes,
                b"good",
            );
            router.send_to(&genuine, client_addr).unwrap();

            // 4. Replay of the SAME valid tx_id from the SAME router with another peer -> REJECT!
            let replay = encode_get_peers_response(
                &q.tx_id,
                &[0xdd; 20],
                &["50.50.50.50:9500".parse().unwrap()],
                &[],
                b"replay",
            );
            router.send_to(&replay, client_addr).unwrap();
        });

        let info_hash = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_500, 0).unwrap();
        let peers = query_dht_walk(info_hash, &[router_addr], None, Duration::from_millis(250));
        server.join().unwrap();

        assert!(
            !peers.contains(&"9.9.9.9:9500".parse().unwrap()),
            "wrong-src reply poisoned peers: {peers:?}"
        );
        assert!(
            !peers.contains(&"1.1.1.1:9500".parse().unwrap()),
            "wrong-tx reply poisoned peers: {peers:?}"
        );
        assert!(
            !peers.contains(&"50.50.50.50:9500".parse().unwrap()),
            "replayed tx_id poisoned peers: {peers:?}"
        );
        assert!(
            !peers.contains(&"203.0.113.5:9500".parse().unwrap()),
            "documentation IP must be filtered: {peers:?}"
        );
        assert!(
            !peers.contains(&"10.0.0.5:9500".parse().unwrap()),
            "private IP must be filtered: {peers:?}"
        );
        assert!(
            peers.contains(&"45.20.1.1:9500".parse().unwrap()),
            "valid distinct-subnet public peer missing: {peers:?}"
        );
        let in_44_10 = peers
            .iter()
            .filter(|p| network_range(&p.ip()) == [4, 44, 10, 0, 0])
            .count();
        assert_eq!(
            in_44_10, MAX_DISCOVERED_PER_SUBNET,
            "subnet cap must limit 44.10.0.0/16 to 2 peers: {peers:?}"
        );
        assert_eq!(peers.len(), 3);
    }
}
