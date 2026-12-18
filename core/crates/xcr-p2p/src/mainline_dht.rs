// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits (XCR) Contributors

//! Ownerless global peer rendezvous via the public BitTorrent Mainline DHT (BEP-5).
//!
//! Credits nodes and wallets require zero hardcoded Credits seed servers and zero Credits-owned
//! DNS domains to discover peers across the public internet:
//!
//! 1. Each public network derives a deterministic 20-byte BEP-5 `info_hash` from its `chain_id`.
//! 2. On cold start (and periodically when isolated or to refresh announcements), a node performs
//!    a bounded iterative `get_peers` walk over the public 20M-node Mainline DHT.
//! 3. Live Credits nodes also send `announce_peer` with their listening port to the closest DHT
//!    nodes using the returned write tokens, so future brand-new Credits nodes anywhere on the
//!    internet can discover them without touching any Credits-operated server.

use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_crypto::sha3_256;

/// Public third-party BEP-5 Mainline DHT entry routers used solely to enter the global DHT.
/// None are operated by Credits; once a node receives compact `nodes` responses, the walk fans out
/// across independent DHT peers closest to the Credits infohash.
pub const MAINLINE_DHT_ROUTERS: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
    "dht.aelitis.com:6881",
];

/// Maximum number of distinct DHT nodes queried in a single bounded lookup walk.
const MAX_DHT_QUERIES: usize = 24;
/// Maximum number of closest DHT nodes to send `announce_peer` to per walk.
const MAX_ANNOUNCE_TARGETS: usize = 8;
/// Maximum number of Credits peers returned from a single DHT walk.
const MAX_DISCOVERED_PEERS: usize = 64;
/// Per-packet socket read timeout during the iterative walk.
const SOCKET_READ_POLL: Duration = Duration::from_millis(80);
/// Maximum bencode nesting depth accepted from untrusted UDP packets.
const MAX_BENCODE_DEPTH: usize = 8;

/// Derives the deterministic 20-byte BEP-5 `info_hash` for `network`.
/// Returns `None` for `LocalDevnet` (local devnets never touch the public internet).
pub fn network_dht_infohash(network: NetworkProfile) -> Option<[u8; 20]> {
    if matches!(network, NetworkProfile::LocalDevnet) {
        return None;
    }
    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(b"XCR.MAINLINE_DHT.RENDEZVOUS.V1:");
    preimage.extend_from_slice(network.chain_id().as_bytes());
    let digest = sha3_256(&preimage);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    Some(out)
}

/// Queries the public BitTorrent Mainline DHT for live Credits peers on `network`, and—when
/// `announce_port` is `Some(port)` (nonzero)—announces this node's listening port to the closest
/// responding DHT nodes so future cold-start peers can discover it.
///
/// Bounded by `timeout` wall-clock time; returns an empty `Vec` on `LocalDevnet` or if offline.
pub fn find_and_announce_mainline_dht_peers(
    network: NetworkProfile,
    announce_port: Option<u16>,
    timeout: Duration,
) -> Vec<SocketAddr> {
    let Some(info_hash) = network_dht_infohash(network) else {
        return Vec::new();
    };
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
    query_dht_walk(info_hash, &routers, announce_port, remaining)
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

/// Performs a bounded iterative BEP-5 `get_peers` walk starting from `initial_nodes`,
/// optionally sending `announce_peer` to the closest responders that supplied a write token.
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
    let mut frontier: Vec<([u8; 20], SocketAddr)> = Vec::new();
    let mut discovered: Vec<SocketAddr> = Vec::new();
    let mut announce_candidates: Vec<([u8; 20], SocketAddr, Vec<u8>)> = Vec::new();
    let mut tx_counter: u16 = 1;

    // Kick off initial queries to entry routers.
    for &router in initial_nodes.iter().take(6) {
        if queried.insert(router) {
            let tx = tx_counter.to_be_bytes();
            tx_counter = tx_counter.wrapping_add(1);
            let pkt = encode_get_peers(&tx, &self_id, &info_hash);
            let _ = socket.send_to(&pkt, router);
        }
    }

    let mut buf = [0u8; 4096];
    while Instant::now() < deadline && discovered.len() < MAX_DISCOVERED_PEERS {
        match socket.recv_from(&mut buf) {
            Ok((len, src)) => {
                if let Some(resp) = decode_get_peers_response(&buf[..len]) {
                    for peer in resp.peers {
                        if peer.port() != 0 && !discovered.contains(&peer) {
                            discovered.push(peer);
                            if discovered.len() >= MAX_DISCOVERED_PEERS {
                                break;
                            }
                        }
                    }
                    if let (Some(node_id), Some(token)) = (resp.responder_id, resp.token) {
                        let dist = xor_distance(&node_id, &info_hash);
                        if !announce_candidates.iter().any(|(_, a, _)| *a == src) {
                            announce_candidates.push((dist, src, token));
                        }
                    }
                    for (nid, addr) in resp.nodes {
                        if addr.port() != 0 && !queried.contains(&addr) {
                            let dist = xor_distance(&nid, &info_hash);
                            frontier.push((dist, addr));
                        }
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
                if queried.insert(next_addr) {
                    let tx = tx_counter.to_be_bytes();
                    tx_counter = tx_counter.wrapping_add(1);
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
            let tx = tx_counter.to_be_bytes();
            tx_counter = tx_counter.wrapping_add(1);
            let pkt = encode_announce_peer(&tx, &self_id, &info_hash, port, &token);
            let _ = socket.send_to(&pkt, target);
        }
    }

    crate::wallet_peers::shuffle_addrs(&mut discovered);
    discovered
}

fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut d = [0u8; 20];
    for i in 0..20 {
        d[i] = a[i] ^ b[i];
    }
    d
}

/// Encodes a canonical BEP-5 `get_peers` KRPC query dictionary.
pub(crate) fn encode_get_peers(tx: &[u8], self_id: &[u8; 20], info_hash: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(112);
    out.extend_from_slice(b"d1:ad2:id20:");
    out.extend_from_slice(self_id);
    out.extend_from_slice(b"9:info_hash20:");
    out.extend_from_slice(info_hash);
    out.extend_from_slice(b"e1:q9:get_peers1:t");
    push_bencode_bytes(&mut out, tx);
    out.extend_from_slice(b"1:y1:qe");
    out
}

/// Encodes a canonical BEP-5 `announce_peer` KRPC query dictionary.
pub(crate) fn encode_announce_peer(
    tx: &[u8],
    self_id: &[u8; 20],
    info_hash: &[u8; 20],
    port: u16,
    token: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + token.len());
    out.extend_from_slice(b"d1:ad2:id20:");
    out.extend_from_slice(self_id);
    out.extend_from_slice(b"9:info_hash20:");
    out.extend_from_slice(info_hash);
    out.extend_from_slice(b"4:porti");
    out.extend_from_slice(port.to_string().as_bytes());
    out.extend_from_slice(b"e5:token");
    push_bencode_bytes(&mut out, token);
    out.extend_from_slice(b"e1:q13:announce_peer1:t");
    push_bencode_bytes(&mut out, tx);
    out.extend_from_slice(b"1:y1:qe");
    out
}

fn push_bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

#[derive(Debug, Default)]
pub(crate) struct GetPeersResponse {
    pub responder_id: Option<[u8; 20]>,
    pub token: Option<Vec<u8>>,
    pub peers: Vec<SocketAddr>,
    pub nodes: Vec<([u8; 20], SocketAddr)>,
}

#[derive(Debug)]
enum BVal<'a> {
    Bytes(&'a [u8]),
    Int,
    List(Vec<BVal<'a>>),
    Dict(BTreeMap<&'a [u8], BVal<'a>>),
}

fn parse_bencode<'a>(input: &'a [u8], depth: usize) -> Option<(BVal<'a>, &'a [u8])> {
    if depth > MAX_BENCODE_DEPTH || input.is_empty() {
        return None;
    }
    match input[0] {
        b'i' => {
            let end = input.iter().position(|&b| b == b'e')?;
            if end <= 1 {
                return None;
            }
            Some((BVal::Int, &input[end + 1..]))
        }
        b'l' => {
            let mut rest = &input[1..];
            let mut items = Vec::new();
            while !rest.is_empty() && rest[0] != b'e' {
                let (v, next) = parse_bencode(rest, depth + 1)?;
                items.push(v);
                rest = next;
            }
            if rest.first() != Some(&b'e') {
                return None;
            }
            Some((BVal::List(items), &rest[1..]))
        }
        b'd' => {
            let mut rest = &input[1..];
            let mut map = BTreeMap::new();
            while !rest.is_empty() && rest[0] != b'e' {
                let (BVal::Bytes(k), after_k) = parse_bencode(rest, depth + 1)? else {
                    return None;
                };
                let (v, after_v) = parse_bencode(after_k, depth + 1)?;
                map.insert(k, v);
                rest = after_v;
            }
            if rest.first() != Some(&b'e') {
                return None;
            }
            Some((BVal::Dict(map), &rest[1..]))
        }
        b'0'..=b'9' => {
            let colon = input.iter().position(|&b| b == b':')?;
            let len_str = std::str::from_utf8(&input[..colon]).ok()?;
            let len: usize = len_str.parse().ok()?;
            let start = colon + 1;
            let end = start.checked_add(len)?;
            if end > input.len() {
                return None;
            }
            Some((BVal::Bytes(&input[start..end]), &input[end..]))
        }
        _ => None,
    }
}

pub(crate) fn decode_get_peers_response(packet: &[u8]) -> Option<GetPeersResponse> {
    let (BVal::Dict(root), _) = parse_bencode(packet, 0)? else {
        return None;
    };
    if !matches!(root.get(b"y".as_slice()), Some(BVal::Bytes(b"r"))) {
        return None;
    }
    let Some(BVal::Dict(r)) = root.get(b"r".as_slice()) else {
        return None;
    };

    let mut out = GetPeersResponse::default();
    if let Some(BVal::Bytes(id)) = r.get(b"id".as_slice())
        && id.len() == 20
    {
        let mut arr = [0u8; 20];
        arr.copy_from_slice(id);
        out.responder_id = Some(arr);
    }
    if let Some(BVal::Bytes(tok)) = r.get(b"token".as_slice())
        && !tok.is_empty()
        && tok.len() <= 128
    {
        out.token = Some(tok.to_vec());
    }
    if let Some(BVal::List(values)) = r.get(b"values".as_slice()) {
        for item in values {
            if let BVal::Bytes(compact) = item
                && compact.len() == 6
            {
                let ip = Ipv4Addr::new(compact[0], compact[1], compact[2], compact[3]);
                let port = u16::from_be_bytes([compact[4], compact[5]]);
                if !ip.is_unspecified() && port != 0 {
                    out.peers.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                }
            }
        }
    }
    if let Some(BVal::Bytes(nodes)) = r.get(b"nodes".as_slice()) {
        for chunk in nodes.as_chunks::<26>().0 {
            let mut nid = [0u8; 20];
            nid.copy_from_slice(&chunk[..20]);
            let ip = Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]);
            let port = u16::from_be_bytes([chunk[24], chunk[25]]);
            if !ip.is_unspecified() && port != 0 {
                out.nodes
                    .push((nid, SocketAddr::V4(SocketAddrV4::new(ip, port))));
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infohash_is_distinct_per_public_network_and_none_on_devnet() {
        assert!(network_dht_infohash(NetworkProfile::LocalDevnet).is_none());
        let main = network_dht_infohash(NetworkProfile::Mainnet).unwrap();
        let test = network_dht_infohash(NetworkProfile::TestnetBeta).unwrap();
        assert_ne!(main, test);
        assert_ne!(main, [0u8; 20]);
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
            let req = &buf[..len];
            assert!(req.windows(9).any(|w| w == b"get_peers"));

            // Reply with 1 compact peer (203.0.113.42:9500) + write token "tok1".
            let mut resp = Vec::new();
            resp.extend_from_slice(b"d1:rd2:id20:");
            resp.extend_from_slice(&[0x42u8; 20]);
            resp.extend_from_slice(b"5:token4:tok16:valuesl6:");
            resp.extend_from_slice(&[
                203,
                0,
                113,
                42,
                (9500u16 >> 8) as u8,
                (9500u16 & 0xff) as u8,
            ]);
            resp.extend_from_slice(b"ee1:t2:\x00\x011:y1:re");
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
        assert_eq!(peers, vec!["203.0.113.42:9500".parse().unwrap()]);

        let ann = ann_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(ann.windows(13).any(|w| w == b"announce_peer"));
        assert!(ann.windows(4).any(|w| w == b"tok1"));
        assert!(ann.windows(10).any(|w| w == b"4:porti950"));
        server.join().unwrap();
    }
}
