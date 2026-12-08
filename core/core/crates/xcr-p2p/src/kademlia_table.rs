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

//! **Kademlia 256-Bit XOR Routing Table** and subnet-diverse peer sampling.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use xcr_primitives::Address;

/// Maximum peers retained per Kademlia prefix bucket (`k = 16`).
pub const K_BUCKET_SIZE: usize = 16;

pub use xcr_wire_protocol::peer::{PeerDescriptor, decode_socket_addr, encode_socket_addr};

/// Computes the 256-bit Kademlia XOR distance `a ^ b`.
pub fn xor_distance(a: &Address, b: &Address) -> [u8; 32] {
    let mut dist = [0u8; 32];
    for i in 0..32 {
        dist[i] = a.0[i] ^ b.0[i];
    }
    dist
}

/// Returns the Kademlia bucket index (`0..256` by common prefix length), or `None` if `a == b`.
#[inline]
pub fn bucket_index(local: &Address, remote: &Address) -> Option<usize> {
    for i in 0..32 {
        let diff = local.0[i] ^ remote.0[i];
        if diff != 0 {
            let leading = i * 8 + diff.leading_zeros() as usize;
            return Some(255 - leading);
        }
    }
    None
}

/// Kademlia 256-bucket XOR routing table for decentralized peer discovery without central servers.
#[derive(Clone, Debug)]
pub struct KademliaRoutingTable {
    local_address: Address,
    buckets: Vec<Vec<PeerDescriptor>>,
}

/// Maximum public peers sharing the same IPv4 `/16` or IPv6 `/32` subnet in a single Kademlia bucket.
pub const MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET: usize = 2;

impl KademliaRoutingTable {
    pub fn new(local_address: Address) -> Self {
        Self {
            local_address,
            buckets: vec![Vec::new(); 256],
        }
    }

    #[inline]
    pub const fn local_address(&self) -> Address {
        self.local_address
    }

    /// Looks up a known peer in its exact Kademlia XOR bucket in `O(1)` (`<= 16` entries).
    #[inline]
    pub fn get_peer(&self, addr: &Address) -> Option<PeerDescriptor> {
        let idx = bucket_index(&self.local_address, addr)?;
        self.buckets[idx]
            .iter()
            .find(|p| &p.address == addr)
            .copied()
    }

    /// Inserts or refreshes `peer` in its corresponding XOR distance bucket, enforcing per-bucket
    /// subnet diversity (`<= 2` public peers per `/16` IPv4 or `/32` IPv6) while allowing unlimited
    /// loopback/private addresses for local multi-node mesh tests.
    pub fn upsert_peer(&mut self, mut peer: PeerDescriptor) -> bool {
        peer.socket_addr = crate::transport::canonical_peer_addr(peer.socket_addr);
        if peer.socket_addr.port() == 0 || !is_routable_dht_ip(&peer.socket_addr.ip()) {
            return false;
        }
        let Some(idx) = bucket_index(&self.local_address, &peer.address) else {
            return false; // Ignore self
        };
        let bucket = &mut self.buckets[idx];
        let peer_ip = peer.socket_addr.ip();
        let public = is_public_ip(&peer_ip);
        let peer_range = network_range(&peer_ip);

        if let Some(existing_pos) = bucket.iter().position(|p| p.address == peer.address) {
            if public {
                let others_in_range = bucket
                    .iter()
                    .enumerate()
                    .filter(|(i, p)| {
                        *i != existing_pos
                            && is_public_ip(&p.socket_addr.ip())
                            && network_range(&p.socket_addr.ip()) == peer_range
                    })
                    .count();
                if others_in_range >= MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET {
                    return false;
                }
            }
            bucket[existing_pos] = peer;
            return true;
        }

        if bucket.len() >= K_BUCKET_SIZE {
            return false;
        }
        if public {
            let same_range_count = bucket
                .iter()
                .filter(|p| {
                    is_public_ip(&p.socket_addr.ip())
                        && network_range(&p.socket_addr.ip()) == peer_range
                })
                .count();
            if same_range_count >= MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET {
                return false;
            }
        }
        bucket.push(peer);
        true
    }

    /// Returns up to `limit` known peers closest in XOR metric to `target`.
    pub fn closest_peers(&self, target: &Address, limit: usize) -> Vec<PeerDescriptor> {
        if limit == 0 {
            return Vec::new();
        }
        let mut all = self.all_peers();
        if all.len() > limit {
            all.select_nth_unstable_by_key(limit, |p| xor_distance(&p.address, target));
            all.truncate(limit);
        }
        all.sort_unstable_by_key(|p| xor_distance(&p.address, target));
        all
    }

    pub fn all_peers(&self) -> Vec<PeerDescriptor> {
        let mut out = Vec::with_capacity(self.peer_count());
        for b in &self.buckets {
            out.extend_from_slice(b);
        }
        out
    }

    pub fn peer_count(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }
}

/// The network range an address belongs to: an IPv4 /16 or an IPv6 /32. Introductions take only
/// a few peers from any one range, so a single provider or attacker with many addresses in one
/// place can't make up most of what a node or wallet hears about.
pub fn network_range(ip: &IpAddr) -> [u8; 5] {
    let mut ip = *ip;
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        ip = IpAddr::V4(v4);
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], 0, 0]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3]]
        }
    }
}

/// Rejects unspecified (`0.0.0.0/8`, `::`), broadcast, multicast, Class E (`240.0.0.0/4`),
/// 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), NAT64 (`64:ff9b::/96`), and RFC 6666 discard
/// (`100::/64`) addresses from Kademlia routing (`NODE-15`), while still allowing loopback and
/// private LAN addresses for local multi-node meshes.
pub fn is_routable_dht_ip(ip: &IpAddr) -> bool {
    let ip = match *ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && o[0] != 0
                && o[0] < 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let first = segs[0];
            let is_teredo = first == 0x2001 && segs[1] == 0x0000;
            let is_6to4 = first == 0x2002;
            let is_nat64 = first == 0x0064 && segs[1] == 0xff9b;
            let is_discard = first == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_teredo
                && !is_6to4
                && !is_nat64
                && !is_discard
        }
    }
}

/// Whether `ip` is reachable from the public internet: not loopback, private, link-local,
/// unspecified, broadcast, multicast, CGNAT (`100.64.0.0/10`), documentation, benchmarking,
/// reserved (`0.0.0.0/8`, `240.0.0.0/4`, `192.0.0.0/24`, `192.88.99.0/24`), 6to4 (`2002::/16`),
/// Teredo (`2001:0000::/32`), NAT64 (`64:ff9b::/96`), discard (`100::/64`), or IPv6 unique-local.
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are unwrapped first.
pub fn is_public_ip(ip: &IpAddr) -> bool {
    let mut ip = *ip;
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        ip = IpAddr::V4(v4);
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_zero_net = o[0] == 0;
            let is_reserved_class_e = o[0] >= 240;
            let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
            let is_6to4_relay = o[0] == 192 && o[1] == 88 && o[2] == 99;
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let is_benchmarking = o[0] == 198 && (o[1] & 0xfe) == 18;
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_zero_net
                || is_reserved_class_e
                || is_ietf_protocol
                || is_6to4_relay
                || is_cgnat
                || is_benchmarking)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let first = segs[0];
            let is_documentation = first == 0x2001 && segs[1] == 0x0db8;
            let is_teredo = first == 0x2001 && segs[1] == 0x0000;
            let is_6to4 = first == 0x2002;
            let is_nat64 = first == 0x0064 && segs[1] == 0xff9b;
            let is_discard = first == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            let is_v4_compat = segs[0..6] == [0; 6] && !v6.is_loopback() && !v6.is_unspecified();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_documentation
                || is_teredo
                || is_6to4
                || is_nat64
                || is_discard
                || is_v4_compat
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// Up to `limit` of `peers`, shuffled by `entropy`, taking at most `per_range` from any one
/// network range ([`network_range`]); `None` takes any number (for local test networks, where
/// every node shares 127.0.0.1). Duplicates are dropped.
pub fn varied_sample(
    peers: &[SocketAddr],
    limit: usize,
    per_range: Option<usize>,
    entropy: &[u8; 32],
) -> Vec<SocketAddr> {
    let mut keyed: Vec<([u8; 32], SocketAddr)> = peers
        .iter()
        .map(|p| {
            let mut bytes = Vec::with_capacity(19);
            encode_socket_addr(p, &mut bytes);
            (
                xcr_crypto::domain_hash("XCR.P2P.PEER_SAMPLE.V1", &[entropy, &bytes]).0,
                *p,
            )
        })
        .collect();
    keyed.sort();
    keyed.dedup_by(|a, b| a.1 == b.1);
    let mut per: BTreeMap<[u8; 5], usize> = BTreeMap::new();
    let mut out = Vec::new();
    for (_, p) in keyed {
        if out.len() >= limit {
            break;
        }
        let taken = per.entry(network_range(&p.ip())).or_insert(0);
        if per_range.is_some_and(|cap| *taken >= cap) {
            continue;
        }
        *taken += 1;
        out.push(p);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kademlia_xor_ordering() {
        let local = Address::from_bytes([0x00; 32]);
        let mut dht = KademliaRoutingTable::new(local);

        let p_near = PeerDescriptor {
            address: Address::from_bytes([0x01; 32]),
            static_x25519: [1; 32],
            socket_addr: "127.0.0.1:9001".parse().unwrap(),
        };
        let p_far = PeerDescriptor {
            address: Address::from_bytes([0xff; 32]),
            static_x25519: [2; 32],
            socket_addr: "127.0.0.1:9002".parse().unwrap(),
        };
        assert!(dht.upsert_peer(p_far));
        assert!(dht.upsert_peer(p_near));

        let closest = dht.closest_peers(&local, 2);
        assert_eq!(closest[0].address, p_near.address);
        assert_eq!(closest[1].address, p_far.address);
    }

    #[test]
    fn sybil_public_subnet_flood_capped_per_bucket_while_loopback_mesh_stays_unlimited() {
        let local = Address::from_bytes([0x00; 32]);
        let mut public_dht = KademliaRoutingTable::new(local);

        let mut accepted_in_same_slash16 = 0usize;
        for i in 0..20u8 {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = i;
            let peer = PeerDescriptor {
                address: Address::from_bytes(id),
                static_x25519: [i; 32],
                socket_addr: SocketAddr::from(([203, 0, i, 10 + i], 9501)),
            };
            if public_dht.upsert_peer(peer) {
                accepted_in_same_slash16 += 1;
            }
        }
        assert_eq!(
            accepted_in_same_slash16,
            MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET
        );
        assert_eq!(public_dht.peer_count(), 2);

        let mut accepted_v6 = 0usize;
        for i in 0..8u8 {
            let mut id = [0u8; 32];
            id[0] = 0xc0;
            id[31] = i;
            let addr: SocketAddr = format!("[2001:4860:{i}::1]:9501").parse().unwrap();
            let peer = PeerDescriptor {
                address: Address::from_bytes(id),
                static_x25519: [0x50 + i; 32],
                socket_addr: addr,
            };
            if public_dht.upsert_peer(peer) {
                accepted_v6 += 1;
            }
        }
        assert_eq!(accepted_v6, MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET);
        assert_eq!(public_dht.peer_count(), 4);

        let mut diverse_peer_id = [0u8; 32];
        diverse_peer_id[0] = 0x90;
        let diverse_peer = PeerDescriptor {
            address: Address::from_bytes(diverse_peer_id),
            static_x25519: [0xaa; 32],
            socket_addr: "149.112.112.7:9501".parse().unwrap(),
        };
        assert!(public_dht.upsert_peer(diverse_peer));
        let mut hijacked = diverse_peer;
        hijacked.socket_addr = "203.0.99.99:9501".parse().unwrap();
        assert!(!public_dht.upsert_peer(hijacked));
        hijacked.socket_addr = "[::ffff:203.0.88.88]:9501".parse().unwrap();
        assert!(!public_dht.upsert_peer(hijacked));

        let mut loopback_dht = KademliaRoutingTable::new(local);
        for i in 0..(K_BUCKET_SIZE as u8) {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = i;
            let peer = PeerDescriptor {
                address: Address::from_bytes(id),
                static_x25519: [i; 32],
                socket_addr: SocketAddr::from(([127, 0, 0, 1], 19_000 + i as u16)),
            };
            assert!(loopback_dht.upsert_peer(peer));
        }
        assert_eq!(loopback_dht.peer_count(), K_BUCKET_SIZE);
    }

    #[test]
    fn a_sample_takes_only_a_few_peers_from_any_one_range() {
        let mut peers: Vec<SocketAddr> = (0..20)
            .map(|i| SocketAddr::from(([203, 0, 113, i as u8], 9501)))
            .collect();
        peers.push(SocketAddr::from(([198, 51, 100, 7], 9501)));
        peers.push(SocketAddr::from(([192, 0, 2, 9], 9501)));
        peers.push("[2001:db8::1]:9501".parse().unwrap());
        let s = varied_sample(&peers, 32, Some(2), &[1; 32]);
        assert_eq!(s.len(), 5);
        let crowded = s
            .iter()
            .filter(|p| p.to_string().starts_with("203.0."))
            .count();
        assert_eq!(crowded, 2);
        let t = varied_sample(&peers, 32, Some(2), &[2; 32]);
        assert_eq!(t.len(), 5);
        let mut doubled = peers.clone();
        doubled.extend(peers.iter().copied());
        assert_eq!(
            varied_sample(&doubled, 64, None, &[1; 32]).len(),
            peers.len()
        );
        assert_eq!(varied_sample(&peers, 3, None, &[1; 32]).len(), 3);
    }

    #[test]
    fn public_addresses_are_told_apart_from_local_ones() {
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.5",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "239.255.88.67",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "198.19.255.254",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:203.0.113.9",
        ] {
            assert!(!is_public_ip(&local.parse().unwrap()), "{local}");
        }
        for public in [
            "167.172.203.11",
            "8.8.8.8",
            "100.63.255.254",
            "100.128.0.1",
            "198.17.255.254",
            "198.20.0.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_ip(&public.parse().unwrap()), "{public}");
        }

        assert_eq!(
            network_range(&"::ffff:8.8.8.8".parse().unwrap()),
            network_range(&"8.8.8.8".parse().unwrap())
        );
        assert_eq!(
            network_range(&"::ffff:127.0.0.1".parse().unwrap()),
            [4, 127, 0, 0, 0]
        );
    }
}
