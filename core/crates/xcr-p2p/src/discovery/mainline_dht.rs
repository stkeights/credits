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

//! Direct-topic BitTorrent Mainline DHT lookup helpers.
//!
//! Production node bootstrap uses the sharded dual-stack engine in [`crate::mainline_dht`]
//! (`find_and_announce_mainline_dht_peers_with_config`). These helpers remain hardened for
//! direct explicit-endpoint or custom-topic BEP-5/BEP-32 queries and tests.

use super::*;
use crate::kademlia_table::{SubnetBucket, is_public_ip, subnet_bucket};
use crate::mainline_dht::{
    DHT_DYADIC_TIERS, DHT_MIDNIGHT_LOOKAHEAD_SECS, DHT_SHARD_EPOCH_SECS,
    DYADIC_BOOTSTRAP_EARLY_STOP_PEERS, MAX_DHT_FRONTIER_PER_SUBNET,
    configured_mainline_dht_routers, dyadic_cold_bootstrap_query_plan, dyadic_dht_infohash,
    dyadic_shard_for_node, resolve_routers_bounded, select_dyadic_announce_targets,
};
use std::collections::HashMap;
use std::net::IpAddr;
use xcr_consensus::NetworkProfile;
use xcr_primitives::Hash32;
use xcr_wire_protocol::discovery_wire::{encode_get_peers_bep32, xor_distance};

const MAX_WALK_FRONTIER: usize = 256;
const MAX_WALK_DISCOVERED_PEERS: usize = 64;
const MAX_WALK_PEERS_PER_SUBNET: usize = 2;
const MAX_WALK_ANNOUNCE_TARGETS: usize = 8;
const MAX_WALK_TOKEN_LEN: usize = 128;

#[inline]
fn is_allowed_walk_peer_ip(ip: &IpAddr) -> bool {
    if is_public_ip(ip) {
        return true;
    }
    #[cfg(test)]
    {
        // Allow RFC 5737 / RFC 3849 documentation test ranges in offline unit tests while still
        // rejecting private (10/8, 192.168/16), loopback, multicast, and unspecified ranges.
        match *ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                (o[0] == 192 && o[1] == 0 && o[2] == 2)
                    || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                    || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                s[0] == 0x2001 && s[1] == 0x0db8
            }
        }
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[inline]
fn is_allowed_walk_contact_ip(ip: &IpAddr) -> bool {
    is_allowed_walk_peer_ip(ip) || (cfg!(test) && ip.is_loopback())
}

#[derive(Default)]
struct DirectDhtWalkOutcome {
    peers: Vec<SocketAddr>,
    announced: bool,
}

/// Queries explicit DHT router socket addresses using non-blocking UDP `get_peers` walks (and
/// optional `announce_peer` when `announce_port` is `Some`), bounded strictly by `timeout`.
///
/// IPv4 routers are walked on an IPv4 socket over BEP-5 `nodes`, and IPv6 routers on an IPv6
/// socket over BEP-32 `nodes6`, side by side (each DHT answers in its own address family, and
/// an announce from an IPv6 socket puts this node in the IPv6 DHT). A family this host can't
/// open a socket for is skipped; the call fails only if neither works.
pub fn query_mainline_dht_endpoints(
    entry_routers: &[SocketAddr],
    local_node_id: &[u8; 20],
    info_hash: &[u8; 20],
    announce_port: Option<u16>,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    query_mainline_dht_endpoints_detailed(
        entry_routers,
        local_node_id,
        info_hash,
        announce_port,
        timeout,
    )
    .map(|o| o.peers)
}

fn query_mainline_dht_endpoints_detailed(
    entry_routers: &[SocketAddr],
    local_node_id: &[u8; 20],
    info_hash: &[u8; 20],
    announce_port: Option<u16>,
    timeout: Duration,
) -> io::Result<DirectDhtWalkOutcome> {
    let v4: Vec<SocketAddr> = entry_routers
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv4)
        .collect();
    let v6: Vec<SocketAddr> = entry_routers
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv6)
        .collect();
    // Both walks run at once, so the call still takes at most `timeout`.
    let results: Vec<io::Result<DirectDhtWalkOutcome>> = std::thread::scope(|scope| {
        let walks: Vec<_> = [(v4, false), (v6, true)]
            .into_iter()
            .filter(|(routers, _)| !routers.is_empty())
            .map(|(routers, ipv6)| {
                scope.spawn(move || {
                    dht_walk(
                        &routers,
                        ipv6,
                        local_node_id,
                        info_hash,
                        announce_port,
                        timeout,
                    )
                })
            })
            .collect();
        walks
            .into_iter()
            .map(|w| {
                w.join()
                    .unwrap_or_else(|_| Err(io::Error::other("DHT walk panicked")))
            })
            .collect()
    });
    let mut discovered = Vec::new();
    let mut announced = false;
    let mut walked = false;
    let mut last_err = None;
    for result in results {
        match result {
            Ok(out) => {
                walked = true;
                announced |= out.announced;
                for p in out.peers {
                    if !discovered.contains(&p) {
                        discovered.push(p);
                    }
                }
            }
            Err(e) => last_err = Some(e),
        }
    }
    match last_err {
        Some(e) if !walked => Err(e),
        _ => Ok(DirectDhtWalkOutcome {
            peers: discovered,
            announced,
        }),
    }
}

/// One `get_peers` walk over the DHT of one address family (`ipv6`: BEP 32, else BEP 5).
fn dht_walk(
    entry_routers: &[SocketAddr],
    ipv6: bool,
    local_node_id: &[u8; 20],
    info_hash: &[u8; 20],
    announce_port: Option<u16>,
    timeout: Duration,
) -> io::Result<DirectDhtWalkOutcome> {
    let socket = UdpSocket::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" })?;
    socket.set_nonblocking(true)?;

    let mut frontier: Vec<([u8; 20], SocketAddr)> = entry_routers
        .iter()
        .take(MAX_WALK_FRONTIER)
        .map(|&sa| ([0xff; 20], crate::canonical_peer_addr(sa)))
        .collect();
    let mut frontier_seen: HashSet<SocketAddr> = frontier.iter().map(|(_, a)| *a).collect();
    let mut frontier_subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    for &(_, addr) in &frontier {
        let bucket = subnet_bucket(&addr.ip());
        if bucket != SubnetBucket::Loopback {
            *frontier_subnet_counts.entry(bucket).or_insert(0) += 1;
        }
    }
    let mut queried: HashSet<SocketAddr> = HashSet::new();
    let mut pending_queries: HashMap<([u8; 8], SocketAddr), Instant> = HashMap::new();
    let mut discovered_peers: Vec<SocketAddr> = Vec::new();
    let mut discovered_seen: HashSet<SocketAddr> = HashSet::new();
    let mut subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    let mut announced_targets: HashSet<SocketAddr> = HashSet::new();
    let mut announce_subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    let mut replies_received = 0usize;
    let deadline = Instant::now() + timeout;
    let mut rx_buf = [0u8; 4_096];

    while Instant::now() < deadline && discovered_peers.len() < MAX_WALK_DISCOVERED_PEERS {
        // Dispatch up to 4 concurrent unqueried closest contacts per wave:
        frontier.sort_by_key(|(dist, _)| *dist);
        let mut sent_this_wave = 0usize;
        for &(_, target_addr) in &frontier {
            if sent_this_wave >= 4 || queried.len() >= 32 {
                break;
            }
            if !queried.insert(target_addr) {
                continue;
            }
            let mut tx_id = [0u8; 8];
            os_random_fill(&mut tx_id);
            pending_queries.insert((tx_id, target_addr), Instant::now());
            let pkt = encode_get_peers_bep32(&tx_id, local_node_id, info_hash);
            let _ = socket.send_to(&pkt, target_addr);
            sent_this_wave += 1;
        }

        // Non-blocking drain of arrived KRPC replies (bounded by `deadline` on every iteration, `M-2`):
        let mut drained = 0usize;
        while Instant::now() < deadline
            && drained < 64
            && discovered_peers.len() < MAX_WALK_DISCOVERED_PEERS
        {
            drained += 1;
            match socket.recv_from(&mut rx_buf) {
                Ok((len, responder_src)) => {
                    let responder_src = crate::canonical_peer_addr(responder_src);
                    let Some(resp) = decode_krpc_peers_and_nodes(&rx_buf[..len]) else {
                        continue;
                    };
                    if resp.query_method.is_some() {
                        continue;
                    }
                    let Ok(rx_tx): Result<[u8; 8], _> = resp.tx_id.as_slice().try_into() else {
                        continue;
                    };
                    let Some(sent_at) = pending_queries.remove(&(rx_tx, responder_src)) else {
                        continue;
                    };
                    if sent_at.elapsed() > timeout {
                        continue;
                    }
                    replies_received = replies_received.saturating_add(1);
                    for raw_p in resp.peers {
                        let p = crate::canonical_peer_addr(raw_p);
                        if p.port() == 0
                            || !is_allowed_walk_peer_ip(&p.ip())
                            || discovered_seen.contains(&p)
                        {
                            continue;
                        }
                        let range = subnet_bucket(&p.ip());
                        let count = subnet_counts.entry(range).or_insert(0);
                        if *count >= MAX_WALK_PEERS_PER_SUBNET {
                            continue;
                        }
                        *count += 1;
                        discovered_seen.insert(p);
                        discovered_peers.push(p);
                        if discovered_peers.len() >= MAX_WALK_DISCOVERED_PEERS {
                            break;
                        }
                    }
                    if let (Some(port), Some(token)) =
                        (announce_port.filter(|&p| p != 0), resp.token.as_deref())
                        && !token.is_empty()
                        && token.len() <= MAX_WALK_TOKEN_LEN
                        && announced_targets.len() < MAX_WALK_ANNOUNCE_TARGETS
                        && !announced_targets.contains(&responder_src)
                    {
                        let src_bucket = subnet_bucket(&responder_src.ip());
                        let allow_announce = src_bucket == SubnetBucket::Loopback
                            || announce_subnet_counts
                                .get(&src_bucket)
                                .copied()
                                .unwrap_or(0)
                                < MAX_DHT_FRONTIER_PER_SUBNET;
                        if allow_announce {
                            if src_bucket != SubnetBucket::Loopback {
                                *announce_subnet_counts.entry(src_bucket).or_insert(0) += 1;
                            }
                            announced_targets.insert(responder_src);
                            let mut ann_tx = [0u8; 8];
                            os_random_fill(&mut ann_tx);
                            let ann_pkt = encode_announce_peer(
                                &ann_tx,
                                local_node_id,
                                info_hash,
                                port,
                                token,
                                false,
                            );
                            let _ = socket.send_to(&ann_pkt, responder_src);
                        }
                    }
                    // Contacts of this walk's own family only: the other family's DHT is walked
                    // from its own socket.
                    let contacts: Vec<([u8; 20], SocketAddr)> = if ipv6 {
                        resp.nodes6
                            .iter()
                            .map(|n| (n.node_id, SocketAddr::V6(n.addr)))
                            .collect()
                    } else {
                        resp.nodes
                            .iter()
                            .map(|n| (n.node_id, SocketAddr::V4(n.addr)))
                            .collect()
                    };
                    let mut added = false;
                    for (node_id, sa) in contacts {
                        let sa = crate::canonical_peer_addr(sa);
                        if sa.port() == 0
                            || !is_allowed_walk_contact_ip(&sa.ip())
                            || queried.contains(&sa)
                        {
                            continue;
                        }
                        let bucket = subnet_bucket(&sa.ip());
                        if bucket != SubnetBucket::Loopback
                            && frontier_subnet_counts.get(&bucket).copied().unwrap_or(0)
                                >= MAX_DHT_FRONTIER_PER_SUBNET
                        {
                            continue;
                        }
                        if frontier_seen.insert(sa) {
                            if bucket != SubnetBucket::Loopback {
                                *frontier_subnet_counts.entry(bucket).or_insert(0) += 1;
                            }
                            frontier.push((xor_distance(&node_id, info_hash), sa));
                            added = true;
                        }
                    }
                    if added && frontier.len() > MAX_WALK_FRONTIER {
                        frontier.sort_unstable_by_key(|(dist, _)| *dist);
                        for (_, dropped) in frontier.drain(MAX_WALK_FRONTIER..) {
                            frontier_seen.remove(&dropped);
                            let dropped_bucket = subnet_bucket(&dropped.ip());
                            if dropped_bucket != SubnetBucket::Loopback
                                && let Some(c) = frontier_subnet_counts.get_mut(&dropped_bucket)
                            {
                                *c = c.saturating_sub(1);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(_) => break,
            }
        }

        if !discovered_peers.is_empty() && sent_this_wave == 0 {
            break;
        }
        let all_exhausted = frontier.iter().all(|(_, a)| queried.contains(a));
        if all_exhausted && !discovered_peers.is_empty() {
            break;
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if rem.is_zero() {
            break;
        }
        std::thread::sleep(rem.min(Duration::from_millis(5)));
    }

    Ok(DirectDhtWalkOutcome {
        peers: discovered_peers,
        announced: replies_received > 0 && !announced_targets.is_empty(),
    })
}

/// Optional live bootstrap helper resolving [`configured_mainline_dht_routers`] (bounded DNS
/// timeout) and querying the global Mainline DHT for `(chain_id, run)` at `unix_timestamp_secs`.
///
/// Never called during offline unit tests unless explicitly invoked by the caller.
pub fn discover_via_public_mainline_dht(
    chain_id: &str,
    run: u32,
    unix_timestamp_secs: u64,
    announce_port: Option<u16>,
    per_topic_timeout: Duration,
) -> Vec<SocketAddr> {
    if per_topic_timeout.is_zero() {
        return Vec::new();
    }
    let router_hosts = configured_mainline_dht_routers();
    let dns_budget = per_topic_timeout.min(Duration::from_millis(700));
    let routers = resolve_routers_bounded(&router_hosts, dns_budget);
    if routers.is_empty() {
        return Vec::new();
    }
    let mut rand_seed = [0u8; 20];
    os_random_fill(&mut rand_seed);
    let mut discovered = Vec::new();
    let mut subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    for info_hash in active_rendezvous_info_hashes(chain_id, run, unix_timestamp_secs) {
        if discovered.len() >= MAX_WALK_DISCOVERED_PEERS {
            break;
        }
        if let Ok(peers) = query_mainline_dht_endpoints(
            &routers,
            &rand_seed,
            &info_hash,
            announce_port,
            per_topic_timeout,
        ) {
            for p in peers {
                if discovered.len() >= MAX_WALK_DISCOVERED_PEERS {
                    break;
                }
                if !is_allowed_walk_peer_ip(&p.ip()) || discovered.contains(&p) {
                    continue;
                }
                let bucket = subnet_bucket(&p.ip());
                let count = subnet_counts.entry(bucket).or_insert(0);
                if *count >= MAX_WALK_PEERS_PER_SUBNET {
                    continue;
                }
                *count += 1;
                discovered.push(p);
            }
        }
    }
    discovered
}

/// Summary of a direct-endpoint top-down dyadic Mainline DHT lookup & gated announce pass (`S4-01`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DyadicDhtWalkReport {
    pub peers: Vec<SocketAddr>,
    pub queried_tiers: Vec<u8>,
    pub announced_tiers: Vec<u8>,
    pub stopped_early: bool,
}

/// Performs top-down dyadic cold-bootstrap discovery (`tier 15 -> 0`) against explicit
/// `entry_routers`, stopping immediately once [`DYADIC_BOOTSTRAP_EARLY_STOP_PEERS`] (`8`) live
/// peers are found, and announcing ONLY to tiers approved by `should_announce_dyadic_tier`
/// (`S4-01`).
#[allow(clippy::too_many_arguments)]
pub fn discover_via_dyadic_mainline_dht_with_report(
    network: NetworkProfile,
    node_id: &Hash32,
    entry_routers: &[SocketAddr],
    unix_timestamp_secs: u64,
    announce_port: Option<u16>,
    estimated_network_nodes: u64,
    total_timeout: Duration,
) -> io::Result<DyadicDhtWalkReport> {
    if matches!(network, NetworkProfile::LocalDevnet)
        || entry_routers.is_empty()
        || total_timeout.is_zero()
    {
        return Ok(DyadicDhtWalkReport::default());
    }
    let deadline = Instant::now() + total_timeout;
    let utc_day = unix_timestamp_secs / DHT_SHARD_EPOCH_SECS;
    let mut plan = dyadic_cold_bootstrap_query_plan(network, node_id, utc_day);
    if unix_timestamp_secs % DHT_SHARD_EPOCH_SECS
        >= DHT_SHARD_EPOCH_SECS - DHT_MIDNIGHT_LOOKAHEAD_SECS
    {
        let next_day = utc_day.saturating_add(1);
        if next_day != utc_day {
            for tier in (0..DHT_DYADIC_TIERS).rev() {
                let shard_next = dyadic_shard_for_node(node_id, next_day, tier);
                plan.push((
                    dyadic_dht_infohash(network, next_day, tier, shard_next),
                    tier,
                    shard_next,
                ));
            }
        }
    }
    let mut local_id = [0u8; 20];
    local_id.copy_from_slice(&node_id.0[..20]);

    let valid_announce_port = announce_port.filter(|&p| p != 0);
    let announce_targets: Vec<([u8; 20], u8)> = if valid_announce_port.is_some() {
        select_dyadic_announce_targets(
            network,
            node_id,
            unix_timestamp_secs,
            estimated_network_nodes,
        )
        .into_iter()
        .map(|(ih, tier, _)| (ih, tier))
        .collect()
    } else {
        Vec::new()
    };

    let mut report = DyadicDhtWalkReport::default();
    let mut subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    let mut announced_hashes: HashSet<[u8; 20]> = HashSet::new();

    // `HI-20`: Reserve >= 35% (40%) of `total_timeout` exclusively for Tier 0 (plus 15% for
    // pending announces when announcing) so short budgets (`<= 1.2s`) never starve Tier 0 or
    // `pending_announces`, while keeping top-down (`15 -> 1 -> 0`) early stop for large swarms.
    let tier0_reserved = total_timeout.mul_f64(0.40);
    let announce_reserved = if valid_announce_port.is_some() && !announce_targets.is_empty() {
        total_timeout.mul_f64(0.15)
    } else {
        Duration::ZERO
    };
    let tier0_deadline = deadline.checked_sub(announce_reserved).unwrap_or(deadline);
    let high_tiers_deadline = tier0_deadline
        .checked_sub(tier0_reserved)
        .unwrap_or(tier0_deadline);

    for tier in (0..DHT_DYADIC_TIERS).rev() {
        if report.peers.len() >= DYADIC_BOOTSTRAP_EARLY_STOP_PEERS {
            report.stopped_early = true;
            break;
        }
        let tier_hashes: Vec<[u8; 20]> = plan
            .iter()
            .filter_map(|&(ih, t, _)| (t == tier).then_some(ih))
            .collect();
        if tier_hashes.is_empty() {
            continue;
        }
        let tier_budget = if tier > 0 {
            let Some(high_remaining) = high_tiers_deadline.checked_duration_since(Instant::now())
            else {
                continue;
            };
            if high_remaining.is_zero() {
                continue;
            }
            let high_tiers_left = u32::from(tier);
            (high_remaining / high_tiers_left)
                .max(Duration::from_millis(5))
                .min(high_remaining)
        } else {
            let Some(t0_remaining) = tier0_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if t0_remaining.is_zero() {
                break;
            }
            t0_remaining
        };
        report.queried_tiers.push(tier);
        let per_hash_timeout = (tier_budget / (tier_hashes.len() as u32).max(1))
            .max(Duration::from_millis(4))
            .min(tier_budget);

        for ih in tier_hashes {
            if report.peers.len() >= DYADIC_BOOTSTRAP_EARLY_STOP_PEERS {
                report.stopped_early = true;
                break;
            }
            let ann_port = if announce_targets.iter().any(|&(aih, _)| aih == ih) {
                valid_announce_port
            } else {
                None
            };
            let phase_deadline = if tier > 0 {
                high_tiers_deadline
            } else {
                tier0_deadline
            };
            let Some(phase_rem) = phase_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if phase_rem.is_zero() {
                break;
            }
            let step_timeout = per_hash_timeout.min(phase_rem);
            if let Ok(walk_out) = query_mainline_dht_endpoints_detailed(
                entry_routers,
                &local_id,
                &ih,
                ann_port,
                step_timeout,
            ) {
                // `LO-08`: Only count `announced_tiers` when >= 1 reply arrived and `announce_peer`
                // was actually sent with a responder write token.
                if walk_out.announced
                    && announced_hashes.insert(ih)
                    && !report.announced_tiers.contains(&tier)
                {
                    report.announced_tiers.push(tier);
                }
                for p in walk_out.peers {
                    if report.peers.len() >= MAX_WALK_DISCOVERED_PEERS {
                        break;
                    }
                    if !is_allowed_walk_peer_ip(&p.ip()) || report.peers.contains(&p) {
                        continue;
                    }
                    let bucket = subnet_bucket(&p.ip());
                    let count = subnet_counts.entry(bucket).or_insert(0);
                    if *count >= MAX_WALK_PEERS_PER_SUBNET {
                        continue;
                    }
                    *count += 1;
                    report.peers.push(p);
                }
            }
        }
        if report.peers.len() >= DYADIC_BOOTSTRAP_EARLY_STOP_PEERS {
            report.stopped_early = true;
            break;
        }
    }

    if let Some(port) = valid_announce_port {
        let pending: Vec<([u8; 20], u8)> = announce_targets
            .into_iter()
            .filter(|(ih, _)| !announced_hashes.contains(ih))
            .collect();
        let total_pending = pending.len() as u32;
        for (idx, (ih, tier)) in pending.into_iter().enumerate() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let left = total_pending.saturating_sub(idx as u32).max(1);
            let step = (remaining / left)
                .max(Duration::from_millis(5))
                .min(remaining)
                .min(Duration::from_millis(120));
            if let Ok(walk_out) = query_mainline_dht_endpoints_detailed(
                entry_routers,
                &local_id,
                &ih,
                Some(port),
                step,
            ) && walk_out.announced
            {
                announced_hashes.insert(ih);
                if !report.announced_tiers.contains(&tier) {
                    report.announced_tiers.push(tier);
                }
            }
        }
    }

    Ok(report)
}

/// Convenience wrapper around [`discover_via_dyadic_mainline_dht_with_report`] returning the
/// discovered live peers (`S4-01`).
#[allow(clippy::too_many_arguments)]
pub fn discover_via_dyadic_mainline_dht(
    network: NetworkProfile,
    node_id: &Hash32,
    entry_routers: &[SocketAddr],
    unix_timestamp_secs: u64,
    announce_port: Option<u16>,
    estimated_network_nodes: u64,
    total_timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    discover_via_dyadic_mainline_dht_with_report(
        network,
        node_id,
        entry_routers,
        unix_timestamp_secs,
        announce_port,
        estimated_network_nodes,
        total_timeout,
    )
    .map(|r| r.peers)
}
