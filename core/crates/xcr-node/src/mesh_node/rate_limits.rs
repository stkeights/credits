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

//! Per-address limits on Account registrations.

use super::*;

thread_local! {
    /// Recent non-loopback Account registrations per IP: (window start, count).
    static ACCOUNT_REG_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
    /// Recent non-loopback stealth directory publications per IP (`NODE-17`).
    static STEALTH_DIR_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
}

pub(super) const ACCOUNT_REGISTRATIONS_PER_MINUTE: u32 = 12;
pub(super) const STEALTH_PUBLISHES_PER_MINUTE: u32 = 8;
/// Most distinct normalized source keys remembered in the one-minute window. When full, the
/// oldest entry is evicted instead of globally locking out honest newcomers (`H-3`).
pub(super) const MAX_ACCOUNT_REG_SENDERS: usize = 4_096;

/// Normalizes an IP address for rate-limiting and bad-proof quarantine keys (`H-3`):
/// - Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4.
/// - Normalizes non-loopback IPv6 addresses to their `/64` prefix so one host with a `/64`
///   allocation cannot exhaust rate-limit maps or bypass per-IP caps.
pub(super) fn rate_limit_ip_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return std::net::IpAddr::V4(v4);
            }
            if v6.is_loopback() {
                return std::net::IpAddr::V6(v6);
            }
            let s = v6.segments();
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

pub(super) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(super) fn clear_account_registration_counts() {
    ACCOUNT_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
}

fn evict_oldest_rate_limit_entry(
    senders: &mut BTreeMap<std::net::IpAddr, (Instant, u32)>,
    max_entries: usize,
) {
    while senders.len() >= max_entries {
        let Some(oldest) = senders
            .iter()
            .min_by_key(|(_, (start, _))| *start)
            .map(|(k, _)| *k)
        else {
            break;
        };
        senders.remove(&oldest);
    }
}

/// Counts a registration from `ip` and says whether it's within the per-minute allowance.
pub(super) fn account_registration_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    let key = rate_limit_ip_key(ip);
    ACCOUNT_REG_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        // Forget senders whose window has passed, so the map stays small.
        senders.retain(|_, (start, _)| {
            now.saturating_duration_since(*start) < Duration::from_secs(60)
        });
        if !senders.contains_key(&key) && senders.len() >= MAX_ACCOUNT_REG_SENDERS {
            evict_oldest_rate_limit_entry(&mut senders, MAX_ACCOUNT_REG_SENDERS);
        }
        let entry = senders.entry(key).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= ACCOUNT_REGISTRATIONS_PER_MINUTE
    })
}

/// Rate-limits zero-fee stealth meta-address publications per source IP / IPv6 `/64` (`NODE-17`, `H-3`).
pub(super) fn stealth_publish_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    let key = rate_limit_ip_key(ip);
    STEALTH_DIR_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        senders.retain(|_, (start, _)| {
            now.saturating_duration_since(*start) < Duration::from_secs(60)
        });
        if !senders.contains_key(&key) && senders.len() >= MAX_ACCOUNT_REG_SENDERS {
            evict_oldest_rate_limit_entry(&mut senders, MAX_ACCOUNT_REG_SENDERS);
        }
        let entry = senders.entry(key).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= STEALTH_PUBLISHES_PER_MINUTE
    })
}

/// Bounded map size for per-IP and per-subnet RPC token buckets (`C-5`).
pub(super) const MAX_RPC_RATE_BUCKETS: usize = 4_096;
/// Per-IP RPC request token bucket (requests).
pub(super) const RPC_IP_REQ_BURST: u64 = 120;
pub(super) const RPC_IP_REQ_PER_SEC: u64 = 60;
/// Per-subnet (`/16` IPv4 / `/32` IPv6) RPC request token bucket (requests).
pub(super) const RPC_SUBNET_REQ_BURST: u64 = 480;
pub(super) const RPC_SUBNET_REQ_PER_SEC: u64 = 240;
/// Per-IP RPC response-bandwidth token bucket (bytes, even after cookie verification).
pub(super) const RPC_IP_BYTES_BURST: u64 = 512 * 1024;
pub(super) const RPC_IP_BYTES_PER_SEC: u64 = 256 * 1024;
/// Per-subnet (`/16` IPv4 / `/32` IPv6) RPC response-bandwidth token bucket (bytes).
pub(super) const RPC_SUBNET_BYTES_BURST: u64 = 2 * 1024 * 1024;
pub(super) const RPC_SUBNET_BYTES_PER_SEC: u64 = 1024 * 1024;

/// Bounded per-peer budget map for P2P `Request*` handlers (`H-5`).
pub(super) const MAX_P2P_BUDGET_PEERS: usize = 2_048;
/// Dedicated consensus-plane per-peer request bucket (`SealProposal`, `SealVote`, `SealCommit`,
/// `RequestSeal`, `BftDag*`, and seal-referenced missing bundles/ops). Isolated from gossip so
/// bursts of `GossipShare` / `FastPay` / `RelayReceiptBundle` / sync can never starve consensus.
pub(super) const P2P_CONSENSUS_REQ_BURST: u64 = 128;
pub(super) const P2P_CONSENSUS_REQ_PER_SEC: u64 = 64;
pub(super) const P2P_REQ_BURST: u64 = 64;
pub(super) const P2P_REQ_PER_SEC: u64 = 32;
pub(super) const P2P_BYTES_BURST: u64 = 1024 * 1024;
pub(super) const P2P_BYTES_PER_SEC: u64 = 512 * 1024;
pub(super) const P2P_SYNC_BYTES_BURST: u64 = 4 * 1024 * 1024;
pub(super) const P2P_SYNC_BYTES_PER_SEC: u64 = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
struct TokenBucket {
    /// Available tokens scaled by `1_000` (milli-tokens) for drift-free integer refill.
    milli_tokens: u128,
    last_refill: Instant,
}

impl TokenBucket {
    fn full(burst: u64, now: Instant) -> Self {
        Self {
            milli_tokens: u128::from(burst).saturating_mul(1_000),
            last_refill: now,
        }
    }

    fn refill(&mut self, burst: u64, rate_per_sec: u64, now: Instant) {
        let elapsed_ms = now.saturating_duration_since(self.last_refill).as_millis();
        if elapsed_ms > 0 {
            let max_milli = u128::from(burst).saturating_mul(1_000);
            let added = elapsed_ms.saturating_mul(u128::from(rate_per_sec));
            self.milli_tokens = self.milli_tokens.saturating_add(added).min(max_milli);
            self.last_refill = now;
        }
    }

    fn can_take(&mut self, cost: u64, burst: u64, rate_per_sec: u64, now: Instant) -> bool {
        self.refill(burst, rate_per_sec, now);
        let need = u128::from(cost).saturating_mul(1_000);
        self.milli_tokens >= need
    }

    fn take(&mut self, cost: u64) {
        let need = u128::from(cost).saturating_mul(1_000);
        self.milli_tokens = self.milli_tokens.saturating_sub(need);
    }
}

#[derive(Clone, Copy, Debug)]
struct DualBucket {
    reqs: TokenBucket,
    bytes: TokenBucket,
    touched: Instant,
}

fn evict_oldest_bucket<K: Ord + Copy>(map: &mut BTreeMap<K, DualBucket>, cap: usize) {
    while map.len() >= cap {
        let Some(oldest) = map.iter().min_by_key(|(_, b)| b.touched).map(|(&k, _)| k) else {
            break;
        };
        map.remove(&oldest);
    }
}

/// O(1)-amortized FIFO/ring eviction helper for bounded token-bucket maps (`[S3-12]`).
fn insert_ring_bounded<'a, K: Ord + Copy>(
    map: &'a mut BTreeMap<K, DualBucket>,
    order: &mut VecDeque<K>,
    key: K,
    cap: usize,
    make: impl FnOnce() -> DualBucket,
) -> &'a mut DualBucket {
    if !map.contains_key(&key) {
        while map.len() >= cap {
            let Some(victim) = order.pop_front() else {
                break;
            };
            map.remove(&victim);
        }
        order.push_back(key);
    }
    map.entry(key).or_insert_with(make)
}

/// Per-IP and per-subnet (`/24` IPv4 / `/56` IPv6 via [`xcr_p2p::SubnetBucket`], ending CGNAT /
/// IPv6 `/32` collateral DoS, `[S3-12]`) token-bucket RPC request-rate and response-bandwidth
/// limiter (`C-5`). Enforced even after return-routability cookie verification; bypassed ONLY when
/// [`DatagramEndpoint::admin_received_on_loopback`] is `true`.
#[derive(Default)]
pub(super) struct RpcRateLimiter {
    by_ip: BTreeMap<std::net::IpAddr, DualBucket>,
    ip_order: VecDeque<std::net::IpAddr>,
    by_subnet: BTreeMap<xcr_p2p::SubnetBucket, DualBucket>,
    subnet_order: VecDeque<xcr_p2p::SubnetBucket>,
}

impl RpcRateLimiter {
    pub(super) fn allow_request(
        &mut self,
        src: SocketAddr,
        now: Instant,
        strict_loopback: bool,
    ) -> bool {
        self.allow_request_with_cost(src, 1, now, strict_loopback)
    }

    /// Weighted RPC token-bucket check (`NODE-M6`): charges `cost` tokens against both per-IP and
    /// per-subnet buckets so expensive synchronous RPCs (Merkle proofs, disk scans, contract
    /// dry-runs) cannot exhaust the single-threaded event loop at the lightweight-read rate.
    pub(super) fn allow_request_with_cost(
        &mut self,
        src: SocketAddr,
        cost: u64,
        now: Instant,
        strict_loopback: bool,
    ) -> bool {
        if strict_loopback {
            return true;
        }
        let cost = cost.max(1);
        let canon = xcr_p2p::canonical_peer_addr(src);
        let ip_key = rate_limit_ip_key(canon.ip());
        let subnet_key = xcr_p2p::subnet_bucket(&canon.ip());

        let ip_b = insert_ring_bounded(
            &mut self.by_ip,
            &mut self.ip_order,
            ip_key,
            MAX_RPC_RATE_BUCKETS,
            || DualBucket {
                reqs: TokenBucket::full(RPC_IP_REQ_BURST, now),
                bytes: TokenBucket::full(RPC_IP_BYTES_BURST, now),
                touched: now,
            },
        );
        let sub_b = insert_ring_bounded(
            &mut self.by_subnet,
            &mut self.subnet_order,
            subnet_key,
            MAX_RPC_RATE_BUCKETS,
            || DualBucket {
                reqs: TokenBucket::full(RPC_SUBNET_REQ_BURST, now),
                bytes: TokenBucket::full(RPC_SUBNET_BYTES_BURST, now),
                touched: now,
            },
        );
        ip_b.touched = now;
        sub_b.touched = now;
        if !ip_b
            .reqs
            .can_take(cost, RPC_IP_REQ_BURST, RPC_IP_REQ_PER_SEC, now)
            || !sub_b
                .reqs
                .can_take(cost, RPC_SUBNET_REQ_BURST, RPC_SUBNET_REQ_PER_SEC, now)
        {
            return false;
        }
        ip_b.reqs.take(cost);
        sub_b.reqs.take(cost);
        true
    }

    pub(super) fn allow_response_bytes(
        &mut self,
        src: SocketAddr,
        response_bytes: usize,
        now: Instant,
        strict_loopback: bool,
    ) -> bool {
        if strict_loopback || response_bytes == 0 {
            return true;
        }
        let cost = u64::try_from(response_bytes).unwrap_or(u64::MAX);
        let canon = xcr_p2p::canonical_peer_addr(src);
        let ip_key = rate_limit_ip_key(canon.ip());
        let subnet_key = xcr_p2p::subnet_bucket(&canon.ip());

        let ip_b = insert_ring_bounded(
            &mut self.by_ip,
            &mut self.ip_order,
            ip_key,
            MAX_RPC_RATE_BUCKETS,
            || DualBucket {
                reqs: TokenBucket::full(RPC_IP_REQ_BURST, now),
                bytes: TokenBucket::full(RPC_IP_BYTES_BURST, now),
                touched: now,
            },
        );
        let sub_b = insert_ring_bounded(
            &mut self.by_subnet,
            &mut self.subnet_order,
            subnet_key,
            MAX_RPC_RATE_BUCKETS,
            || DualBucket {
                reqs: TokenBucket::full(RPC_SUBNET_REQ_BURST, now),
                bytes: TokenBucket::full(RPC_SUBNET_BYTES_BURST, now),
                touched: now,
            },
        );
        ip_b.touched = now;
        sub_b.touched = now;
        if !ip_b
            .bytes
            .can_take(cost, RPC_IP_BYTES_BURST, RPC_IP_BYTES_PER_SEC, now)
            || !sub_b
                .bytes
                .can_take(cost, RPC_SUBNET_BYTES_BURST, RPC_SUBNET_BYTES_PER_SEC, now)
        {
            return false;
        }
        ip_b.bytes.take(cost);
        sub_b.bytes.take(cost);
        true
    }
}

/// Per-peer request-rate and response-bandwidth budget for P2P handlers (`H-5`).
///
/// Split into two independent request token buckets:
/// - `consensus_peers` (`allow_consensus_request`): reserved exclusively for authenticated
///   committee `SealProposal`, `SealVote`, `SealCommit`, `RequestSeal`, `BftDag*`, and
///   seal-referenced missing bundles/ops.
/// - `gossip_peers` (`allow_gossip_request`): used for best-effort traffic (`GossipShare`,
///   `RelayReceiptBundle`, `FastPay`, `Stealth`, `ContractOp`, `Sketch`, discovery, general sync).
#[derive(Default)]
pub(super) struct P2pRequestBudget {
    consensus_peers: BTreeMap<SocketAddr, DualBucket>,
    gossip_peers: BTreeMap<SocketAddr, DualBucket>,
    sync_peers: BTreeMap<SocketAddr, DualBucket>,
}

impl P2pRequestBudget {
    /// Dedicated consensus-plane per-peer request token bucket. Never shares tokens with
    /// [`Self::allow_gossip_request`].
    pub(super) fn allow_consensus_request(&mut self, peer: SocketAddr, now: Instant) -> bool {
        let canon = xcr_p2p::canonical_peer_addr(peer);
        if !self.consensus_peers.contains_key(&canon)
            && self.consensus_peers.len() >= MAX_P2P_BUDGET_PEERS
        {
            evict_oldest_bucket(&mut self.consensus_peers, MAX_P2P_BUDGET_PEERS);
        }
        let b = self
            .consensus_peers
            .entry(canon)
            .or_insert_with(|| DualBucket {
                reqs: TokenBucket::full(P2P_CONSENSUS_REQ_BURST, now),
                bytes: TokenBucket::full(P2P_SYNC_BYTES_BURST, now),
                touched: now,
            });
        b.touched = now;
        if !b
            .reqs
            .can_take(1, P2P_CONSENSUS_REQ_BURST, P2P_CONSENSUS_REQ_PER_SEC, now)
        {
            return false;
        }
        b.reqs.take(1);
        true
    }

    /// Best-effort gossip/sync per-peer request token bucket. Exhausting this bucket cannot
    /// block [`Self::allow_consensus_request`].
    pub(super) fn allow_gossip_request(&mut self, peer: SocketAddr, now: Instant) -> bool {
        let canon = xcr_p2p::canonical_peer_addr(peer);
        if !self.gossip_peers.contains_key(&canon)
            && self.gossip_peers.len() >= MAX_P2P_BUDGET_PEERS
        {
            evict_oldest_bucket(&mut self.gossip_peers, MAX_P2P_BUDGET_PEERS);
        }
        let b = self.gossip_peers.entry(canon).or_insert_with(|| DualBucket {
            reqs: TokenBucket::full(P2P_REQ_BURST, now),
            bytes: TokenBucket::full(P2P_BYTES_BURST, now),
            touched: now,
        });
        b.touched = now;
        if !b.reqs.can_take(1, P2P_REQ_BURST, P2P_REQ_PER_SEC, now) {
            return false;
        }
        b.reqs.take(1);
        true
    }

    /// Alias for [`Self::allow_gossip_request`] retained for best-effort handlers and tests.
    pub(super) fn allow_request(&mut self, peer: SocketAddr, now: Instant) -> bool {
        self.allow_gossip_request(peer, now)
    }

    pub(super) fn allow_response_bytes(
        &mut self,
        peer: SocketAddr,
        response_bytes: usize,
        is_priority: bool,
        now: Instant,
    ) -> bool {
        if response_bytes == 0 {
            return true;
        }
        let cost = u64::try_from(response_bytes).unwrap_or(u64::MAX);
        let canon = xcr_p2p::canonical_peer_addr(peer);
        let (map, burst, rate) = if is_priority {
            (
                &mut self.sync_peers,
                P2P_SYNC_BYTES_BURST,
                P2P_SYNC_BYTES_PER_SEC,
            )
        } else {
            (&mut self.gossip_peers, P2P_BYTES_BURST, P2P_BYTES_PER_SEC)
        };
        if !map.contains_key(&canon) && map.len() >= MAX_P2P_BUDGET_PEERS {
            evict_oldest_bucket(map, MAX_P2P_BUDGET_PEERS);
        }
        let b = map.entry(canon).or_insert_with(|| DualBucket {
            reqs: TokenBucket::full(P2P_REQ_BURST, now),
            bytes: TokenBucket::full(burst, now),
            touched: now,
        });
        b.touched = now;
        if !b.bytes.can_take(cost, burst, rate, now) {
            return false;
        }
        b.bytes.take(cost);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn spoofed_senders_evict_oldest_without_global_lockout_and_group_ipv6_64() {
        ACCOUNT_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
        let now = Instant::now();
        // Fill map to capacity across distinct IPv4 sources (slightly staggered timestamps):
        for i in 0..MAX_ACCOUNT_REG_SENDERS {
            let ip = std::net::IpAddr::V4(Ipv4Addr::from(i as u32));
            assert!(
                account_registration_allowed(ip, now + Duration::from_micros(i as u64)),
                "sender {i} was refused under the cap"
            );
        }
        // H-3: A new honest sender past the cap must evict the oldest entry instead of causing
        // a global lockout, while the map remains strictly capped at `MAX_ACCOUNT_REG_SENDERS`.
        let extra = std::net::IpAddr::V4(Ipv4Addr::new(255, 255, 255, 254));
        let later = now + Duration::from_millis(50);
        assert!(
            account_registration_allowed(extra, later),
            "H-3: full map must evict oldest instead of globally locking out honest callers"
        );
        ACCOUNT_REG_SENDERS.with(|senders| {
            assert_eq!(senders.borrow().len(), MAX_ACCOUNT_REG_SENDERS);
        });

        // H-3: Distinct IPv6 hosts within the same `/64` share a single rate-limit bucket!
        ACCOUNT_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
        for host in 1u16..=ACCOUNT_REGISTRATIONS_PER_MINUTE as u16 {
            let v6 =
                std::net::IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 0xbbbb, 0, 0, 0, host));
            assert!(account_registration_allowed(v6, later));
        }
        let next_in_same_64 = std::net::IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xaaaa, 0xbbbb, 0xdead, 0xbeef, 0, 99,
        ));
        assert!(
            !account_registration_allowed(next_in_same_64, later),
            "H-3: rotating IIDs inside one IPv6 /64 must share the same per-minute limit"
        );
        ACCOUNT_REG_SENDERS.with(|senders| {
            assert_eq!(senders.borrow().len(), 1);
            senders.borrow_mut().clear();
        });
    }

    #[test]
    fn consensus_request_budget_isolated_from_exhausted_gossip_bucket() {
        let mut budget = P2pRequestBudget::default();
        let peer_a: SocketAddr = "127.0.0.1:41001".parse().expect("valid addr");
        let now = Instant::now();

        // Exhaust peer A's gossip bucket completely to 0.
        let mut admitted_gossip = 0u64;
        while budget.allow_gossip_request(peer_a, now) {
            admitted_gossip += 1;
        }
        assert_eq!(admitted_gossip, P2P_REQ_BURST);
        assert!(
            !budget.allow_gossip_request(peer_a, now),
            "gossip bucket must be exhausted"
        );

        // Even with gossip exhausted, SealProposal / SealVote / SealCommit / BftDagOrderVote
        // from peer A must still pass `allow_consensus_request`!
        for frame in ["SealProposal", "SealVote", "SealCommit", "BftDagOrderVote"] {
            assert!(
                budget.allow_consensus_request(peer_a, now),
                "{frame} must pass allow_consensus_request despite exhausted gossip bucket"
            );
        }
    }

    #[test]
    fn priority_response_bytes_accommodates_large_seal_body() {
        let mut budget = P2pRequestBudget::default();
        let peer: SocketAddr = "127.0.0.1:41002".parse().expect("valid addr");
        let now = Instant::now();
        // Larger than the 1 MiB non-priority burst, well within the 4 MiB priority ceiling.
        let large_seal_body = (P2P_BYTES_BURST as usize) + 512 * 1024;
        assert!(
            !budget.allow_response_bytes(peer, large_seal_body, false, now),
            "non-priority bucket rejects oversized SealBody"
        );
        assert!(
            budget.allow_response_bytes(peer, large_seal_body, true, now),
            "priority bucket must admit large SealBody replies for 1-epoch catch-up"
        );
    }
}
