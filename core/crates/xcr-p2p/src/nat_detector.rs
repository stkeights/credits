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

//! **STUN-Style External NAT Topology Detector** learned from peer reflections with multi-peer
//! subnet-diverse quorum consensus (`M-2`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::kademlia_table::{SubnetBucket, is_public_ip, subnet_bucket};

/// Detected home/cloud router NAT mapping behavior learned from remote STUN-style peer reflections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatTopology {
    Unknown,
    /// Local bind address matches externally observed IP:port (direct public server).
    PublicDirect(SocketAddr),
    /// Multiple peers observe the same consistent mapped IP:port -> supports direct UDP Hole-Punching!
    EndpointIndependentCone {
        local_bind: SocketAddr,
        external_mapped: SocketAddr,
    },
    /// Different peers observe different outbound ports -> requires `EdgeRelay` forwarding.
    SymmetricNatRelayRequired {
        latest_observed: SocketAddr,
    },
}

/// Maximum distinct reporter peer observations retained by [`NatDetector`].
pub const MAX_NAT_OBSERVATIONS: usize = 64;

/// Minimum number of distinct IPv4 `/24` or IPv6 `/56` reporter subnets that must agree before
/// [`NatDetector`] commits to an observed external mapping (`M-2`, `[S3-12]`).
pub const NAT_QUORUM_MIN_PEERS: usize = 3;

/// Rolling time window during which STUN-style peer reflections remain valid (`10` minutes).
pub const NAT_OBSERVATION_WINDOW: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Copy, Debug)]
struct NatObservation {
    observed_external: SocketAddr,
    recorded_at: Instant,
}

/// Tracks STUN-style `observed_addr` reflections returned in `Pong` frames from distinct peers,
/// requiring multi-peer subnet-diverse quorum (`>= 3` distinct `/24` IPv4 or `/56` IPv6 reporter
/// ranges agreeing within [`NAT_OBSERVATION_WINDOW`]) so a single malicious peer or `/24` Sybil
/// cluster can never poison our external address classification (`M-2`, `[S3-12]`).
#[derive(Clone, Debug)]
pub struct NatDetector {
    local_bind: SocketAddr,
    observations: BTreeMap<SocketAddr, NatObservation>,
    order: Vec<SocketAddr>,
    inbound_reachability_verified: bool,
}

impl NatDetector {
    pub const MAX_OBSERVATIONS: usize = MAX_NAT_OBSERVATIONS;
    pub const QUORUM_MIN_PEERS: usize = NAT_QUORUM_MIN_PEERS;

    pub const fn new(local_bind: SocketAddr) -> Self {
        Self {
            local_bind,
            observations: BTreeMap::new(),
            order: Vec::new(),
            inbound_reachability_verified: false,
        }
    }

    /// Records the result of an unsolicited inbound reachability check (`[S3-01]` public-reachability
    /// gate for Mainline DHT announcements so the ~85% NATted nodes never pollute the DHT).
    #[inline]
    pub fn record_inbound_reachability(&mut self, verified: bool) {
        self.inbound_reachability_verified = verified;
    }

    /// Returns `true` iff this node passed inbound reachability verification AND its quorum NAT
    /// classification confirms a publicly routable external endpoint (`PublicDirect` or open
    /// `EndpointIndependentCone`), gating Mainline DHT `announce_peer` (`[S3-01]`).
    #[must_use]
    pub fn is_publicly_reachable(&self) -> bool {
        self.is_publicly_reachable_at(Instant::now())
    }

    /// Deterministic-clock version of [`Self::is_publicly_reachable`].
    #[must_use]
    pub fn is_publicly_reachable_at(&self, now: Instant) -> bool {
        if !self.inbound_reachability_verified {
            return false;
        }
        match self.classify_at(now) {
            NatTopology::PublicDirect(addr) => addr.port() != 0 && is_public_ip(&addr.ip()),
            NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => external_mapped.port() != 0 && is_public_ip(&external_mapped.ip()),
            NatTopology::Unknown | NatTopology::SymmetricNatRelayRequired { .. } => false,
        }
    }

    #[inline]
    pub fn observation_count(&self) -> usize {
        self.observations.len()
    }

    pub fn record_observation(
        &mut self,
        reporter_peer: SocketAddr,
        observed_external: SocketAddr,
    ) -> NatTopology {
        self.record_observation_at(reporter_peer, observed_external, Instant::now())
    }

    /// Deterministic-clock version of [`Self::record_observation`] for rolling-window tests.
    pub fn record_observation_at(
        &mut self,
        reporter_peer: SocketAddr,
        observed_external: SocketAddr,
        now: Instant,
    ) -> NatTopology {
        let reporter_peer = crate::transport::canonical_peer_addr(reporter_peer);
        let observed_external = crate::transport::canonical_peer_addr(observed_external);
        if observed_external.port() == 0 || !crate::transport::is_unicast_peer(&observed_external) {
            return self.classify_at(now);
        }

        // Prune expired observations before enforcing the 64-entry LRU cap.
        self.order.retain(|addr| {
            let keep = self.observations.get(addr).is_some_and(|obs| {
                now.saturating_duration_since(obs.recorded_at) <= NAT_OBSERVATION_WINDOW
            });
            if !keep {
                self.observations.remove(addr);
            }
            keep
        });

        if let Some(pos) = self.order.iter().position(|&r| r == reporter_peer) {
            self.order.remove(pos);
        } else if self.observations.len() >= Self::MAX_OBSERVATIONS {
            let oldest = self.order.remove(0);
            self.observations.remove(&oldest);
        }
        self.observations.insert(
            reporter_peer,
            NatObservation {
                observed_external,
                recorded_at: now,
            },
        );
        self.order.push(reporter_peer);
        self.classify_at(now)
    }

    pub fn classify(&self) -> NatTopology {
        self.classify_at(Instant::now())
    }

    /// Classifies NAT topology from fresh observations within [`NAT_OBSERVATION_WINDOW`], granting
    /// at most one vote per distinct IPv4 `/24` or IPv6 `/56` reporter subnet (`M-2`, `[S3-12]`).
    pub fn classify_at(&self, now: Instant) -> NatTopology {
        // Each distinct `/24` (IPv4) or `/56` (IPv6) reporter subnet casts at most ONE vote
        // (its most recent fresh observation, following `self.order` chronological sequence).
        let mut per_subnet: BTreeMap<SubnetBucket, (SocketAddr, usize)> = BTreeMap::new();
        for (seq, reporter) in self.order.iter().enumerate() {
            let Some(obs) = self.observations.get(reporter) else {
                continue;
            };
            if now.saturating_duration_since(obs.recorded_at) > NAT_OBSERVATION_WINDOW {
                continue;
            }
            let range = subnet_bucket(&reporter.ip());
            per_subnet.insert(range, (obs.observed_external, seq));
        }

        let total_subnets = per_subnet.len();
        if total_subnets < Self::QUORUM_MIN_PEERS {
            return NatTopology::Unknown;
        }

        // Tally subnet votes per observed external `SocketAddr` (tracking latest sequence per addr).
        let mut tally: BTreeMap<SocketAddr, (usize, usize)> = BTreeMap::new();
        let mut latest_obs: Option<(usize, SocketAddr)> = None;
        for &(observed, seq) in per_subnet.values() {
            let entry = tally.entry(observed).or_insert((0, 0));
            entry.0 += 1;
            if seq >= entry.1 {
                entry.1 = seq;
            }
            if latest_obs.is_none_or(|(best_seq, _)| seq >= best_seq) {
                latest_obs = Some((seq, observed));
            }
        }

        let Some((top_addr, (top_votes, _))) = tally
            .iter()
            .max_by_key(|&(_, &(votes, last_seq))| (votes, last_seq))
            .map(|(&addr, &stats)| (addr, stats))
        else {
            return NatTopology::Unknown;
        };

        // Quorum consensus: `>= 3` distinct `/16` or `/32` subnets agreeing AND strict majority.
        if top_votes >= Self::QUORUM_MIN_PEERS && top_votes * 2 > total_subnets {
            let canonical_bind = crate::transport::canonical_peer_addr(self.local_bind);
            if top_addr == canonical_bind {
                return NatTopology::PublicDirect(self.local_bind);
            }
            return NatTopology::EndpointIndependentCone {
                local_bind: self.local_bind,
                external_mapped: top_addr,
            };
        }

        // Require at least 2 distinct subnets disagreeing with `top_addr` before declaring
        // `SymmetricNatRelayRequired`, preventing a single malicious dissenter from forcing relay.
        let dissenting_subnets = total_subnets.saturating_sub(top_votes);
        if dissenting_subnets >= 2 {
            let latest = latest_obs.map_or(top_addr, |(_, addr)| addr);
            return NatTopology::SymmetricNatRelayRequired {
                latest_observed: latest,
            };
        }

        NatTopology::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_cone_requires_three_distinct_subnet_quorum_and_resists_single_poisoner() {
        let bind: SocketAddr = "192.168.1.25:9400".parse().unwrap();
        let mut nat = NatDetector::new(bind);
        let ext1: SocketAddr = "203.0.113.9:51200".parse().unwrap();
        let r1: SocketAddr = "198.51.100.1:9400".parse().unwrap();
        let r2: SocketAddr = "203.0.113.2:9400".parse().unwrap();
        let r3: SocketAddr = "192.0.2.3:9400".parse().unwrap();

        // Fewer than 3 distinct /16 subnets stays Unknown (single peer cannot poison!).
        assert_eq!(nat.record_observation(r1, ext1), NatTopology::Unknown);
        assert_eq!(nat.record_observation(r2, ext1), NatTopology::Unknown);

        // Sybils inside the same /16 as r1 do NOT count toward quorum!
        assert_eq!(
            nat.record_observation("198.51.100.2:9400".parse().unwrap(), ext1),
            NatTopology::Unknown
        );
        assert_eq!(
            nat.record_observation("198.51.100.3:9400".parse().unwrap(), ext1),
            NatTopology::Unknown
        );

        // 3rd distinct /16 agrees -> quorum reached!
        assert_eq!(
            nat.record_observation(r3, ext1),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: ext1
            }
        );

        // A single malicious peer in a 4th /16 claiming a different port CANNOT poison us into
        // SymmetricNatRelayRequired (3 vs 1 still keeps strict majority quorum!).
        let evil: SocketAddr = "45.10.0.1:9400".parse().unwrap();
        let fake_port: SocketAddr = "203.0.113.9:51999".parse().unwrap();
        assert_eq!(
            nat.record_observation(evil, fake_port),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: ext1
            }
        );
    }

    #[test]
    fn nat_symmetric_detection_and_window_expiry() {
        let bind: SocketAddr = "192.168.1.25:9400".parse().unwrap();
        let mut nat = NatDetector::new(bind);
        let t0 = Instant::now();
        let r1: SocketAddr = "198.51.100.1:9400".parse().unwrap();
        let r2: SocketAddr = "203.0.113.1:9400".parse().unwrap();
        let r3: SocketAddr = "192.0.2.1:9400".parse().unwrap();
        let p1: SocketAddr = "203.0.113.9:51200".parse().unwrap();
        let p2: SocketAddr = "203.0.113.9:51300".parse().unwrap();
        let p3: SocketAddr = "203.0.113.9:51400".parse().unwrap();

        assert_eq!(nat.record_observation_at(r1, p1, t0), NatTopology::Unknown);
        assert_eq!(nat.record_observation_at(r2, p2, t0), NatTopology::Unknown);
        assert_eq!(
            nat.record_observation_at(r3, p3, t0),
            NatTopology::SymmetricNatRelayRequired {
                latest_observed: p3
            }
        );

        // Observations expire after NAT_OBSERVATION_WINDOW.
        let expired = t0 + NAT_OBSERVATION_WINDOW + Duration::from_secs(1);
        assert_eq!(nat.classify_at(expired), NatTopology::Unknown);

        // PublicDirect also requires 3 distinct subnets agreeing on `bind`.
        let mut pub_det = NatDetector::new(bind);
        assert_eq!(
            pub_det.record_observation_at(r1, bind, t0),
            NatTopology::Unknown
        );
        assert_eq!(
            pub_det.record_observation_at(r2, bind, t0),
            NatTopology::Unknown
        );
        assert_eq!(
            pub_det.record_observation_at(r3, bind, t0),
            NatTopology::PublicDirect(bind)
        );
    }

    #[test]
    fn nat_detector_caps_observations_at_64() {
        let bind: SocketAddr = "192.168.1.10:9400".parse().unwrap();
        let mut det = NatDetector::new(bind);
        let mapped: SocketAddr = "8.8.4.4:51000".parse().unwrap();
        for i in 0..100u16 {
            let reporter = SocketAddr::from(([1, (i & 0xff) as u8, 1, 1], 9501 + i));
            let _ = det.record_observation(reporter, mapped);
            assert!(det.observation_count() <= NatDetector::MAX_OBSERVATIONS);
        }
        assert_eq!(det.observation_count(), 64);
        assert_eq!(
            det.classify(),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: mapped,
            }
        );
    }

    #[test]
    fn nat_detector_enforces_ipv6_slash56_quorum() {
        let bind: SocketAddr = "[fd00::10]:9400".parse().unwrap();
        let mapped: SocketAddr = "[2001:4860:cafe::1]:54321".parse().unwrap();
        let mut det = NatDetector::new(bind);

        // Two peers in the same IPv6 /56 (`2001:4860:4860:0100::/56`) count as only 1 subnet vote.
        assert_eq!(
            det.record_observation("[2001:4860:4860:0101::1]:9500".parse().unwrap(), mapped),
            NatTopology::Unknown
        );
        assert_eq!(
            det.record_observation("[2001:4860:4860:01ff::2]:9500".parse().unwrap(), mapped),
            NatTopology::Unknown
        );
        // Second distinct /56 -> still 2 < 3.
        assert_eq!(
            det.record_observation("[2001:4860:4860:0200::1]:9500".parse().unwrap(), mapped),
            NatTopology::Unknown
        );
        // Third distinct /56 -> quorum achieved (without ISP /32 collateral DoS)!
        assert_eq!(
            det.record_observation("[2001:4860:4860:0300::9]:9500".parse().unwrap(), mapped),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: mapped,
            }
        );
        // Public reachability gate stays false until inbound reachability probe passes!
        assert!(!det.is_publicly_reachable());
        det.record_inbound_reachability(true);
        assert!(det.is_publicly_reachable());
    }
}
