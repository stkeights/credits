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

//! **STUN-Style External NAT Topology Detector** learned from peer reflections.

use std::collections::BTreeMap;
use std::net::SocketAddr;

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

/// Tracks STUN-style `observed_addr` reflections returned in `Pong` frames from distinct peers.
#[derive(Clone, Debug)]
pub struct NatDetector {
    local_bind: SocketAddr,
    observations: BTreeMap<SocketAddr, SocketAddr>,
    order: Vec<SocketAddr>,
}

impl NatDetector {
    pub const MAX_OBSERVATIONS: usize = MAX_NAT_OBSERVATIONS;

    pub const fn new(local_bind: SocketAddr) -> Self {
        Self {
            local_bind,
            observations: BTreeMap::new(),
            order: Vec::new(),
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
        if let Some(pos) = self.order.iter().position(|&r| r == reporter_peer) {
            self.order.remove(pos);
        } else if self.observations.len() >= Self::MAX_OBSERVATIONS {
            let oldest = self.order.remove(0);
            self.observations.remove(&oldest);
        }
        self.observations.insert(reporter_peer, observed_external);
        self.order.push(reporter_peer);
        self.classify()
    }

    pub fn classify(&self) -> NatTopology {
        let Some(&first) = self.observations.values().next() else {
            return NatTopology::Unknown;
        };
        if self
            .observations
            .values()
            .all(|&obs| obs == self.local_bind)
        {
            return NatTopology::PublicDirect(self.local_bind);
        }
        if self.observations.values().all(|&obs| obs == first) {
            NatTopology::EndpointIndependentCone {
                local_bind: self.local_bind,
                external_mapped: first,
            }
        } else {
            let latest = self
                .order
                .last()
                .and_then(|r| self.observations.get(r))
                .copied()
                .unwrap_or(first);
            NatTopology::SymmetricNatRelayRequired {
                latest_observed: latest,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_cone_vs_symmetric_detection() {
        let bind: SocketAddr = "192.168.1.25:9400".parse().unwrap();
        let mut nat = NatDetector::new(bind);
        let ext1: SocketAddr = "203.0.113.9:51200".parse().unwrap();
        let r1: SocketAddr = "198.51.100.1:9400".parse().unwrap();
        let r2: SocketAddr = "198.51.100.2:9400".parse().unwrap();

        assert_eq!(
            nat.record_observation(r1, ext1),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: ext1
            }
        );
        assert_eq!(
            nat.record_observation(r2, ext1),
            NatTopology::EndpointIndependentCone {
                local_bind: bind,
                external_mapped: ext1
            }
        );

        let ext_sym: SocketAddr = "203.0.113.9:51999".parse().unwrap();
        let r3: SocketAddr = "198.51.100.3:9400".parse().unwrap();
        assert_eq!(
            nat.record_observation(r3, ext_sym),
            NatTopology::SymmetricNatRelayRequired {
                latest_observed: ext_sym
            }
        );
    }

    #[test]
    fn nat_detector_caps_observations_at_64() {
        let bind: SocketAddr = "192.168.1.10:9400".parse().unwrap();
        let mut det = NatDetector::new(bind);
        let mapped: SocketAddr = "8.8.4.4:51000".parse().unwrap();
        for i in 0..100u16 {
            let reporter = SocketAddr::from(([1, 1, (i >> 8) as u8, (i & 0xff) as u8], 9501 + i));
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
}
