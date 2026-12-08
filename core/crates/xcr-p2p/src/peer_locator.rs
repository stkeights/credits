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

//! **Transport-Agnostic Multi-Locator Peer Descriptors** (`docs/LONG_TERM_SUSTAINABILITY.md` #7).

use xcr_primitives::Address;

pub const MAX_DTN_ENDPOINT_LEN: usize = 128;
pub const MAX_LOCATORS_PER_PEER: usize = 8;

/// Multi-century physical or overlay transport endpoint (`docs/LONG_TERM_SUSTAINABILITY.md` #7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportLocator {
    UdpIpv4 {
        ip: [u8; 4],
        port: u16,
    },
    UdpIpv6 {
        ip: [u8; 16],
        port: u16,
    },
    /// DNS/BGP-free cryptographic overlay route (e.g. Yggdrasil / mesh public-key address).
    OverlayPubkeyRoute([u8; 32]),
    /// Off-grid sub-GHz LoRa disaster / regional radio relay slot.
    SubGhzLoRa {
        freq_khz: u32,
        slot: u16,
    },
    /// Short-range phone-to-phone Bluetooth LE mesh relay MAC/ephemeral tag.
    BleLocalMesh([u8; 6]),
    /// High-latency satellite, lunar, or interplanetary Delay-Tolerant Bundle endpoint (`dtn://...`).
    DelayTolerantBundle {
        endpoint_id: String,
        one_way_light_secs: u32,
    },
}

impl TransportLocator {
    pub fn encode_into(&self, out: &mut Vec<u8>) -> bool {
        match self {
            Self::UdpIpv4 { ip, port } => {
                out.push(1);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_le_bytes());
            }
            Self::UdpIpv6 { ip, port } => {
                out.push(2);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_le_bytes());
            }
            Self::OverlayPubkeyRoute(pk) => {
                out.push(3);
                out.extend_from_slice(pk);
            }
            Self::SubGhzLoRa { freq_khz, slot } => {
                out.push(4);
                out.extend_from_slice(&freq_khz.to_le_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
            }
            Self::BleLocalMesh(tag) => {
                out.push(5);
                out.extend_from_slice(tag);
            }
            Self::DelayTolerantBundle {
                endpoint_id,
                one_way_light_secs,
            } => {
                if endpoint_id.is_empty() || endpoint_id.len() > MAX_DTN_ENDPOINT_LEN {
                    return false;
                }
                out.push(6);
                out.push(endpoint_id.len() as u8);
                out.extend_from_slice(endpoint_id.as_bytes());
                out.extend_from_slice(&one_way_light_secs.to_le_bytes());
            }
        }
        true
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let tag = *bytes.get(*pos)?;
        *pos += 1;
        match tag {
            1 => {
                let ip: [u8; 4] = bytes.get(*pos..*pos + 4)?.try_into().ok()?;
                *pos += 4;
                let port = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
                *pos += 2;
                Some(Self::UdpIpv4 { ip, port })
            }
            2 => {
                let ip: [u8; 16] = bytes.get(*pos..*pos + 16)?.try_into().ok()?;
                *pos += 16;
                let port = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
                *pos += 2;
                Some(Self::UdpIpv6 { ip, port })
            }
            3 => {
                let pk: [u8; 32] = bytes.get(*pos..*pos + 32)?.try_into().ok()?;
                *pos += 32;
                Some(Self::OverlayPubkeyRoute(pk))
            }
            4 => {
                let freq_khz = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
                *pos += 4;
                let slot = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
                *pos += 2;
                Some(Self::SubGhzLoRa { freq_khz, slot })
            }
            5 => {
                let mac: [u8; 6] = bytes.get(*pos..*pos + 6)?.try_into().ok()?;
                *pos += 6;
                Some(Self::BleLocalMesh(mac))
            }
            6 => {
                let len = *bytes.get(*pos)? as usize;
                *pos += 1;
                if len == 0 || len > MAX_DTN_ENDPOINT_LEN {
                    return None;
                }
                let ep = core::str::from_utf8(bytes.get(*pos..*pos + len)?)
                    .ok()?
                    .to_owned();
                *pos += len;
                let one_way_light_secs =
                    u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
                *pos += 4;
                Some(Self::DelayTolerantBundle {
                    endpoint_id: ep,
                    one_way_light_secs,
                })
            }
            _ => None,
        }
    }
}

/// Multi-locator peer record surviving IPv4 retirement and supporting hybrid terrestrial/radio/DTN routing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiTransportPeerRecord {
    pub node_address: Address,
    pub locators: Vec<TransportLocator>,
}

impl MultiTransportPeerRecord {
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        if self.locators.is_empty() || self.locators.len() > MAX_LOCATORS_PER_PEER {
            return None;
        }
        let mut out = Vec::with_capacity(33 + self.locators.len() * 20);
        out.extend_from_slice(self.node_address.as_bytes());
        out.push(self.locators.len() as u8);
        for loc in &self.locators {
            if !loc.encode_into(&mut out) {
                return None;
            }
        }
        Some(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 34 {
            return None;
        }
        let node_address = Address::from_bytes(bytes[..32].try_into().ok()?);
        let count = bytes[32] as usize;
        if count == 0 || count > MAX_LOCATORS_PER_PEER {
            return None;
        }
        let mut pos = 33usize;
        let mut locators = Vec::with_capacity(count);
        for _ in 0..count {
            locators.push(TransportLocator::decode_from(bytes, &mut pos)?);
        }
        (pos == bytes.len()).then_some(Self {
            node_address,
            locators,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_transport_locators_round_trip() {
        let rec = MultiTransportPeerRecord {
            node_address: Address::from_bytes([0x55; 32]),
            locators: vec![
                TransportLocator::UdpIpv6 {
                    ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    port: 9500,
                },
                TransportLocator::OverlayPubkeyRoute([0xab; 32]),
                TransportLocator::SubGhzLoRa {
                    freq_khz: 915_000,
                    slot: 7,
                },
                TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]),
                TransportLocator::DelayTolerantBundle {
                    endpoint_id: "dtn://mars-olympus.xcr/relay0".to_owned(),
                    one_way_light_secs: 740,
                },
            ],
        };
        let wire = rec.to_bytes().unwrap();
        assert_eq!(MultiTransportPeerRecord::from_bytes(&wire), Some(rec));
    }
}
