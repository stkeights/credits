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

//! **In-memory loopback for library-only links** (`docs/LONG_TERM_SUSTAINABILITY.md` #7).
//!
//! [`TransportLocator::SubGhzLoRa`], [`TransportLocator::BleLocalMesh`], and
//! [`TransportLocator::DelayTolerantBundle`] have no radio, Bluetooth, or bundle-protocol
//! driver in the node. [`LoopbackEndpoint`] stands in for them: two endpoints of one kind
//! exchange a short frame authenticated with a shared link key. A [`LocalityBridgeCommit`]
//! that fails [`LocalityBridgeCommit::is_conservation_valid`] is dropped. A truncated frame,
//! or a frame whose locator kind is not this endpoint's kind, is refused.

use xcr_primitives::{Amount, EpochId, Hash32};

use crate::delay_tolerant_bridge::LocalityBridgeCommit;
use crate::peer_locator::TransportLocator;

/// Largest application payload a loopback frame carries. A locality-bridge commit is smaller.
pub const MAX_LOOPBACK_PAYLOAD: usize = 255;

const LOOPBACK_LINK_MAGIC: [u8; 4] = *b"XLB1";
const MAC_LEN: usize = 16;
/// Opaque authenticated bytes.
const CLASS_PAYLOAD: u8 = 1;
/// A [`LocalityBridgeCommit`] in the fixed 64-byte encoding.
const CLASS_BRIDGE: u8 = 2;
const BRIDGE_WIRE_LEN: usize = 64;

/// What a loopback endpoint accepted from a well-formed frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoopbackMessage {
    Payload(Vec<u8>),
    Bridge(LocalityBridgeCommit),
}

/// One in-memory end of a [`TransportLocator`] link that has no hardware driver.
pub struct LoopbackEndpoint {
    locator: TransportLocator,
    link_key: [u8; 32],
}

impl core::fmt::Debug for LoopbackEndpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoopbackEndpoint")
            .field("locator", &self.locator)
            .finish_non_exhaustive()
    }
}

impl LoopbackEndpoint {
    /// Opens an endpoint for `locator` when it is one of the three loopback kinds and can be
    /// encoded. `link_key` is the pre-shared authenticator; both ends of a delivery use the same key.
    pub fn open(locator: TransportLocator, link_key: [u8; 32]) -> Option<Self> {
        if link_kind(&locator).is_none() {
            return None;
        }
        let mut encoded = Vec::new();
        if !locator.encode_into(&mut encoded) {
            return None;
        }
        Some(Self { locator, link_key })
    }

    /// Frames `payload` for this endpoint. Empty and oversized payloads are refused.
    pub fn seal_payload(&self, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.is_empty() {
            return None;
        }
        self.seal_frame(CLASS_PAYLOAD, payload)
    }

    /// Frames `commit` when it conserves. A commit that fails the conservation check is dropped
    /// here and is not framed.
    pub fn seal_bridge(&self, commit: &LocalityBridgeCommit) -> Option<Vec<u8>> {
        if !commit.is_conservation_valid() {
            return None;
        }
        self.seal_frame(CLASS_BRIDGE, &encode_commit(commit))
    }

    /// Delivers `payload` from `self` to `to`. Both endpoints are the same kind and share a key
    /// that accepts the frame. A wrong kind, a bad authenticator, or a refused payload yields `None`.
    pub fn deliver_payload(&self, to: &Self, payload: &[u8]) -> Option<Vec<u8>> {
        if !same_link_kind(&self.locator, &to.locator) {
            return None;
        }
        let frame = self.seal_payload(payload)?;
        match to.open_frame(&frame)? {
            LoopbackMessage::Payload(bytes) => Some(bytes),
            LoopbackMessage::Bridge(_) => None,
        }
    }

    /// Delivers a conserving locality-bridge commit from `self` to `to`. A commit that fails
    /// conservation is dropped and is not delivered.
    pub fn deliver_bridge(
        &self,
        to: &Self,
        commit: &LocalityBridgeCommit,
    ) -> Option<LocalityBridgeCommit> {
        if !same_link_kind(&self.locator, &to.locator) {
            return None;
        }
        let frame = self.seal_bridge(commit)?;
        match to.open_frame(&frame)? {
            LoopbackMessage::Bridge(decoded) => Some(decoded),
            LoopbackMessage::Payload(_) => None,
        }
    }

    /// Accepts `frame` for this endpoint.
    ///
    /// Returns `None` when the frame is truncated, its authenticator does not match `link_key`,
    /// its locator kind is not this endpoint's kind, or it carries a locality-bridge commit that
    /// fails conservation.
    pub fn open_frame(&self, frame: &[u8]) -> Option<LoopbackMessage> {
        if frame.len() < 4 + MAC_LEN || frame[..4] != LOOPBACK_LINK_MAGIC {
            return None;
        }
        let mut pos = 4usize;
        let locator = TransportLocator::decode_from(frame, &mut pos)?;
        let rest = frame.get(pos..)?;
        if rest.len() < 1 + 2 + MAC_LEN {
            return None;
        }
        let payload_len = u16::from_le_bytes(rest.get(1..3)?.try_into().ok()?) as usize;
        let body_and_mac = 3usize.checked_add(payload_len)?.checked_add(MAC_LEN)?;
        if rest.len() != body_and_mac {
            return None;
        }
        let mac = &frame[frame.len() - MAC_LEN..];
        let expected = frame_mac(&self.link_key, &frame[..frame.len() - MAC_LEN]);
        if !xcr_crypto::ct_eq_slice(mac, &expected) {
            return None;
        }
        if !same_link_kind(&locator, &self.locator) {
            return None;
        }
        let payload = rest.get(3..3 + payload_len)?;
        match rest[0] {
            CLASS_PAYLOAD => {
                if payload.is_empty() || payload.len() > MAX_LOOPBACK_PAYLOAD {
                    return None;
                }
                Some(LoopbackMessage::Payload(payload.to_vec()))
            }
            CLASS_BRIDGE => {
                let commit = decode_commit(payload)?;
                commit
                    .is_conservation_valid()
                    .then_some(LoopbackMessage::Bridge(commit))
            }
            _ => None,
        }
    }

    fn seal_frame(&self, class: u8, payload: &[u8]) -> Option<Vec<u8>> {
        if link_kind(&self.locator).is_none() || payload.len() > MAX_LOOPBACK_PAYLOAD {
            return None;
        }
        let mut frame = Vec::with_capacity(48 + payload.len());
        frame.extend_from_slice(&LOOPBACK_LINK_MAGIC);
        if !self.locator.encode_into(&mut frame) {
            return None;
        }
        frame.push(class);
        frame.extend_from_slice(&u16::try_from(payload.len()).ok()?.to_le_bytes());
        frame.extend_from_slice(payload);
        let mac = frame_mac(&self.link_key, &frame);
        frame.extend_from_slice(&mac);
        Some(frame)
    }
}

/// Wire tag of a loopback kind, the same tags [`TransportLocator::encode_into`] writes.
fn link_kind(locator: &TransportLocator) -> Option<u8> {
    match locator {
        TransportLocator::SubGhzLoRa { .. } => Some(4),
        TransportLocator::BleLocalMesh(_) => Some(5),
        TransportLocator::DelayTolerantBundle { .. } => Some(6),
        _ => None,
    }
}

fn same_link_kind(a: &TransportLocator, b: &TransportLocator) -> bool {
    match (link_kind(a), link_kind(b)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn frame_mac(key: &[u8; 32], covered: &[u8]) -> [u8; 16] {
    let digest = xcr_crypto::domain_hash("XCR.NET.LOOPBACK_LINK.V1", &[key, covered]);
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&digest.as_bytes()[..16]);
    mac
}

fn encode_commit(commit: &LocalityBridgeCommit) -> [u8; BRIDGE_WIRE_LEN] {
    let mut out = [0u8; BRIDGE_WIRE_LEN];
    out[0..4].copy_from_slice(&commit.source_zone_id.to_le_bytes());
    out[4..8].copy_from_slice(&commit.target_zone_id.to_le_bytes());
    out[8..16].copy_from_slice(&commit.source_epoch.0.to_le_bytes());
    out[16..24].copy_from_slice(&commit.burned_on_source.bits().to_le_bytes());
    out[24..32].copy_from_slice(&commit.claimable_on_target.bits().to_le_bytes());
    out[32..64].copy_from_slice(commit.stark_state_root.as_bytes());
    out
}

fn decode_commit(bytes: &[u8]) -> Option<LocalityBridgeCommit> {
    if bytes.len() != BRIDGE_WIRE_LEN {
        return None;
    }
    Some(LocalityBridgeCommit {
        source_zone_id: u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?),
        target_zone_id: u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?),
        source_epoch: EpochId(u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?)),
        burned_on_source: Amount::from_bits(u64::from_le_bytes(
            bytes.get(16..24)?.try_into().ok()?,
        )),
        claimable_on_target: Amount::from_bits(u64::from_le_bytes(
            bytes.get(24..32)?.try_into().ok()?,
        )),
        stark_state_root: Hash32::from_bytes(bytes.get(32..64)?.try_into().ok()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x6c; 32];

    fn pair(a: TransportLocator, b: TransportLocator) -> (LoopbackEndpoint, LoopbackEndpoint) {
        (
            LoopbackEndpoint::open(a, KEY).expect("loopback endpoint"),
            LoopbackEndpoint::open(b, KEY).expect("loopback endpoint"),
        )
    }

    fn kind_pairs() -> [(TransportLocator, TransportLocator); 3] {
        [
            (
                TransportLocator::SubGhzLoRa {
                    freq_khz: 915_000,
                    slot: 1,
                },
                TransportLocator::SubGhzLoRa {
                    freq_khz: 915_000,
                    slot: 2,
                },
            ),
            (
                TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]),
                TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 7]),
            ),
            (
                TransportLocator::DelayTolerantBundle {
                    endpoint_id: "dtn://earth.xcr/relay".to_owned(),
                    one_way_light_secs: 1,
                },
                TransportLocator::DelayTolerantBundle {
                    endpoint_id: "dtn://mars.xcr/relay".to_owned(),
                    one_way_light_secs: 740,
                },
            ),
        ]
    }

    fn conserved() -> LocalityBridgeCommit {
        LocalityBridgeCommit {
            source_zone_id: 1,
            target_zone_id: 2,
            source_epoch: EpochId(1_000),
            burned_on_source: Amount::from_credits(250).unwrap(),
            claimable_on_target: Amount::from_credits(250).unwrap(),
            stark_state_root: Hash32::from_bytes([0x99; 32]),
        }
    }

    fn unconserved() -> LocalityBridgeCommit {
        LocalityBridgeCommit {
            source_zone_id: 1,
            target_zone_id: 2,
            source_epoch: EpochId(1_000),
            burned_on_source: Amount::from_credits(250).unwrap(),
            claimable_on_target: Amount::from_credits(249).unwrap(),
            stark_state_root: Hash32::from_bytes([0x99; 32]),
        }
    }

    #[test]
    fn each_kind_delivers_a_small_authenticated_payload() {
        let payload = b"xcr-locality";
        for (left, right) in kind_pairs() {
            let (a, b) = pair(left, right);
            assert_eq!(a.deliver_payload(&b, payload), Some(payload.to_vec()));
            assert_eq!(b.deliver_payload(&a, payload), Some(payload.to_vec()));

            let frame = a.seal_payload(payload).expect("frame");
            let mut forged = frame.clone();
            let last = forged.len() - 1;
            forged[last] ^= 0x01;
            assert!(
                b.open_frame(&forged).is_none(),
                "a bad authenticator was accepted"
            );
            let mut flipped = frame.clone();
            let mid = flipped.len() / 2;
            flipped[mid] ^= 0x01;
            assert!(
                b.open_frame(&flipped).is_none(),
                "a tampered frame was accepted"
            );

            let outsider = LoopbackEndpoint::open(a.locator.clone(), [0x11; 32]).expect("endpoint");
            assert!(outsider.open_frame(&frame).is_none());
        }
    }

    #[test]
    fn a_bridge_commit_that_breaks_conservation_is_dropped() {
        let bad = unconserved();
        assert!(!bad.is_conservation_valid());
        let good = conserved();
        assert!(good.is_conservation_valid());
        for (left, right) in kind_pairs() {
            let (a, b) = pair(left, right);
            assert!(a.seal_bridge(&bad).is_none());
            assert!(a.deliver_bridge(&b, &bad).is_none());
            let raw = a
                .seal_frame(CLASS_BRIDGE, &encode_commit(&bad))
                .expect("authenticated frame of a non-conserving commit");
            assert!(
                b.open_frame(&raw).is_none(),
                "a non-conserving commit was delivered"
            );
            assert_eq!(a.deliver_bridge(&b, &good), Some(good));
        }
    }

    #[test]
    fn a_truncated_or_wrong_kind_frame_is_refused() {
        let (lora_a, lora_b) = pair(
            TransportLocator::SubGhzLoRa {
                freq_khz: 868_000,
                slot: 3,
            },
            TransportLocator::SubGhzLoRa {
                freq_khz: 868_000,
                slot: 4,
            },
        );
        let (ble, _ble_peer) = pair(
            TransportLocator::BleLocalMesh([9, 8, 7, 6, 5, 4]),
            TransportLocator::BleLocalMesh([9, 8, 7, 6, 5, 3]),
        );
        let (dtn, _) = pair(
            TransportLocator::DelayTolerantBundle {
                endpoint_id: "dtn://luna.xcr/relay".to_owned(),
                one_way_light_secs: 2,
            },
            TransportLocator::DelayTolerantBundle {
                endpoint_id: "dtn://luna.xcr/peer".to_owned(),
                one_way_light_secs: 2,
            },
        );

        let frame = lora_a.seal_payload(b"ping").expect("frame");
        assert!(lora_b.open_frame(&frame).is_some());
        assert!(lora_b.open_frame(&frame[..frame.len() - 1]).is_none());
        assert!(lora_b.open_frame(&frame[..4]).is_none());
        assert!(lora_b.open_frame(&frame[..frame.len() / 2]).is_none());
        assert!(lora_b.open_frame(&[]).is_none());
        let mut trailing = frame.clone();
        trailing.push(0);
        assert!(lora_b.open_frame(&trailing).is_none());

        let mut long_len = frame.clone();
        // Length sits just after magic (4) + SubGhzLoRa body (tag + freq + slot = 7) + class (1).
        let len_at = 4 + 7 + 1;
        long_len[len_at] = 0xff;
        long_len[len_at + 1] = 0xff;
        assert!(lora_b.open_frame(&long_len).is_none());

        assert!(
            ble.open_frame(&frame).is_none(),
            "BLE accepted a LoRa frame"
        );
        assert!(
            dtn.open_frame(&frame).is_none(),
            "DTN accepted a LoRa frame"
        );
        assert!(lora_a.deliver_payload(&ble, b"ping").is_none());
        assert!(lora_a.deliver_payload(&dtn, b"ping").is_none());

        let ble_frame = ble.seal_payload(b"near").expect("ble frame");
        assert!(lora_b.open_frame(&ble_frame).is_none());
        assert!(dtn.open_frame(&ble_frame).is_none());
        let dtn_frame = dtn.seal_payload(b"far").expect("dtn frame");
        assert!(lora_b.open_frame(&dtn_frame).is_none());
        assert!(ble.open_frame(&dtn_frame).is_none());

        assert!(
            LoopbackEndpoint::open(
                TransportLocator::UdpIpv4 {
                    ip: [127, 0, 0, 1],
                    port: 9,
                },
                KEY,
            )
            .is_none()
        );
        assert!(
            LoopbackEndpoint::open(TransportLocator::OverlayPubkeyRoute([0xab; 32]), KEY).is_none()
        );
        assert!(
            LoopbackEndpoint::open(
                TransportLocator::DelayTolerantBundle {
                    endpoint_id: String::new(),
                    one_way_light_secs: 1,
                },
                KEY,
            )
            .is_none()
        );
        assert!(lora_a.seal_payload(&[]).is_none());
        assert!(
            lora_a
                .seal_payload(&[0u8; MAX_LOOPBACK_PAYLOAD + 1])
                .is_none()
        );
    }
}
