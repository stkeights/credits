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
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: The frozen pure `XLB1` link framing, payload class tags, and keyed MAC
//!   checks live in `xcr_wire_protocol::alt_wire` and are re-exported here.
//!
//! [`TransportLocator::SubGhzLoRa`], [`TransportLocator::BleLocalMesh`], and
//! [`TransportLocator::DelayTolerantBundle`] have no radio, Bluetooth, or bundle-protocol
//! driver in the node. [`LoopbackEndpoint`] stands in for them: two endpoints of one kind
//! exchange a short frame authenticated with a shared link key. A [`LocalityBridgeCommit`]
//! that fails [`LocalityBridgeCommit::is_conservation_valid`] is dropped. A truncated frame,
//! or a frame whose locator kind is not this endpoint's kind, is refused.
//!
//! [`TransportLocator::SubGhzLoRa`]: crate::peer_locator::TransportLocator::SubGhzLoRa
//! [`TransportLocator::BleLocalMesh`]: crate::peer_locator::TransportLocator::BleLocalMesh
//! [`TransportLocator::DelayTolerantBundle`]: crate::peer_locator::TransportLocator::DelayTolerantBundle
//! [`LocalityBridgeCommit`]: crate::delay_tolerant_bridge::LocalityBridgeCommit
//! [`LocalityBridgeCommit::is_conservation_valid`]: crate::delay_tolerant_bridge::LocalityBridgeCommit::is_conservation_valid

pub use xcr_wire_protocol::alt_wire::{LoopbackEndpoint, LoopbackMessage, MAX_LOOPBACK_PAYLOAD};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delay_tolerant_bridge::LocalityBridgeCommit;
    use crate::peer_locator::TransportLocator;
    use xcr_primitives::{Amount, EpochId, Hash32};
    use xcr_wire_protocol::alt_wire::{LOOPBACK_CLASS_BRIDGE, encode_bridge_commit};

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

            let outsider =
                LoopbackEndpoint::open(a.locator().clone(), [0x11; 32]).expect("endpoint");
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
                .seal_frame(LOOPBACK_CLASS_BRIDGE, &encode_bridge_commit(&bad))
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
