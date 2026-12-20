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

//! The `XCR1` frame every packet's payload travels in, and the relay receipt that credits an
//! edge node for carrying them.

use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_crypto::{chain_domain_hash, domain_hash, sha256};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

/// 4-byte wire protocol magic (`"XCR1"`).
pub const WIRE_MAGIC: [u8; 4] = *b"XCR1";

/// Minimum supported wire version for envelope negotiation.
pub const MIN_WIRE_VERSION: u8 = 1;

/// Maximum supported wire version for envelope negotiation.
pub const MAX_WIRE_VERSION: u8 = 2;

/// Protocol wire version emitted by encoders.
pub const WIRE_VERSION: u8 = MAX_WIRE_VERSION;

/// Multiplexed QUIC stream message categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelTag {
    ShareDagGossip = 1,
    FastPathRequest = 2,
    FastPathVote = 3,
    FinalityCertificate = 4,
    BftDagVertex = 5,
    ClientRpcRequest = 6,
    ClientRpcResponse = 7,
    P2pHandshake = 8,
    P2pEncryptedMesh = 9,
}

impl ChannelTag {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ShareDagGossip),
            2 => Some(Self::FastPathRequest),
            3 => Some(Self::FastPathVote),
            4 => Some(Self::FinalityCertificate),
            5 => Some(Self::BftDagVertex),
            6 => Some(Self::ClientRpcRequest),
            7 => Some(Self::ClientRpcResponse),
            8 => Some(Self::P2pHandshake),
            9 => Some(Self::P2pEncryptedMesh),
            _ => None,
        }
    }
}

/// Checksummed / integrity-checked binary wire packet (`XCR1` + version + channel + length +
/// payload + 8-byte SHA-256 checksum; transport authentication is provided at the Noise/QUIC layer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub channel: ChannelTag,
    pub payload: Vec<u8>,
}

impl WireFrame {
    /// Checked encoder returning [`WireError`] when `payload` exceeds
    /// [`crate::MAX_FRAGMENTED_PACKET_BYTES`] or `u32::MAX`. Leaves `out` unchanged on error.
    pub fn try_encode_raw_into(
        channel: ChannelTag,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        let max = crate::MAX_FRAGMENTED_PACKET_BYTES.min(u32::MAX as usize);
        if payload.len() > max {
            return Err(WireError::LengthOverflow {
                len: payload.len(),
                max,
            });
        }
        let len_u32 = u32::try_from(payload.len()).map_err(|_| WireError::LengthOverflow {
            len: payload.len(),
            max: u32::MAX as usize,
        })?;
        let start = out.len();
        out.reserve(18 + payload.len());
        out.extend_from_slice(&WIRE_MAGIC);
        out.push(WIRE_VERSION);
        out.push(channel as u8);
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(payload);
        // 8-byte SHA-256 integrity checksum (not a cryptographic MAC).
        let checksum = sha256(&out[start..]);
        out.extend_from_slice(&checksum[..8]);
        Ok(())
    }

    pub fn encode_raw_into(channel: ChannelTag, payload: &[u8], out: &mut Vec<u8>) {
        Self::try_encode_raw_into(channel, payload, out)
            .expect("WireFrame payload exceeds MAX_FRAGMENTED_PACKET_BYTES");
    }

    /// Fallible encoder returning [`WireError`] when `self.payload` exceeds
    /// [`crate::MAX_FRAGMENTED_PACKET_BYTES`] or `u32::MAX`.
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        let mut buf = Vec::with_capacity(18usize.saturating_add(self.payload.len()));
        Self::try_encode_raw_into(self.channel, &self.payload, &mut buf)?;
        Ok(buf)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(18 + self.payload.len());
        Self::encode_raw_into(self.channel, &self.payload, &mut buf);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 18
            || bytes[0..4] != WIRE_MAGIC
            || !(MIN_WIRE_VERSION..=MAX_WIRE_VERSION).contains(&bytes[4])
        {
            return None;
        }
        let channel = ChannelTag::from_u8(bytes[5])?;
        let payload_len =
            usize::try_from(u32::from_le_bytes(bytes[6..10].try_into().ok()?)).ok()?;
        if payload_len > crate::MAX_FRAGMENTED_PACKET_BYTES {
            return None;
        }
        // Checked: on a 32-bit target a declared length near `u32::MAX` would overflow.
        if Some(bytes.len()) != payload_len.checked_add(10 + 8) {
            return None;
        }
        let body = &bytes[..10 + payload_len];
        let expected_tag = sha256(body);
        if bytes[10 + payload_len..] != expected_tag[..8] {
            return None;
        }
        Some(Self {
            channel,
            payload: bytes[10..10 + payload_len].to_vec(),
        })
    }
}

/// Cryptographic receipt crediting an edge node for low-latency packet relay during an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayReceipt {
    pub epoch: EpochId,
    pub relay_node: Address,
    pub relayed_packets: u32,
    pub receipt_root: Hash32,
}

impl RelayReceipt {
    #[deprecated(
        since = "0.5.7",
        note = "use `RelayReceipt::new_in_domain` to bind `ChainDomain`"
    )]
    pub fn new(epoch: EpochId, relay_node: Address, packet_hashes: &[Hash32]) -> Self {
        let cap = packet_hashes
            .len()
            .checked_mul(32)
            .expect("RelayReceipt packet_hashes byte length overflow");
        let relayed_packets =
            u32::try_from(packet_hashes.len()).expect("RelayReceipt packet count exceeds u32::MAX");
        let mut raw = Vec::with_capacity(cap);
        for h in packet_hashes {
            raw.extend_from_slice(h.as_bytes());
        }
        let receipt_root = domain_hash(
            "XCR.NET.RELAY_RECEIPT.V1",
            &[&epoch.0.to_le_bytes(), relay_node.as_bytes(), &raw],
        );
        Self {
            epoch,
            relay_node,
            relayed_packets,
            receipt_root,
        }
    }

    /// Creates a chain-domain-bound relay receipt (`XCR.NET.RELAY_RECEIPT.V2`).
    pub fn new_in_domain(
        chain: &ChainDomain,
        epoch: EpochId,
        relay_node: Address,
        packet_hashes: &[Hash32],
    ) -> Self {
        let cap = packet_hashes
            .len()
            .checked_mul(32)
            .expect("RelayReceipt packet_hashes byte length overflow");
        let relayed_packets =
            u32::try_from(packet_hashes.len()).expect("RelayReceipt packet count exceeds u32::MAX");
        let mut raw = Vec::with_capacity(cap);
        for h in packet_hashes {
            raw.extend_from_slice(h.as_bytes());
        }
        let receipt_root = chain_domain_hash(
            "XCR.NET.RELAY_RECEIPT.V2",
            chain,
            &[&epoch.0.to_le_bytes(), relay_node.as_bytes(), &raw],
        );
        Self {
            epoch,
            relay_node,
            relayed_packets,
            receipt_root,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_frame_roundtrip_and_corruption_detection() {
        let frame = WireFrame {
            channel: ChannelTag::FastPathRequest,
            payload: b"xcr-1rtt-payload".to_vec(),
        };
        let mut raw = frame.encode();
        assert_eq!(WireFrame::decode(&raw).unwrap(), frame);

        // Flip 1 bit in payload: checksum must reject!
        raw[12] ^= 0x01;
        assert!(WireFrame::decode(&raw).is_none());
    }
}
