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

//! Size limits of the fields RPC messages are built from.

use xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

/// Largest quantum-safe pool transaction carried by RPC (a 53 KB proof plus notes and a
/// deposit signature fit comfortably).
pub const MAX_PQ_POOL_TX_BYTES: usize = 100 * 1024;
/// [`crate::rpc::NodeRpcResponse::PoolSpendStatus`] states: the node has never heard of the spend.
pub const POOL_SPEND_UNKNOWN: u8 = 0;
/// The committee is voting on it; it is not final yet.
pub const POOL_SPEND_VOTING: u8 = 1;
/// A quorum certified it: it is final, and the next seal places its outputs in the note tree.
pub const POOL_SPEND_FINAL: u8 = 2;
/// A seal applied it: its outputs are in the note tree and can be spent.
pub const POOL_SPEND_SETTLED: u8 = 3;
/// Its sender also signed a conflicting spend of the same note; it waits for a certificate.
pub const POOL_SPEND_FROZEN: u8 = 4;
/// It was refused, or a seal listed it and it failed its checks there.
pub const POOL_SPEND_REFUSED: u8 = 5;

/// Notes per `PqPoolNotes` page (about 1.6 KB each, so a page stays near 40 KB).
pub const PQ_POOL_NOTES_PER_PAGE: usize = 64;
/// Most bytes of notes in one page (a note is about 1.2 KB). Pages are fragmented by the
/// transport, which carries up to 128 KiB.
pub const PQ_POOL_PAGE_BYTES: usize = 96 * 1024;
/// Largest encrypted note on the wire.
pub const MAX_PQ_NOTE_WIRE_BYTES: usize = 4096;
/// Most nullifiers per `CheckPqNullifiers` query.
pub const MAX_PQ_NULLIFIER_QUERY: usize = 64;
/// Most limited keys per `GetLimitedKeyStates` query.
pub const MAX_LIMITED_KEY_QUERY: usize = 64;
/// Most pending cancellable sends in one `CancellableSends` reply.
pub const MAX_CANCELLABLE_SENDS_REPLY: usize = 64;
/// Most milestone pledges in one `MilestonePledgeList` reply.
pub const MAX_MILESTONE_PLEDGE_LIST: usize = 64;
/// Most recurring mandates in one `RecurringMandateList` reply (`IFR-18`).
pub const MAX_RECURRING_MANDATES_REPLY: usize = 64;
/// Most peers one [`NodeRpcResponse::Peers`] carries: enough for a wallet's introductions, small
/// enough for one datagram.
pub const MAX_PEERS_IN_REPLY: usize = 32;
/// Largest encoded limited-key grant: 230 bytes of fields plus the owner's signature, which is
/// up to 5,359 bytes for a hybrid account. (This was 360, which only fit Schnorr owners, so
/// every spend or revoke of a key issued by a hybrid wallet was refused as malformed.)
pub const MAX_LIMITED_KEY_GRANT_BYTES: usize = 230 + HYBRID_SIGNATURE_WITH_KEY_BYTES;
/// Largest tagged [`xcr_primitives::StateCommitment`] envelope carried in
/// `NodeRpcResponse::StateCommitmentInfo` (`CLAIM-SAFE-14`).
pub const MAX_STATE_COMMITMENT_WIRE_BYTES: usize = 128;
/// Most signed transport locator records returned in one `NodeRpcResponse::TransportLocators`
/// reply (`CLAIM-SAFE-07b`).
pub const MAX_TRANSPORT_LOCATORS_REPLY: usize = 32;
/// Largest signed transport locator record carried in `NodeRpcResponse::TransportLocators`
/// (`CLAIM-SAFE-07b`).
pub const MAX_TRANSPORT_LOCATOR_RECORD_BYTES: usize =
    crate::p2p::MAX_TRANSPORT_LOCATOR_RECORD_BYTES;
/// Largest target-zone locator byte payload carried in
/// `NodeRpcRequest::SubmitLocalityBridgeCommit` (`CLAIM-SAFE-07b`).
pub const MAX_LOCALITY_TARGET_LOCATOR_BYTES: usize = 256;
/// Largest status message carried in `NodeRpcResponse::LocalityBridgeStatus` (`CLAIM-SAFE-07b`).
pub const MAX_LOCALITY_STATUS_MESSAGE_BYTES: usize = 256;
/// Largest canonical V3 [`xcr_crypto::StealthOutput`] encoding (header + 1,024-byte OVK receipt).
pub const MAX_STEALTH_OUTPUT_V3_BYTES: usize =
    xcr_crypto::STEALTH_OUTPUT_MIN_BYTES + xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES;
/// Largest optional sealed memo carried in [`crate::rpc::NodeRpcRequest::AnnounceStealthOutputV3`].
pub const MAX_STEALTH_MEMO_V3_BYTES: usize = xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES;
/// Largest canonical V3 [`xcr_crypto::StealthClaim`] encoding (unlinkable or explicit hybrid mode).
pub const MAX_STEALTH_CLAIM_V3_BYTES: usize = 1 + 96 + HYBRID_SIGNATURE_WITH_KEY_BYTES;
/// Most 35-byte compact shielded scan headers returned in one
/// [`crate::rpc::NodeRpcResponse::PqPoolCompactHeaders`] reply (`4,096 * 35 B = 143,360 B`).
pub const MAX_COMPACT_HEADERS_PER_REPLY: usize = 4_096;
/// Most stealth outputs returned in one [`crate::rpc::NodeRpcResponse::StealthOutputsSince`]
/// reply (`256 * 2,313 B = 592,128 B`, comfortably inside [`crate::MAX_FRAGMENTED_PACKET_BYTES`]).
pub const MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE: usize = 256;

/// Largest single V3 stealth output wire item encoded inside
/// [`crate::rpc::NodeRpcResponse::StealthOutputsSince`].
const MAX_STEALTH_OUTPUT_WIRE_ITEM_BYTES: usize = 32
    + 16
    + 32
    + 1
    + (4 + 92)
    + (4 + xcr_crypto::STEALTH_KEM_CT_BYTES)
    + 16
    + (4 + xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES);
/// Largest total [`crate::rpc::NodeRpcResponse::StealthOutputsSince`] reply on the wire.
const MAX_STEALTH_OUTPUTS_SINCE_WIRE_BYTES: usize =
    1 + 2 + MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE * MAX_STEALTH_OUTPUT_WIRE_ITEM_BYTES + 8 + 8 + 1;

const _: () = assert!(MAX_STEALTH_OUTPUTS_SINCE_WIRE_BYTES <= crate::MAX_FRAGMENTED_PACKET_BYTES);

/// Clamps a client's requested `max_items` on [`crate::rpc::NodeRpcRequest::GetStealthOutputsSince`]
/// to `<=` [`MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE`].
#[inline]
pub const fn clamp_stealth_outputs_since_max_items(max_items: u16) -> usize {
    let requested = max_items as usize;
    if requested > MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE {
        MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE
    } else {
        requested
    }
}
