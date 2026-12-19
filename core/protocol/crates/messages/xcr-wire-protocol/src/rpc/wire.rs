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

use xcr_crypto::MAX_AGILE_SIG_BYTES;

/// Largest quantum-safe pool transaction carried by RPC (`160 KiB`, accommodating STARK proofs,
/// encrypted notes, and `SLH-DSA-256s` deposit signatures, `[E-04]`).
pub const MAX_PQ_POOL_TX_BYTES: usize = 160 * 1024;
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
/// Largest encoded limited-key grant: 230 bytes of fields plus the owner's agile signature up to
/// [`xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES`] (`36,864` bytes for `SLH-DSA-256s`, `[E-04]`).
pub const MAX_LIMITED_KEY_GRANT_BYTES: usize = 230 + xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES;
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
/// Largest canonical V3 [`xcr_crypto::StealthClaim`] encoding (unlinkable or agile PQ mode, `[E-04]`).
pub const MAX_STEALTH_CLAIM_V3_BYTES: usize = 1 + 96 + MAX_AGILE_SIG_BYTES;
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

/// Maximum global shielded note positions queried in one [`crate::rpc::NodeRpcRequest::GetPoolWitnesses`]
/// (`[S5-E2]`).
pub const MAX_POOL_WITNESS_POSITIONS: usize = 64;
/// Maximum Merkle authentication path depth returned in [`crate::rpc::NodeRpcResponse::PoolWitnesses`]
/// (`40` supports up to `2^40 ≈ 1.1 trillion` shielded notes, `[S5-E2]`).
pub const MAX_POOL_WITNESS_DEPTH: usize = 40;
/// Exact fixed wire byte length of one [`crate::rpc::CompactStealthHeaderWire`] (`16` bytes:
/// `seq (8) + view_tag (1) + pq_view_tag (1) + epoch_hint (4) + short_digest (2)`, `[S5-E3]`).
pub const COMPACT_STEALTH_HEADER_BYTES: usize = 16;
/// Maximum 16-byte compact stealth headers returned in one
/// [`crate::rpc::NodeRpcResponse::StealthHeadersSince`] page (`4,096 * 16 B = 64 KiB`, `[S5-E3]`).
pub const MAX_STEALTH_HEADERS_PER_PAGE: usize = 4_096;
/// Maximum full stealth announcements fetched by sequence in one
/// [`crate::rpc::NodeRpcRequest::GetStealthAnnouncementsBySeq`] /
/// [`crate::rpc::NodeRpcResponse::StealthAnnouncementsBySeq`] round-trip (`[S5-E3]`).
pub const MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ: usize = 64;
/// Maximum OMR clue/detection key bytes submitted in [`crate::rpc::NodeRpcRequest::SubmitOmrHint`]
/// (`64 KiB`, `[S5-E2]`, `[E-07]`).
pub const MAX_OMR_CLUE_KEY_BYTES: usize = 64 * 1024;
/// Maximum OMR compressed digest bytes returned in [`crate::rpc::NodeRpcResponse::OmrDigestResponse`]
/// (`256 KiB`, `[S5-E2]`, `[E-07]`).
pub const MAX_OMR_DIGEST_BYTES: usize = 256 * 1024;
/// Maximum verified Suite `0x04` recursive checkpoint chain bytes returned in
/// [`crate::rpc::NodeRpcResponse::RecursiveCheckpoint`] (`512 KiB`, `[S5-E6]`).
pub const MAX_RECURSIVE_CHECKPOINT_BYTES: usize = 512 * 1024;
/// Maximum retired-era revival proof bytes carried in
/// [`crate::rpc::NodeRpcRequest::SubmitEraMigrationRevival`] (`160 KiB`, `[E-05]`).
pub const MAX_ERA_REVIVAL_PROOF_BYTES: usize = 160 * 1024;
/// Maximum Year-200 emergency Suite `0x03` pool-exit proof bytes carried in
/// [`crate::rpc::NodeRpcRequest::SubmitEmergencyPoolExit`] (`256 KiB`, `[E-06]`).
pub const MAX_EMERGENCY_EXIT_PROOF_BYTES: usize = 256 * 1024;

const _: () = assert!(
    1 + 4 + MAX_STEALTH_HEADERS_PER_PAGE * COMPACT_STEALTH_HEADER_BYTES + 17
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);
const _: () = assert!(
    1 + 1 + MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ * (8 + MAX_STEALTH_OUTPUT_WIRE_ITEM_BYTES)
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);
const _: () = assert!(
    1 + 4 + 32 + 8 + 1 + MAX_POOL_WITNESS_POSITIONS * (8 + 32 + 1 + MAX_POOL_WITNESS_DEPTH * 32)
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);
