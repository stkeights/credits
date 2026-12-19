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

//! Freeze domain-separation inventory for long-lived non-contract digests.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: This metadata inventory table is a documentation/audit index only.
//! - `[CONSENSUS-FROZEN]`: Changing any actual domain-separation string at its call site forks
//!   mainnet (or breaks `[P2P-WIRE-FROZEN]` / `[INTEROP-FROZEN]` off-chain protocols).
//!
//! Contract signing domains stay in `xcr-contracts` `new_domains` firewall. This inventory covers
//! crypto / mesh / storage / consensus / light / pool string domains and **reserves successors**
//! so a later suite bump activates a pre-named domain instead of inventing one after freeze.
//!
//! Naked [`xcr_primitives::Hash32`] digests are the V1_256 payload of
//! [`xcr_primitives::StateCommitment`]; V2/V3 tags are width successors already in that enum.

/// Long-lived active domain strings (must remain unique; no silent rename).
pub const ACTIVE: &[&str] = &[
    // Crypto / hybrid / FORS / address
    "XCR.HYBRID.ACCOUNT.V1",
    "XCR.HYBRID.KEY_BUNDLE.V1",
    "XCR.HYBRID.ML_DSA_XI.V1",
    "XCR.HYBRID.MLDSA_RND.V1",
    "XCR.ADDRESS.TEXT.V1",
    "XCR.ACCOUNT.ADDR.V1",
    "XCR.ACCOUNT.KEY_ROTATION.V2",
    "XCR.FORS.PUB_SEED.V1",
    "XCR.FORS.SK_LEAF.V1",
    "XCR.FORS.LEAF.V1",
    "XCR.FORS.NODE.V1",
    "XCR.FORS.ROOT.V1",
    "XCR.FORS.MSG_INDEX.V1",
    "XCR.FAST_SIG.SK.V2",
    "XCR.SCHNORR.CHAL.V1",
    "XCR.SCHNORR.HEDGED.V1",
    "XCR.SCHNORR.NONCE.V1",
    "XCR.MULTISIG.POLICY.V1",
    "XCR.MULTISIG.SIGN.V1",
    // HD derivation (XCR-32/39) & SLH-DSA (FIPS 205)
    "XCR.HD.MASTER.V1",
    "XCR.HD.MASTER32.V1",
    "XCR.HD.DERIVE.V1",
    "XCR.SLH_DSA.ACCOUNT.V1",
    "XCR.SLH_DSA_256S.ACCOUNT.V1",
    "XCR.SLH_DSA_256S.PK.V1",
    // WOTS+ / Pedersen / Stealth V3 / P2P Handshake V3
    "XCR.WOTS.PUB_SEED.V1",
    "XCR.WOTS.SK.V2",
    "XCR.WOTS.STEP.V2",
    "XCR.WOTS.LEAF.V3",
    "XCR.WOTS.NODE.V3",
    "XCR.WOTS.ROOT.V3",
    "XCR.WOTS.MSG.V1",
    "XCR.PEDERSEN.H.V1",
    "XCR.STEALTH.ADDRESS_ID.V1",
    "XCR.STEALTH.CLAIM_MSG.V3",
    "XCR.STEALTH.EPH_SK.V1",
    "XCR.STEALTH.JANUS.V3",
    "XCR.STEALTH.KEM_M.V1",
    "XCR.STEALTH.MEMO.V3",
    "XCR.STEALTH.MEMO_AEAD.V3",
    "XCR.STEALTH.MEMO_ENC.V1",
    "XCR.STEALTH.MEMO_KEY.V3",
    "XCR.STEALTH.MEMO_MAC.V1",
    "XCR.STEALTH.OT_ADDR.V3",
    "XCR.STEALTH.OT_SPEND_SEED.V2",
    "XCR.STEALTH.OVK.V3",
    "XCR.STEALTH.OVK_NONCE.V3",
    "XCR.STEALTH.PQ_CLAIM_MSG.V3",
    "XCR.STEALTH.PQ_WOTS_PUB.V3",
    "XCR.STEALTH.PQ_WOTS_SEED.V3",
    "XCR.STEALTH.SCAN_KEM_D.V1",
    "XCR.STEALTH.SCAN_KEM_Z.V1",
    "XCR.STEALTH.SCAN_SK.V1",
    "XCR.STEALTH.SCAN_TAG.V1",
    "XCR.STEALTH.SCAN_TAG.V2",
    "XCR.STEALTH.SHARED.V3",
    "XCR.STEALTH.SPEND_SEED.V2",
    "XCR.STEALTH.TWEAK.V3",
    "XCR.P2P.NOISE_STATIC_SK.V1",
    "XCR.P2P.SESSION_REKEY.V1",
    "XCR.P2P.VALIDATOR_SK.V1",
    "XCR.HS.V2.NETWORK",
    "XCR.HS.V3.AUTH",
    "XCR.HS.V3.AUTH.INITIATOR",
    "XCR.HS.V3.AUTH.RESPONDER",
    "XCR.HS.V3.CONFIRM.INITIATOR",
    "XCR.HS.V3.CONFIRM.RESPONDER",
    "XCR.HS.V3.COOKIE",
    "XCR.HS.V3.FLIGHT3.KEY",
    "XCR.HS.V3.FLIGHT3.NONCE",
    "XCR.HS.V3.FLIGHT4.KEY",
    "XCR.HS.V3.FLIGHT4.NONCE",
    "XCR.HS.V3.INIT_HASH",
    "XCR.HS.V3.INITIATOR_EPH_SK",
    "XCR.HS.V3.KEM_D",
    "XCR.HS.V3.KEM_M",
    "XCR.HS.V3.KEM_Z",
    "XCR.HS.V3.KEY.I2R",
    "XCR.HS.V3.KEY.R2I",
    "XCR.HS.V3.PRK",
    "XCR.HS.V3.RESPONDER_EPH_SK",
    "XCR.HS.V3.RESUME.I2R",
    "XCR.HS.V3.RESUME.PRK",
    "XCR.HS.V3.RESUME.R2I",
    "XCR.HS.V3.RESUME.SID",
    "XCR.HS.V3.SECRET",
    "XCR.HS.V3.SESSION_ID",
    "XCR.HS.V3.TICKET.AAD",
    "XCR.HS.V3.TICKET.KEY",
    "XCR.HS.V3.TRANSCRIPT.EXCHANGE",
    "XCR.HS.V3.TRANSCRIPT.SIGNED",
    // Mesh / seal / epoch
    "XCR.MESH.SEAL.V6",
    "XCR.MESH.SEAL_BODY.V1",
    "XCR.MESH.SEAL_BODY.V2",
    "XCR.MESH.SEAL_BODY.V3",
    "XCR.MESH.SEAL.SHARE.V3",
    "XCR.MESH.COMMITTEE.V1",
    "XCR.MESH.EPOCH0_SEED.V1",
    "XCR.MESH.NEXT_EPOCH_SEED.V1",
    "XCR.MESH.SEAL_ENTROPY.V2",
    "XCR.MESH.SEAL_ENTROPY_STEP.V2",
    "XCR.SEED.PRE_VDF.V1",
    "XCR.SEED.VDF_STEP.V1",
    // Share / PoNC
    "XCR.SHAREDAG.ID.V2",
    "XCR.SHAREDAG.ID.V3",
    "XCR.PONC.FINAL.V2",
    "XCR.PONC.V2.FINAL.V1",
    "XCR.PONC.SCRATCH.V2",
    "XCR.PONC.ZK_FOLD_CTX.V3",
    "XCR.PONC.EARN_ONLY_WORKER.V1",
    "XCR.PONC.REWARD_BOUND_WORKER.V1",
    "XCR.PONC.PAYOUT_LEAF.V1",
    "XCR.PONC.PAYOUT_NODE.V1",
    "XCR.PONC.PAYOUT_ROOT.V1",
    // Storage / light
    "XCR.STORAGE.STATE_ROOT.V3",
    "XCR.STORAGE.STATE_ROOT.V4",
    "XCR.STORAGE.STATE_ROOT.V5",
    "XCR.STATE.WORK_RATE.V1",
    "XCR.STATE.DUST_SWEPT.V1",
    "XCR.STATE.POCKET_LEAF.V5",
    "XCR.STATE.VAULT_LEAF.V2",
    "XCR.STATE_LEAF.SWAP_OFFER.V1",
    "XCR.ARCHIVE.REVIVE_NULLIFIER.V3",
    "XCR.LIGHT.ACCOUNT_LEAF.V3",
    "XCR.LIGHT.ACCOUNT_LEAF.V4",
    "XCR.LIGHT.EPOCH_HDR.V1",
    "XCR.LIGHT.CHAIN_SEAL.V2",
    "XCR.LIGHT.CHAIN_SEAL.V3",
    "XCR.LC.SUPPLY.V2",
    "XCR.LIGHT.EMPTY_STATE_LEAF.V1",
    "XCR.LIGHT.STATE_NODE.V1",
    "XCR.LIGHT.GENESIS_SEAL.V1",
    // Consensus BFT
    "XCR.CONSENSUS.SEAL_PROPOSAL.V2",
    "XCR.CONSENSUS.SEAL_VOTE.V2",
    "XCR.CONSENSUS.SEAL_VOTE.V3",
    "XCR.CONSENSUS.BATCH_VOTE.V2",
    "XCR.CONSENSUS.VOTE_LEAF.V1",
    "XCR.CONSENSUS.VOTE_NODE.V1",
    "XCR.CONSENSUS.VOTE_ROOT.V1",
    "XCR.BFTDAG.BATCH.V1",
    "XCR.BFTDAG.CERT.V1",
    "XCR.BFTDAG.VERTEX.V4",
    // Relay / networking
    "XCR.RELAY.RECEIPT.V1",
    "XCR.RELAY.RECEIPT_ROOT.V1",
    "XCR.RELAY.RECEIPT_LEAF.V1",
    "XCR.RELAY.RECEIPT_NODE.V1",
    "XCR.RELAY.CONTEXT.V1",
    "XCR.NET.ALT_LINK.V1",
    "XCR.NET.RELAY_RECEIPT.V2",
    "XCR.P2P.HELLO_NETWORK.V2",
    "XCR.LANE.NO_NULLIFIER.V1",
    // Tx signing
    "XCR.TX.FAST_TRANSFER.V3",
    "XCR.TX.BATCH_FAST_TRANSFER.V1",
    "XCR.TX.DIRECT_STEALTH_TRANSFER.V1",
    "XCR.TX.VAULT_QUEUE.V3",
    "XCR.TX.VAULT_CANCEL.V3",
    "XCR.TX.PLAIN_VALUE.V1",
    "XCR.TX.PLAIN_WIRE.V1",
    // Pool string domains (circuit numeric domains pinned in Wave C commit 11)
    "XCR.POOL.TX.ID.V2",
    "XCR.POOL.TX.BINDING.V2",
    "XCR.POOL.DIVERSIFY.V1",
    "XCR.POOL.NOTE.VIEWTAG.V3",
    "XCR.POOL.NOTE.SHARED.V3",
    "XCR.POOL.NOTE.MAC.V3",
    "XCR.ISO20022.AEAD.V2",
    "XCR.POOL.NULLIFIER.KEY.V1",
    "XCR.HOLDER.SIGNAL.OP.V1",
    "XCR.STARK.PQ_SOLVENCY_RESERVES.V2",
    "XCR.STARK.PQ_SOLVENCY_RESERVES.V3",
    // Oblivious Message Retrieval (PVW + RNS-BFV)
    "XCR.OMR.PK.V1",
    "XCR.OMR.PK_ID.V1",
    "XCR.OMR.TAG.V1",
    "XCR.OMR.TAG.V2",
    "XCR.OMR.MATRIX.V1",
    "XCR.OMR.PRG.V1",
    // Shards
    "XCR.SHARD.LEAF.V1",
    "XCR.SHARD.NODE.V1",
    "XCR.SHARD.TX_ROOT.V1",
    "XCR.SHARD.ASSIGN.V1",
    // Node snapshots, BFT-DAG ordering, relay bundles, CLI / stealth / DEX / legacy / handles (M1A + M1B)
    "XCR.NODE.SNAPSHOT_ROOT.V1",
    "XCR.NODE.SNAPSHOT_ROOT.V2",
    "XCR.NODE.SNAPSHOT_ITEMS.V1",
    "XCR.NODE.SNAPSHOT_ITEMS.V2",
    "XCR.SEAL.BFTDAG.ORDER.V1",
    "XCR.SEAL.RELAY_BUNDLE.V1",
    "XCR.CLI.COMMIT_TAG.V1",
    "XCR.STEALTH.CLAIM_NULL.V1",
    "XCR.STEALTH.CLAIM_NULL.V2",
    "XCR.POOL.SPEND_VOTE.V1",
    "XCR.DEX.EPOCH_ORDER.V1",
    "XCR.LEGACY.HEIR_ESCROW_TOPUP.V1",
    "XCR.LEGACY.CASCADE.V1",
    "XCR.LEGACY.CASCADE_TAKE_BACK.V1",
    "XCR.LEGACY.CASCADE_TAKE_BACK_NULL.V1",
    "XCR.LEGACY.HELD_PAYOUT.V1",
    "XCR.LEGACY.DIRECT_POCKETS.V1",
    "XCR.LEGACY.STEALTH_PAYOUT.V1",
    "XCR.LEGACY.FINALIZE.V1",
    "XCR.LEGACY.FINALIZE_EXEC.V1",
    "XCR.LEGACY.TOKEN_SPLIT.V1",
    "XCR.LEGACY.DEED_TRANSFER.V1",
    "XCR.HANDLE.FREED.V1",
    // Operator & custodian key-ceremony KDF (operator_keys)
    "XCR.KEYS.V1",
    "XCR.KEYS.CLASSICAL.V1",
    "XCR.KEYS.ENROLL.V1",
    "XCR.KEYS.AUTHENTICATION.V1",
    "XCR.KEYS.RELEASE.V1",
    "XCR.KEYS.NODE.V1",
    "XCR.KEYS.MINER.V1",
    "XCR.KEYS.WALLET.V1",
    "XCR.KEYS.SSH_SEED.V1",
    "XCR.KEYS.CANDIDATE.V1",
    // Wallet derivation, seed version marks, guardian keys & pool keys (wallet_derivation)
    "XCR.WALLET.NETWORK_SEED.V1",
    "XCR.SEED.VERSION_MARK.V2",
    "XCR.SEED.CANDIDATE.V2",
    "XCR.WALLET.POCKET_KEY.V1",
    "XCR.WALLET.STEALTH_KEY.V1",
    "XCR.WALLET.PQ_GUARDIAN.V1",
    "XCR.GUARDIAN.FRESH_KEY.V1",
    "XCR.GUARDIAN.STATELESS_HYBRID.V1",
    "XCR.WALLET.POOL_KEYS.V1",
    "XCR.WALLET.POOL_SCAN_CACHE.V1",
    // Multichain sealed history & state records (multichain_hd)
    "XCR.MULTICHAIN.HISTORY_KEY.V1",
    "XCR.MULTICHAIN.HISTORY_NONCE.V1",
    "XCR.MULTICHAIN.STATE_KEY.V1",
    "XCR.MULTICHAIN.STATE_NONCE.V1",
    // Keystore codecs: Argon2id + legacy XCRENC01..04 + duress slots (keystore_codec)
    "XCR.KEYSTORE.ARGON2ID.V1",
    "XCR.KEYSTORE.KDF_INIT.V1",
    "XCR.KEYSTORE.KDF_FOLD.V1",
    "XCR.KEYSTORE.KDF_ITER.V1",
    "XCR.KEYSTORE.STREAM.V1",
    "XCR.KEYSTORE.MAC.V1",
    "XCR.KEYSTORE.KDF_INIT.V3",
    "XCR.KEYSTORE.KDF_FOLD.V3",
    "XCR.KEYSTORE.KDF_ITER.V3",
    "XCR.KEYSTORE.STREAM.V3",
    "XCR.KEYSTORE.MAC.V3",
    "XCR.DURESS.SLOT_STREAM.V1",
    "XCR.DURESS.SLOT_CHECK.ALONE.V1",
    "XCR.DURESS.SLOT_CHECK.GUARDED.V1",
    "XCR.DURESS.SLOT_CHECK.DECOY.V1",
    // Backup, QR, URI, watch-only, sealed-blob & gateway interop codecs (xcr-contracts)
    "XCR.CENTURY.BACKUP.V1",
    "XCR.SHAMIR.SHARE_CHK.V1",
    "XCR.SHAMIR.SECRET_MAC.V1",
    "XCR.SHAMIR.SET_ID.V1",
    "XCR.SHAMIR.COEFF.V1",
    "XCR.TEXT.PARTS.V1",
    "XCR.VOUCHER.EPH.V1",
    "XCR.WATCH_ONLY.URI.V1",
    "XCR.NOTEBOOK.KEY.V1",
    "XCR.NOTEBOOK.STREAM.V1",
    "XCR.NOTEBOOK.MAC.V1",
    "XCR.GW.HTLC_STORE_KEY.V1",
    "XCR.GW.VOUCHER_STORE_KEY.V1",
    "XCR.GW.VOUCHER_REF.V1",
    "XCR.GW.MICROPASS.KEY.V1",
    "XCR.GW.MICROPASS.SITE.V1",
    "XCR.GW.MICROPASS.PAID.V1",
    "XCR.GATEWAY.HTTP402.CHALLENGE.V1",
    // On-disk framing, KV WAL, RAID-6 scrub & node persistence envelopes (xcr-state::disk_formats)
    "XCR.KV.WAL.V1",
    "XCR.STORAGE.WAL_SCRUB_MAC.V1",
    "XCR.NODE.SEAL_CHAIN.V1",
    "XCR.NODE.SEAL_SNAPSHOT_FILE.V1",
    "XCR.NODE.EPOCH_STATE.V1",
    "XCR.NODE.STEALTH_V3_META.V1",
    "XCR.NODE.POOL_SPEND_VOTES.V1",
    "XCR.NODE.CERTIFIED_COMMITS.V1",
    "XCR.NODE.CONTRACT_RECEIPTS.V1",
    "XCR.NODE.REWARD_POLICY.V1",
    // Transport framing, alt-transport, discovery, release authority & cold-sign wire (xcr-wire-protocol)
    "XCR.NET.INBOUND_HANDSHAKE_ID.V1",
    "XCR.NET.STATELESS_COOKIE.V1",
    "XCR.NET.XQF3_FRAG_MAC.V1",
    "XCR.NET.XQF3_KEY_DERIVE.I2R.V1",
    "XCR.NET.XQF3_KEY_DERIVE.R2I.V1",
    "XCR.NET.XQF3_KEY_DERIVE.V1",
    "XCR.NET.DTN_BUNDLE_ID.V1",
    "XCR.NET.LOCALITY_BRIDGE_NULLIFIER.V1",
    "XCR.NET.LOOPBACK_LINK.V1",
    "XCR.NET.OVERLAY_PAIR_KEY.V1",
    "XCR.MAINLINE_DHT.RENDEZVOUS.V1:",
    "XCR.P2P.SKETCH_LINK_KEY.V1",
    "XCR.P2P.SKETCH_ROTATION.V1",
    "XCR.SERVERLESS.DHT_RENDEZVOUS.V1",
    "XCR.SERVERLESS.HOLE_PUNCH_NONCE.V1",
    "XCR.SERVERLESS.HOLE_PUNCH_PROBE.V1",
    "XCR.SERVERLESS.LAN_BEACON_MAC.V1",
    "XCR.SERVERLESS.LAN_BEACON_TAG.V1",
    "XCR.DESKTOP.UPDATE_MANIFEST.MULTI_OS.V1",
    "XCR.DESKTOP.UPDATE_MANIFEST.V1",
    "XCR.DESKTOP.UPDATE_MANIFEST.V2",
    "XCR.DESKTOP.UPDATE_MANIFEST.V2.MULTI",
    "XCR.DESKTOP.UPDATE_MANIFEST.V3",
    "XCR.DESKTOP.UPDATE_MANIFEST.V3.MULTI",
    "XCR.NODE_RELEASE.BUILD_HASH.V1",
    "XCR.NODE_RELEASE.CHUNK.V1",
    "XCR.NODE_RELEASE.MANIFEST.HYBRID.V1",
    "XCR.NODE_RELEASE.MANIFEST.V1",
    "XCR.NODE_RELEASE.NODE.V1",
    "XCR.NODE_RELEASE.REPRO_BUILD_ATTEST.V1",
    "XCR.NODE_RELEASE.ROLLOUT_SLOT.V1",
    "XCR.RELEASE.ARCHIVES.AUTHORITY.V1",
    "XCR.RELEASE.ARCHIVES.CLASSICAL.V1",
    "XCR.RELEASE.ARCHIVES.V1",
    "XCR.RELEASE.HYBRID_KEY.V1",
    "XCR.RELEASE.POLICY_ROTATION.V1",
    "XCR.RELEASE.SIGNING_KEY.V1",
    "XCR.COLD.CLAIM_REQUEST.V1",
    "XCR.RESERVES.CUSTODIAN.V1",
    "XCR.RESERVES.CUSTOMER.V1",
    "XCR.RESERVES.ORDER.V1",
    "XCR.RESERVES.PQ_SALT.V1",
    "XCR.RESERVES.SALT.V1",
    "XCR.RESERVES.SURPLUS_SEED.V2",
];

/// Reserved successor domains: named now, unused in production hashing until a signalled suite bump.
pub const RESERVED_SUCCESSORS: &[&str] = &[
    "XCR.HYBRID.ACCOUNT.V2",
    "XCR.ADDRESS.TEXT.V2",
    "XCR.ACCOUNT.KEY_ROTATION.V3",
    "XCR.FORS.PUB_SEED.V2",
    "XCR.FORS.ROOT.V2",
    "XCR.MESH.SEAL.V7",
    "XCR.MESH.SEAL_BODY.V4",
    "XCR.SHAREDAG.ID.V4",
    "XCR.STORAGE.STATE_ROOT.V6",
    "XCR.LIGHT.ACCOUNT_LEAF.V5",
    "XCR.LIGHT.CHAIN_SEAL.V4",
    "XCR.TX.FAST_TRANSFER.V4",
    "XCR.POOL.TX.ID.V3",
    "XCR.POOL.TX.BINDING.V3",
    "XCR.PONC.ZK_FOLD_CTX.V4",
    "XCR.CONSENSUS.SEAL_PROPOSAL.V3",
    "XCR.CONSENSUS.SEAL_VOTE.V4",
    "XCR.STARK.PQ_SOLVENCY_RESERVES.V4",
];

/// Every active and reserved domain string (for uniqueness checks).
pub fn all_listed() -> impl Iterator<Item = &'static str> {
    ACTIVE
        .iter()
        .copied()
        .chain(RESERVED_SUCCESSORS.iter().copied())
}
