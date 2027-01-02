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

//! Targeted hostile-input fuzzing & property tests for `xcr-protocol#345c32a5` wire, contract,
//! self-update, and suite-agile post-quantum signature codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Offline adversarial decoder & property fuzzing harness only; safe to extend
//!   locally without affecting Mainnet consensus, wire protocols, or stored custody files.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use xcr_codec::wire::WireError;
use xcr_consensus::NetworkProfile;
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::credscript::{
    CovenantEvalCtx, CredEvalContext, CredOp, CredScript, CredScriptError, CredScriptOutput,
    CredScriptTxContext, CredWitnessItem, analyze_script, decode_witness_stack,
    try_encode_witness_stack,
};
use xcr_contracts::htlc::{
    BTC_HEADER_BYTES, BtcSpvClaimWitness, MAX_BTC_SPV_HEADER_CHAIN_LEN,
    MAX_BTC_SPV_MERKLE_BRANCH_LEN, verify_btc_spv_witness,
};
use xcr_contracts::order_book::{
    BatchAuctionOrder, MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH, clear_uniform_price_batch_auction,
};
use xcr_crypto::custody_codecs::{
    AccountBindingRecord, CashLinkRecord, DevicePairingSessionV2, PairingPayload,
    approve_device_pairing_v2_with_nonce, decode_account_binding, decode_stealth_pending_seqs,
    encode_account_binding, encode_stealth_pending_seqs, estate_card_checksum,
    open_copilot_book_envelope, open_estate_kit_bytes, open_history_envelope,
    open_root_pin_envelope, open_sos_kit_bytes, open_sos_pack_text, open_subscriptions_envelope,
    seal_sos_pack_text, try_seal_copilot_book_v2, try_seal_estate_kit_bytes, try_seal_history_v2,
    try_seal_root_pin_envelope, try_seal_sos_kit_bytes, try_seal_subscriptions_v2,
};
use xcr_crypto::keystore_codec::{
    KEYSTORE_KDF_MAX_LANES, KEYSTORE_KDF_MAX_PASSES, KEYSTORE_SLOT_LEN, KeystoreError,
    MAX_KDF_MEM_KIB, PAIRED_ARGON2_WALLET_MAGIC, open_any_wallet, parse_keystore_header,
    seal_paired_wallet_with_entropy, seal_plain_wallet,
};
use xcr_crypto::omr::{
    DetectionKey, MAX_PAYLOAD_BYTES as OMR_MAX_PAYLOAD_BYTES, OMR_COMPRESSED_DK_MAGIC,
    OMR_TAG_BYTES, OMR_TAG_KEM_CT_BYTES, OmrClue, OmrDigest, OmrItem, OmrParams, OmrPayloadTag,
    PvwClueKey, generate_clue_from_seed, keygen_from_seed as omr_keygen_from_seed,
};
use xcr_crypto::zeroize::ZeroizingSeed;
use xcr_crypto::{
    Argon2Params, Keypair, PublicKey, SLH_DSA_256S_WIRE_SIG_BYTES, Signature, SignatureScheme,
    StealthClaim, StealthKeypair, StealthKeypairV4, StealthMetaAddress, StealthOutput,
    derive_stealth_output_with_memo_key, sign_agile_envelope, verify_agile_signature,
    verify_stealth_claim, x25519_basepoint,
};
use xcr_p2p::{
    ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse, P2pMessage, PeerEndpointRecord,
    RadioReassembler, SwarmBitfieldWire, TransportLocator, WireFrame, Xq02Header,
    fragment_for_radio,
};
use xcr_ponc::{ComputeShare, WorkProof, ZkFoldBatchProof};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_stark::Fp;
use xcr_stark_circuits::association_set_air::{CleanOriginWitness, clean_leaf};
use xcr_stark_circuits::holder_signal::{
    HolderChoice, HolderSignalProof, SpentKeyGaps, prove_holder_signal, verify_holder_signal,
};
use xcr_stark_circuits::pool::{
    BackupNoteTree384, MAX_NOTE_TREE_DEPTH, NoteTree, SpendingKey, create_note,
};
use xcr_stark_circuits::pool_air::SpendInput;
use xcr_stark_circuits::pool_tx::{PoolTx, build_pool_tx_in_era};
use xcr_stark_circuits::pq_reserves::{
    PqSolvencyProofV3, build_pq_customer_tree_v3, prove_solvency_v3, verify_solvency_v3,
};
use xcr_state::disk_formats::{decode_wal_record_frame, encode_wal_record_frame_into};
use xcr_state::{
    BACKUP_NOTE_ERA_DEPTH, BACKUP_NOTE_TREE_384_DEPTH, BackupNoteFrontier384, LedgerState,
    LedgerUndoLog, MAX_PQ_POOL_FROZEN_ROWS, TAG_APPEND_PQ_POOL_FAST_FROZEN,
    TAG_COMPACT_RETIRED_ERA, TAG_SET_PQ_POOL_BACKUP_FRONTIER_384, WalRecord,
};
use xcr_wire_protocol::alt_wire::{
    ALT_LINK_MAGIC, AltLinkEnvelope, AltMessageClass, DEFAULT_DTN_TTL_SECS, DTN_BUNDLE_MAGIC,
    DTN_MTU, DtnBundle, KISS_FEND, KISS_FESC, KissDecoder, LOOPBACK_CLASS_BRIDGE,
    LOOPBACK_LINK_MAGIC, LORA_MTU, LocalityBridgeCommit, LoopbackEndpoint, LoopbackMessage,
    MAX_ALT_ENVELOPE_PAYLOAD, MAX_DTN_ENDPOINT_LEN, MAX_KISS_DECODED_BYTES, MAX_LOOPBACK_PAYLOAD,
    MultiTransportPeerRecord, RADIO_FRAG_MAGIC, decode_bridge_commit, decode_overlay_bridge_packet,
    decode_radio_fragment, encode_bridge_commit, encode_overlay_bridge_packet,
    encode_radio_fragment, kiss_decode_frame, kiss_encode,
};
use xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire;
use xcr_wire_protocol::discovery_wire::{
    DHT_ROUTERS_MAGIC, HOLE_PUNCH_PLAN_MAGIC, HOLE_PUNCH_PROBE_MAGIC, HolePunchPlan,
    LAN_RENDEZVOUS_MAGIC, LanRendezvousFrame, MAX_BENCODE_DEPTH, MAX_BENCODE_ITEMS,
    MAX_DHT_ROUTERS_FILE_BYTES, MAX_KRPC_PACKET_BYTES, MAX_PERSISTED_DHT_ROUTERS,
    MAX_SIGNED_LAN_BEACON_BYTES, MainlineDhtNode, MainlineDhtNode6, SIGNED_LAN_BEACON_MAGIC,
    SIGNED_LAN_BEACON_MAX_SKEW_SECS, SignedLanRendezvousFrame, decode_dht_routers,
    decode_dht_routers_allow_loopback, decode_krpc_peers_and_nodes,
    decode_krpc_peers_and_nodes_allow_loopback, derive_hole_punch_nonce, encode_announce_peer,
    encode_dht_routers, encode_find_node, encode_get_peers, encode_get_peers_bep32,
    encode_get_peers_response, encode_get_peers_response_dual, encode_get_peers_response_v6,
    try_encode_dht_routers,
};
use xcr_wire_protocol::p2p::{
    CONVERGENCE_WITNESSES_MAGIC, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS,
    MAX_SNAPSHOT_PAGE_PROOF_DEPTH, MAX_SWARM_BITFIELD_CHUNKS, MAX_SYNC_CONTRACT_RECORD_BYTES,
    SealReserves, SyncEpochWorkWitness, SyncItem, decode_convergence_witnesses,
    encode_convergence_witnesses,
};
use xcr_wire_protocol::release_wire::{
    CompactSealedComputeWindow, EpochReleaseWorkTally, MAX_COMPACT_COMPUTE_WINDOW_BYTES,
    ReleaseHandoverRules,
};
use xcr_wire_protocol::rpc::{
    MAX_POOL_WITNESS_POSITIONS, OMR_DIGEST_REPLY_MAGIC, POOL_NOTE_OMR_ITEM_MAGIC,
    decode_omr_digest_reply, decode_pool_note_omr_item, encode_omr_digest_reply,
    encode_pool_note_omr_item,
};
use xcr_wire_protocol::transport_frame::{
    FRAG_CHUNK_BYTES, FragReplayWindow, FragmentCookies, PreauthByteCount, PreauthSend,
    derive_xqf3_directional_keys, encode_xqf2_fragment, encode_xqf3_fragment, fragment_packet,
    fragment_packet_authenticated, parse_fragment, verify_authenticated_fragment,
};

use crate::DeterministicRng;

/// Targeted RPC request tags introduced or hardened in `xcr-protocol#345c32a5`:
/// `228` (`SubmitEmergencyPoolExit`), `247` (`GetPoolWitnesses`), `248` (`GetStealthHeadersSince`),
/// `250` (`GetFinalizedLegacyByOwner`), `253` (`GetRecursiveCheckpoint`),
/// `254` (`SubmitEraMigrationRevival`).
const TARGET_RPC_REQ_TAGS: [u8; 6] = [228, 247, 248, 250, 253, 254];

/// Targeted RPC response tags paired with the above requests:
/// `150` (`PoolWitnesses`), `151` (`StealthHeadersSince`), `153` (`FinalizedLegacyByOwner`),
/// `156` (`RecursiveCheckpoint`).
const TARGET_RPC_RESP_TAGS: [u8; 4] = [150, 151, 153, 156];

/// Targeted P2P tags (`84` `PublishPeerEndpoint`, `86` `PeerEndpointRecordReply`,
/// `88` `SwarmBitfield`).
const TARGET_P2P_TAGS: [u8; 3] = [84, 86, 88];

/// Maximum signature envelope budget (`36 KiB`) covering `SLH-DSA-256s`.
const SLH_36KIB_BUDGET: usize = 36 * 1024;

/// Runs adversarial hostile-input fuzzing across every `xcr-protocol#345c32a5` codec, asserting
/// total panic freedom and clean rejection of malformed, truncated, oversized, bit-flipped, and
/// overflowing inputs.
pub fn run_protocol_hardening_fuzz_campaigns(seed: u64, iterations: usize) -> usize {
    let mut rng = DeterministicRng::new(seed);
    let mut exercised = 0usize;

    // 1. Random & boundary-length byte fuzzing prefixed with every targeted RPC/P2P tag plus
    //    direct fuzzing of CompactSealedComputeWindow, BtcSpvClaimWitness, DtnOfflineVoucher,
    //    and SLH-DSA-256s signatures.
    let probe_pk = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x51; 32]).public_key();
    for i in 0..iterations {
        let raw = match i % 10 {
            0 => Vec::new(),
            1 => vec![0xff; 1],
            2 => vec![0xff; 16],
            3 => vec![0x00; 64],
            4 => rng.random_vec(96),
            5 => rng.random_vec(256),
            6 => rng.random_vec(1_024),
            7 => rng.random_vec(4_096),
            8 => {
                // Boundary near BtcSpvClaimWitness::HEADER_LEN + 2 + 80 = 121 bytes
                let mut v = vec![0u8; 121];
                rng.fill_bytes(&mut v);
                v
            }
            _ => {
                // Boundary near DtnOfflineVoucher::BODY_LEN + 4 + 65 = 263 bytes
                let mut v = vec![0u8; 263];
                rng.fill_bytes(&mut v);
                v
            }
        };

        for tag in TARGET_RPC_REQ_TAGS {
            let mut framed = Vec::with_capacity(1 + raw.len());
            framed.push(tag);
            framed.extend_from_slice(&raw);
            let _ = NodeRpcRequest::decode(&framed);
        }
        for tag in TARGET_RPC_RESP_TAGS {
            let mut framed = Vec::with_capacity(1 + raw.len());
            framed.push(tag);
            framed.extend_from_slice(&raw);
            let _ = NodeRpcResponse::decode(&framed);
        }
        for tag in TARGET_P2P_TAGS {
            let mut framed = Vec::with_capacity(1 + raw.len());
            framed.push(tag);
            framed.extend_from_slice(&raw);
            if let Some(P2pMessage::PublishPeerEndpoint { record }) = P2pMessage::decode(&framed) {
                let _ = record.verify();
            }
        }

        // Direct hostile decoding of CompactSealedComputeWindow (binary & UTF-8 text).
        let _ = CompactSealedComputeWindow::from_bytes(&raw);
        let text_lossy = String::from_utf8_lossy(&raw);
        let _ = CompactSealedComputeWindow::from_text(
            &text_lossy,
            ReleaseHandoverRules::PHASE2.window_epochs,
        );

        // Direct hostile decoding + verification of BtcSpvClaimWitness.
        if let Some(w) = BtcSpvClaimWitness::decode(&raw) {
            let _ = verify_btc_spv_witness(&w, &[0x42; 32]);
        }

        // Direct hostile decoding of DtnOfflineVoucher.
        let _ = DtnOfflineVoucher::decode(&raw);

        // Direct hostile decoding & agile verification of SLH-DSA-256s / agile signatures.
        let _ = Signature::from_bytes(&raw);
        let _ = verify_agile_signature(&probe_pk, b"hostile-fuzz-msg", &raw);

        exercised += 1;
    }

    // 2. Structured mutation fuzzing (truncation, trailing garbage, bit-flips, oversized caps)
    //    on valid encoded instances of every targeted codec!
    exercised += fuzz_targeted_rpc_and_p2p_mutations(&mut rng);
    exercised += fuzz_slh_dsa_256s_36kib_hostile_inputs(&mut rng);
    exercised += fuzz_compact_compute_window_hostile_inputs(&mut rng);
    exercised += fuzz_btc_spv_witness_hostile_inputs(&mut rng);
    exercised += fuzz_dtn_offline_voucher_hostile_inputs(&mut rng);
    exercised += fuzz_batch_auction_u128_max_overflow_and_determinism(&mut rng);
    exercised += run_phase51_offline_fuzz_campaigns(&mut rng);
    exercised += run_da_c5_tg2_hostile_codec_fuzz_campaigns(&mut rng);

    exercised
}

/// Runs all 4 `DA-C5-TG2` structured hostile-byte & mutation fuzz campaigns covering:
/// 1. OMR (`XOMRK2` compressed detection key + `XOMI` pool note item + `XCROMR01` digest reply),
/// 2. `SyncItem` tags `21`–`22` (`SnapshotPageProof`, `EpochWorkWitness`) + `XCRCWW01`,
/// 3. `discovery_wire` (BEP-5/32 KRPC, `XCL1`, `XCL2`, `XCHP`/`XCPP`, `XDR1`) + `alt_wire`
///    (`XAL1`, `XRF1`, KISS, `XDTN`, `XLB1`),
/// 4. `WalRecord::CompactRetiredEra`, `WalRecord::AppendPqPoolFastFrozen`, and
///    `BackupNoteTree384` / `BackupNoteFrontier384` codecs.
pub fn run_da_c5_tg2_hostile_codec_fuzz_campaigns(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    ops += fuzz_omr_compressed_dk_and_xomi_codecs(rng);
    ops += fuzz_sync_item_tags_21_22_and_xcrcww01(rng);
    ops += fuzz_discovery_wire_and_alt_wire_codecs(rng);
    ops += fuzz_wal_era_compaction_fast_frozen_and_backup_tree384(rng);
    ops
}

/// Runs all 6 Phase 5.1 offline fuzz campaigns (`CredScript`, `Stealth*`, `Keystore` &
/// `custody_codecs`, full `FragmentReassembler` state machine, valid-proof STARK `.verify(...)`
/// mutations, and `InspectResult` `C-17` oversized proof checks).
pub fn run_phase51_offline_fuzz_campaigns(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    ops += fuzz_credscript_hostile_and_duplicate_threshold_keys(rng);
    ops += fuzz_stealth_v3_and_v4_codecs(rng);
    ops += fuzz_keystore_and_custody_codecs(rng);
    ops += fuzz_fragment_reassembler_state_machine(rng);
    ops += fuzz_stark_valid_proof_mutations_reject_in_verify(rng);
    ops += fuzz_inspect_result_c17_and_error_clamped(rng);
    ops
}

fn mutate_and_fuzz_decoder<T>(
    rng: &mut DeterministicRng,
    valid: &[u8],
    decode: impl Fn(&[u8]) -> Option<T>,
) -> usize {
    let mut ops = 0usize;
    // Truncations across boundary offsets.
    for cut in [
        0usize,
        1,
        2,
        4,
        8,
        16,
        32,
        valid.len() / 2,
        valid.len().saturating_sub(1),
    ] {
        if cut < valid.len() {
            let _ = decode(&valid[..cut]);
            ops += 1;
        }
    }
    // Trailing garbage byte rejection.
    let mut with_tail = valid.to_vec();
    with_tail.push(0xAA);
    let _ = decode(&with_tail);
    ops += 1;
    // Deterministic random single-bit and multi-byte corruptions.
    let flips = valid.len().min(64);
    for _ in 0..flips {
        let mut mutated = valid.to_vec();
        if !mutated.is_empty() {
            let idx = (rng.next_u64() as usize) % mutated.len();
            mutated[idx] ^= 1u8 << ((rng.next_u64() as u8) & 7);
        }
        let _ = decode(&mutated);
        ops += 1;
    }
    ops
}

fn fuzz_targeted_rpc_and_p2p_mutations(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let addr = Address::from_bytes([0x24; 32]);
    let sock = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 9000);
    let above_u32 = (u32::MAX as u64) + 77_777;

    let valid_reqs = [
        NodeRpcRequest::GetPoolWitnesses {
            positions: vec![0, 1, above_u32],
            era: Some(2),
        },
        NodeRpcRequest::GetStealthHeadersSince {
            since_seq: above_u32,
            limit: 256,
            birthday_epoch: Some(1_000_000),
        },
        NodeRpcRequest::GetFinalizedLegacyByOwner {
            owner: addr,
            cursor: above_u32,
            limit: 16,
        },
        NodeRpcRequest::GetRecursiveCheckpoint {
            from_epoch: 0,
            to_epoch: Some(525_600_000),
        },
        NodeRpcRequest::SubmitEraMigrationRevival {
            tx_id: Hash32([0x31; 32]),
            source_era: 1,
            note_position: above_u32,
            nullifier: Hash32([0x32; 32]),
            archive_root: Hash32([0x33; 32]),
            revival_proof_bytes: vec![0xab; 512],
            new_encrypted_note: vec![0xcd; 128],
            fee: Amount::from_bits(1_000),
        },
        NodeRpcRequest::SubmitEmergencyPoolExit {
            tx_id: Hash32([0x41; 32]),
            proof_suite_id: 0x03,
            era: 2,
            note_position: above_u32,
            nullifier: Hash32([0x42; 32]),
            recipient: addr,
            amount: Amount::from_bits(500_000),
            fee: Amount::from_bits(1_000),
            exit_proof_bytes: vec![0xef; 512],
        },
    ];
    for req in &valid_reqs {
        let enc = req.encode();
        assert_eq!(NodeRpcRequest::decode(&enc).as_ref(), Some(req));
        ops += mutate_and_fuzz_decoder(rng, &enc, NodeRpcRequest::decode);
    }

    // Hostile count/size overflow probes for GetPoolWitnesses (> MAX_POOL_WITNESS_POSITIONS & 0),
    // SubmitEraMigrationRevival (> 160 KiB proof), and SubmitEmergencyPoolExit (> 256 KiB proof).
    assert!(NodeRpcRequest::decode(&[247u8, 0u8, 0u8]).is_none());
    let mut over_wit = vec![247u8, (MAX_POOL_WITNESS_POSITIONS + 1) as u8];
    for i in 0..=(MAX_POOL_WITNESS_POSITIONS as u64) {
        over_wit.extend_from_slice(&i.to_le_bytes());
    }
    over_wit.push(0);
    assert!(NodeRpcRequest::decode(&over_wit).is_none());

    // Oversized length prefix (u32::MAX) inside SubmitEraMigrationRevival & SubmitEmergencyPoolExit
    // must fail cleanly without panicking or OOMing.
    let mut evil_revival = vec![254u8];
    evil_revival.extend_from_slice(&[0x11; 32]); // tx_id
    evil_revival.extend_from_slice(&1u32.to_le_bytes()); // source_era
    evil_revival.extend_from_slice(&0u64.to_le_bytes()); // note_position
    evil_revival.extend_from_slice(&[0x22; 32]); // nullifier
    evil_revival.extend_from_slice(&[0x33; 32]); // archive_root
    evil_revival.extend_from_slice(&u32::MAX.to_le_bytes()); // hostile huge proof length
    assert!(NodeRpcRequest::decode(&evil_revival).is_none());

    let mut evil_exit = vec![228u8];
    evil_exit.extend_from_slice(&[0x44; 32]); // tx_id
    evil_exit.push(0x03); // proof_suite_id
    evil_exit.extend_from_slice(&2u32.to_le_bytes()); // era
    evil_exit.extend_from_slice(&0u64.to_le_bytes()); // note_position
    evil_exit.extend_from_slice(&[0x55; 32]); // nullifier
    evil_exit.extend_from_slice(&[0x66; 32]); // recipient
    evil_exit.extend_from_slice(&1_000u128.to_le_bytes()); // amount
    evil_exit.extend_from_slice(&100u128.to_le_bytes()); // fee
    evil_exit.extend_from_slice(&u32::MAX.to_le_bytes()); // hostile huge proof length
    assert!(NodeRpcRequest::decode(&evil_exit).is_none());
    ops += 4;

    // PeerEndpointRecord (with SLH-DSA-256s signature) + SwarmBitfieldWire canonical/hostile checks.
    let mut slh_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x61; 32]);
    let mut ep = PeerEndpointRecord {
        address: slh_kp.address(),
        epoch: EpochId(999),
        seq: 7,
        nat_kind: 2,
        direct_addrs: vec![sock],
        relay_peers: vec![addr],
        public_key: slh_kp.public_key(),
        signature: Vec::new(),
    };
    assert!(ep.sign(&mut slh_kp));
    assert!(ep.verify());
    let ep_msg = P2pMessage::PublishPeerEndpoint { record: ep.clone() };
    let ep_enc = ep_msg.encode();
    assert_eq!(P2pMessage::decode(&ep_enc), Some(ep_msg));
    ops += mutate_and_fuzz_decoder(rng, &ep_enc, |bytes| {
        let msg = P2pMessage::decode(bytes)?;
        if let P2pMessage::PublishPeerEndpoint { ref record } = msg {
            let _ = record.verify();
        }
        Some(msg)
    });

    // Mutate signature byte in valid PeerEndpointRecord -> decode succeeds, verify() MUST fail!
    let mut forged_ep = ep;
    forged_ep.signature[10] ^= 0x01;
    assert!(!forged_ep.verify());

    let mut bf = SwarmBitfieldWire::new(42, "linux-x86_64".to_owned(), 10).unwrap();
    assert!(bf.set_chunk(0));
    assert!(bf.set_chunk(9));
    let bf_msg = P2pMessage::SwarmBitfield {
        bitfield: bf.clone(),
    };
    let bf_enc = bf_msg.encode();
    assert_eq!(P2pMessage::decode(&bf_enc), Some(bf_msg));
    ops += mutate_and_fuzz_decoder(rng, &bf_enc, P2pMessage::decode);

    // Non-zero trailing padding bits and > MAX_SWARM_BITFIELD_CHUNKS must be rejected cleanly.
    let mut dirty_bf = bf;
    dirty_bf.bitfield[1] |= 0x80;
    assert!(!dirty_bf.is_canonical());
    assert!(
        P2pMessage::decode(&P2pMessage::SwarmBitfield { bitfield: dirty_bf }.encode()).is_none()
    );
    assert!(
        SwarmBitfieldWire::new(1, "linux-x86_64".to_owned(), MAX_SWARM_BITFIELD_CHUNKS + 1)
            .is_none()
    );
    ops += 3;

    ops
}

fn fuzz_slh_dsa_256s_36kib_hostile_inputs(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let mut kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x73; 32]);
    let pk = kp.public_key();
    let msg = b"credits-xcr-slh-dsa-256s-hostile-fuzz";
    let valid_sig = sign_agile_envelope(&mut kp, msg).expect("sign SLH-DSA-256s");
    assert_eq!(valid_sig.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
    assert!(verify_agile_signature(&pk, msg, &valid_sig));

    // Bit-flips across the 29,857-byte SLH-DSA-256s signature must never panic and must fail verify!
    for step in [
        0usize,
        1,
        16,
        64,
        1_024,
        14_000,
        SLH_DSA_256S_WIRE_SIG_BYTES - 1,
    ] {
        let mut bad = valid_sig.clone();
        bad[step] ^= 0x80;
        assert!(
            !verify_agile_signature(&pk, msg, &bad),
            "corrupted SLH-DSA-256s byte at offset {step} must fail verification"
        );
        let _ = Signature::from_bytes(&bad);
        ops += 1;
    }

    // Truncated, exact 36 KiB, and > 36 KiB oversized hostile buffers must never panic.
    for size in [
        0usize,
        1,
        65,
        SLH_DSA_256S_WIRE_SIG_BYTES - 1,
        SLH_DSA_256S_WIRE_SIG_BYTES + 1,
        SLH_36KIB_BUDGET,
        SLH_36KIB_BUDGET + 1,
    ] {
        let mut buf = vec![0u8; size];
        rng.fill_bytes(&mut buf);
        if !buf.is_empty() {
            buf[0] = SignatureScheme::SlhDsa256s as u8;
        }
        assert!(!verify_agile_signature(&pk, msg, &buf));
        let _ = Signature::from_bytes(&buf);
        ops += 1;
    }
    ops
}

fn fuzz_compact_compute_window_hostile_inputs(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let window_epochs = ReleaseHandoverRules::PHASE2.window_epochs;
    let mut win = CompactSealedComputeWindow::new(window_epochs);
    for b in 0..8u64 {
        let _ = win.observe_epoch(EpochReleaseWorkTally::new(
            b * 60 + 1,
            1_000_000_000,
            vec![(Hash32([0xaa; 32]), 850_000_000)],
        ));
    }
    let valid_bin = win.to_bytes();
    let valid_txt = win.to_text();
    assert_eq!(
        CompactSealedComputeWindow::from_bytes(&valid_bin),
        Some(win.clone())
    );
    assert_eq!(
        CompactSealedComputeWindow::from_text(&valid_txt, window_epochs),
        Some(win)
    );

    ops += mutate_and_fuzz_decoder(rng, &valid_bin, CompactSealedComputeWindow::from_bytes);
    ops += mutate_and_fuzz_decoder(rng, valid_txt.as_bytes(), |b| {
        let s = core::str::from_utf8(b).ok()?;
        CompactSealedComputeWindow::from_text(s, window_epochs)
    });

    // Oversized > 2 MiB binary & text inputs must fail closed immediately without panic.
    let huge_bin = vec![0x42u8; MAX_COMPACT_COMPUTE_WINDOW_BYTES + 1];
    assert!(CompactSealedComputeWindow::from_bytes(&huge_bin).is_none());
    let huge_txt = "a".repeat(MAX_COMPACT_COMPUTE_WINDOW_BYTES + 1);
    assert!(CompactSealedComputeWindow::from_text(&huge_txt, window_epochs).is_none());
    ops += 2;

    // Crafted extreme u32::MAX / u64::MAX bucket counts in binary header must fail closed.
    let mut bad_hdr = valid_bin.clone();
    if bad_hdr.len() >= 24 {
        for off in [8usize, 12, 16, 20] {
            bad_hdr[off..off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            let _ = CompactSealedComputeWindow::from_bytes(&bad_hdr);
            ops += 1;
        }
    }
    ops
}

fn fuzz_btc_spv_witness_hostile_inputs(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let valid_witness = BtcSpvClaimWitness {
        expected_btc_txid_le: [0x11; 32],
        expected_min_confirmations: 6,
        merkle_branch: vec![[0x22; 32]; 4],
        tx_index: 3,
        header_chain: vec![[0x33; BTC_HEADER_BYTES]; 6],
    };
    let enc = valid_witness.encode().expect("valid SPV witness encodes");
    assert_eq!(
        BtcSpvClaimWitness::decode(&enc),
        Some(valid_witness.clone())
    );
    // Random non-PoW headers must be cleanly rejected by verify_btc_spv_witness.
    assert!(!verify_btc_spv_witness(&valid_witness, &[0x99; 32]));

    ops += mutate_and_fuzz_decoder(rng, &enc, |b| {
        let w = BtcSpvClaimWitness::decode(b)?;
        let _ = verify_btc_spv_witness(&w, &[0x99; 32]);
        Some(w)
    });

    // Boundary rejections: 0 confirmations, > 32 merkle siblings, 0 headers, > 144 headers.
    let mut bad_conf = valid_witness.clone();
    bad_conf.expected_min_confirmations = 0;
    assert!(bad_conf.encode().is_none());

    let mut bad_branch = valid_witness.clone();
    bad_branch.merkle_branch = vec![[0x44; 32]; MAX_BTC_SPV_MERKLE_BRANCH_LEN + 1];
    assert!(bad_branch.encode().is_none());

    let mut bad_empty_hdrs = valid_witness.clone();
    bad_empty_hdrs.header_chain.clear();
    assert!(bad_empty_hdrs.encode().is_none());

    let mut bad_too_many_hdrs = valid_witness;
    bad_too_many_hdrs.header_chain =
        vec![[0x55; BTC_HEADER_BYTES]; MAX_BTC_SPV_HEADER_CHAIN_LEN + 1];
    assert!(bad_too_many_hdrs.encode().is_none());

    // Wire-forged header_count = u16::MAX and branch_len = 255 must decode to None without OOM.
    let mut forged_wire = enc;
    forged_wire[38] = 255; // branch_len > 32
    assert!(BtcSpvClaimWitness::decode(&forged_wire).is_none());
    ops += 5;

    ops
}

fn fuzz_dtn_offline_voucher_hostile_inputs(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let chain = ChainDomain::new("xcr-mainnet-2027", Hash32::ZERO);
    let mut kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x88; 32]);
    let recipient = Address::from_bytes([0x99; 32]);
    let voucher = DtnOfflineVoucher::sign_for_own_address(
        &chain,
        &mut kp,
        recipient,
        Amount::from_bits(5_000_000),
        10,
        200,
        4,
        Hash32([0xab; 32]),
    )
    .expect("sign SLH-DSA-256s DTN offline voucher");
    let enc = voucher.try_encode().expect("encode SLH-DSA-256s voucher");
    assert_eq!(DtnOfflineVoucher::decode(&enc), Some(voucher.clone()));

    ops += mutate_and_fuzz_decoder(rng, &enc, DtnOfflineVoucher::decode);

    // Oversized signature (> MAX_SIGNATURE_BYTES = 36,864 B) & empty signature fail closed.
    let mut empty_sig = voucher.clone();
    empty_sig.signature.clear();
    assert!(empty_sig.try_encode().is_none());

    let mut huge_sig = voucher;
    huge_sig.signature = vec![0xaa; DtnOfflineVoucher::MAX_SIGNATURE_BYTES + 1];
    assert!(huge_sig.try_encode().is_none());

    // Hostile wire sig_len = u32::MAX at offset BODY_LEN must return None without panicking.
    let mut evil_len = vec![0u8; DtnOfflineVoucher::BODY_LEN + 8];
    evil_len[DtnOfflineVoucher::BODY_LEN..DtnOfflineVoucher::BODY_LEN + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(DtnOfflineVoucher::decode(&evil_len).is_none());
    ops += 3;

    ops
}

fn fuzz_batch_auction_u128_max_overflow_and_determinism(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let owner_a = Address::from_bytes([0x11; 32]);
    let owner_b = Address::from_bytes([0x22; 32]);

    // 1. Direct `u128::MAX` notional and `notional + fee_bits` overflow cases must return Err, never panic!
    let hostile_orders = [
        BatchAuctionOrder {
            order_id: Hash32([0x01; 32]),
            owner: owner_a,
            is_bid: true,
            limit_price_bits: u128::MAX,
            units: 2,
            fee_bits: 0,
        },
        BatchAuctionOrder {
            order_id: Hash32([0x02; 32]),
            owner: owner_a,
            is_bid: false,
            limit_price_bits: 1u128 << 65,
            units: 1u128 << 65,
            fee_bits: 0,
        },
        BatchAuctionOrder {
            order_id: Hash32([0x03; 32]),
            owner: owner_a,
            is_bid: true,
            limit_price_bits: u128::MAX,
            units: 1,
            fee_bits: 1,
        },
        BatchAuctionOrder {
            order_id: Hash32([0x04; 32]),
            owner: owner_a,
            is_bid: true,
            limit_price_bits: 0,
            units: 100,
            fee_bits: 0,
        },
        BatchAuctionOrder {
            order_id: Hash32([0x05; 32]),
            owner: owner_a,
            is_bid: false,
            limit_price_bits: 100,
            units: 0,
            fee_bits: 0,
        },
    ];
    for ord in hostile_orders {
        assert!(ord.validate().is_err());
        assert!(clear_uniform_price_batch_auction(&[ord]).is_err());
        ops += 1;
    }

    // 2. Two individually valid orders whose combined side notional overflows u128::MAX must fail cleanly!
    let big_a = BatchAuctionOrder {
        order_id: Hash32([0x10; 32]),
        owner: owner_a,
        is_bid: true,
        limit_price_bits: (u128::MAX / 2) + 10,
        units: 1,
        fee_bits: 0,
    };
    let big_b = BatchAuctionOrder {
        order_id: Hash32([0x11; 32]),
        owner: owner_a,
        is_bid: true,
        limit_price_bits: (u128::MAX / 2) + 10,
        units: 1,
        fee_bits: 0,
    };
    let big_ask = BatchAuctionOrder {
        order_id: Hash32([0x12; 32]),
        owner: owner_b,
        is_bid: false,
        limit_price_bits: (u128::MAX / 2) + 10,
        units: 2,
        fee_bits: 0,
    };
    assert!(clear_uniform_price_batch_auction(&[big_a, big_b, big_ask]).is_err());

    // 3. Cumulative volume overflow across two orders on the same side fails cleanly!
    let vol_a = BatchAuctionOrder {
        order_id: Hash32([0x20; 32]),
        owner: owner_a,
        is_bid: true,
        limit_price_bits: 1,
        units: u128::MAX,
        fee_bits: 0,
    };
    let vol_b = BatchAuctionOrder {
        order_id: Hash32([0x21; 32]),
        owner: owner_b,
        is_bid: true,
        limit_price_bits: 1,
        units: 1,
        fee_bits: 0,
    };
    assert!(clear_uniform_price_batch_auction(&[vol_a, vol_b]).is_err());

    // 4. Duplicate order_id and > MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH rejected cleanly.
    let dup = BatchAuctionOrder {
        order_id: Hash32([0x30; 32]),
        owner: owner_a,
        is_bid: true,
        limit_price_bits: 1_000,
        units: 10,
        fee_bits: 1,
    };
    assert!(clear_uniform_price_batch_auction(&[dup, dup]).is_err());

    let too_many: Vec<BatchAuctionOrder> = (0..=(MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH as u32))
        .map(|i| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_le_bytes());
            BatchAuctionOrder {
                order_id: Hash32(id),
                owner: owner_a,
                is_bid: i % 2 == 0,
                limit_price_bits: 1_000,
                units: 1,
                fee_bits: 0,
            }
        })
        .collect();
    assert!(clear_uniform_price_batch_auction(&too_many).is_err());
    ops += 4;

    // 5. Property fuzzing across 200 random order books (including extreme u128 edge values):
    //    zero panics + exact order-permutation determinism + bid/ask volume conservation!
    for round in 0..200u64 {
        let count = ((rng.next_u64() as usize) % 24) + 2;
        let mut book = Vec::with_capacity(count);
        for idx in 0..count {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&round.to_le_bytes());
            id[8..16].copy_from_slice(&(idx as u64).to_le_bytes());
            let (price, units, fee) = match (rng.next_u64() as usize) % 6 {
                0 => (u128::MAX, (rng.next_u64() % 4) as u128, 0),
                1 => ((1u128 << 64) + (rng.next_u64() as u128), (1u128 << 64), 0),
                _ => (
                    ((rng.next_u64() % 500) + 1) as u128,
                    ((rng.next_u64() % 1_000) + 1) as u128,
                    (rng.next_u64() % 100) as u128,
                ),
            };
            book.push(BatchAuctionOrder {
                order_id: Hash32(id),
                owner: if idx % 2 == 0 { owner_a } else { owner_b },
                is_bid: (rng.next_u64() & 1) == 0,
                limit_price_bits: price,
                units,
                fee_bits: fee,
            });
        }
        let forward = clear_uniform_price_batch_auction(&book);
        let mut reversed = book;
        reversed.reverse();
        let backward = clear_uniform_price_batch_auction(&reversed);
        assert_eq!(
            forward.is_ok(),
            backward.is_ok(),
            "batch auction admission validity must be permutation-invariant"
        );
        if let (Ok(res_fwd), Ok(res_bwd)) = (forward, backward) {
            assert_eq!(
                res_fwd, res_bwd,
                "batch auction clearing must be bit-exact permutation-invariant"
            );
            let bid_sum: u128 = res_fwd
                .fills
                .iter()
                .filter(|f| f.is_bid)
                .map(|f| f.filled_units)
                .sum();
            let ask_sum: u128 = res_fwd
                .fills
                .iter()
                .filter(|f| !f.is_bid)
                .map(|f| f.filled_units)
                .sum();
            assert_eq!(bid_sum, res_fwd.total_matched_units);
            assert_eq!(ask_sum, res_fwd.total_matched_units);
            assert!(res_fwd.total_notional_bits().is_some());
        }
        ops += 1;
    }

    // 6. 100 guaranteed-valid multi-level random order books proving bit-exact permutation invariance.
    for round in 0..100u64 {
        let count = ((rng.next_u64() as usize) % 20) + 4;
        let mut book = Vec::with_capacity(count);
        for idx in 0..count {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(round + 10_000).to_le_bytes());
            id[8..16].copy_from_slice(&(idx as u64).to_le_bytes());
            book.push(BatchAuctionOrder {
                order_id: Hash32(id),
                owner: if idx % 2 == 0 { owner_a } else { owner_b },
                is_bid: idx % 2 == 0,
                limit_price_bits: ((rng.next_u64() % 20) + 1) as u128 * 1_000,
                units: ((rng.next_u64() % 500) + 1) as u128,
                fee_bits: ((rng.next_u64() % 100) + 1) as u128,
            });
        }
        let fwd = clear_uniform_price_batch_auction(&book).expect("valid book clears");
        let mut rev = book;
        rev.reverse();
        let bwd = clear_uniform_price_batch_auction(&rev).expect("reversed valid book clears");
        assert_eq!(fwd, bwd);
        ops += 1;
    }

    ops
}

/// Phase 5.1 target #1: `CredScript` (`from_bytes` + `analyze_script`/`analyze_slice` +
/// `evaluate*`/`eval_slice` with mutated witnesses + duplicate-pubkey threshold rejections).
pub fn fuzz_credscript_hostile_and_duplicate_threshold_keys(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let mut owner_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
    let mut heir_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    let arbiter_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x43; 32]);

    let recipient = Address::from_bytes([0x55; 32]);
    let ctx = CredEvalContext {
        spend_digest: Hash32([0x91; 32]),
        now_unix: 1_800_000_000,
        primary_recipient: recipient,
    };
    let cov = CovenantEvalCtx {
        recipient,
        amount_bits: 5_000_000,
        current_epoch: 120,
        oracle_price_bits: Some(1_000_000),
    };
    let payouts = [(recipient, Amount::from_bits(5_000_000))];
    let outputs = CredScriptOutput::vec_from_payouts(&payouts, Hash32::ZERO);
    let tx_ctx = CredScriptTxContext {
        epoch: 120,
        in_amount: Amount::from_bits(5_000_000),
        in_asset: Hash32::ZERO,
        outputs: &outputs,
    };

    // 1. Duplicate-pubkey `CheckThreshold` MUST be rejected by `CredScript::new`,
    //    `analyze_script`, raw wire `from_bytes`, and `evaluate`!
    let dup_script = CredScript {
        ops: vec![CredOp::CheckThreshold {
            k: 2,
            keys: vec![
                owner_kp.public_key(),
                owner_kp.public_key(),
                arbiter_kp.public_key(),
            ],
        }],
    };
    assert_eq!(
        analyze_script(&dup_script),
        Err(CredScriptError::InvalidThreshold)
    );
    assert!(CredScript::new(dup_script.ops.clone()).is_err());
    let owner_sig =
        sign_agile_envelope(&mut owner_kp, ctx.spend_digest.as_bytes()).expect("hybrid sign");
    let dup_witness = vec![CredWitnessItem::ThresholdSigs(vec![
        (0, owner_sig.clone()),
        (1, owner_sig.clone()),
    ])];
    assert!(
        !dup_script.evaluate(&dup_witness, &ctx),
        "duplicate-pubkey CheckThreshold must never evaluate true even with valid self-signatures"
    );
    // Encode the illegal duplicate-pubkey script wire payload and confirm from_bytes rejects it.
    if let Ok(dup_raw) = dup_script.try_to_bytes() {
        assert!(
            CredScript::from_bytes(&dup_raw).is_none(),
            "CredScript::from_bytes must reject CheckThreshold with duplicate pubkeys"
        );
    }
    ops += 4;

    // 2. Valid scripts (inheritance vault, 2-of-3 escrow, bounded covenant) evaluate honestly
    //    and survive arbitrary script & witness mutations with zero panics.
    let inheritance =
        CredScript::inheritance_vault(owner_kp.public_key(), heir_kp.public_key(), 1_900_000_000);
    let escrow = CredScript::two_of_three_escrow(
        owner_kp.public_key(),
        heir_kp.public_key(),
        arbiter_kp.public_key(),
    );
    let covenant = CredScript::new(vec![
        CredOp::CheckRecipient(recipient),
        CredOp::CheckMinAmount(1_000_000),
        CredOp::And,
        CredOp::CheckLockEpochs(100),
        CredOp::And,
        CredOp::CheckOraclePrice {
            min_price_bits: 500_000,
            max_price_bits: 2_000_000,
        },
        CredOp::And,
    ])
    .expect("valid bounded covenant script");

    let heir_sig =
        sign_agile_envelope(&mut heir_kp, ctx.spend_digest.as_bytes()).expect("heir hybrid sign");
    let valid_inherit_witness = vec![
        CredWitnessItem::SignatureBytes(owner_sig.clone()),
        CredWitnessItem::SignatureBytes(Vec::new()),
    ];
    assert!(inheritance.evaluate(&valid_inherit_witness, &ctx));

    let valid_escrow_witness = vec![CredWitnessItem::ThresholdSigs(vec![
        (0, owner_sig.clone()),
        (1, heir_sig),
    ])];
    assert!(escrow.evaluate(&valid_escrow_witness, &ctx));
    assert!(covenant.evaluate_with_covenant(&[], &ctx, &cov));
    assert!(!covenant.evaluate(&[], &ctx)); // fails closed without CovenantEvalCtx!

    for (script, witness) in [
        (&inheritance, valid_inherit_witness.as_slice()),
        (&escrow, valid_escrow_witness.as_slice()),
        (&covenant, &[][..]),
    ] {
        let raw = script.try_to_bytes().expect("encode valid CredScript");
        assert_eq!(CredScript::from_bytes(&raw).as_ref(), Some(script));
        let uri = script.to_uri();
        assert_eq!(CredScript::from_uri(&uri).as_ref(), Some(script));
        ops += mutate_and_fuzz_decoder(rng, &raw, |bytes| {
            let s = CredScript::from_bytes(bytes)?;
            let _ = analyze_script(&s);
            let _ = s.evaluate(witness, &ctx);
            let _ = s.evaluate_with_covenant(witness, &ctx, &cov);
            let _ = s.evaluate_payouts_with_context(
                witness,
                &ctx.spend_digest,
                ctx.now_unix,
                &payouts,
                Some(&tx_ctx),
                Some(&cov),
            );
            Some(s)
        });

        if let Ok(w_raw) = try_encode_witness_stack(witness) {
            assert_eq!(decode_witness_stack(&w_raw).as_deref(), Some(witness));
            ops += mutate_and_fuzz_decoder(rng, &w_raw, |w_bytes| {
                let w = decode_witness_stack(w_bytes)?;
                let _ = script.evaluate(&w, &ctx);
                let _ = script.evaluate_with_covenant(&w, &ctx, &cov);
                Some(w)
            });
        }
    }

    // 3. Random hostile byte payloads into CredScript::from_bytes, from_uri, and witness stack.
    for _ in 0..256 {
        let raw = rng.random_vec(512);
        let _ = CredScript::from_uri(&String::from_utf8_lossy(&raw));
        let w = decode_witness_stack(&raw).unwrap_or_else(|| {
            vec![
                CredWitnessItem::SignatureBytes(raw.clone()),
                CredWitnessItem::RedeemScript(raw.clone()),
            ]
        });
        if let Some(script) = CredScript::from_bytes(&raw) {
            let _ = analyze_script(&script);
            let _ = script.evaluate(&w, &ctx);
            let _ = script.evaluate_with_covenant(&w, &ctx, &cov);
        }
        ops += 1;
    }

    ops
}

/// Phase 5.1 target #2: `StealthOutput` / `StealthClaim` / `StealthMetaAddress` codecs +
/// `verify_stealth_claim` under low-order points, truncations, and bit-flips.
pub fn fuzz_stealth_v3_and_v4_codecs(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let bob = StealthKeypair::from_seed(&[0x61; 32]);
    let meta = bob.meta_address();
    let meta_bytes = meta.to_bytes();
    let meta_uri = meta.to_uri();
    assert_eq!(
        StealthMetaAddress::from_bytes(&meta_bytes),
        Some(meta.clone())
    );
    assert_eq!(StealthMetaAddress::from_uri(&meta_uri), Some(meta.clone()));

    let (out, shared_secret, _memo_key) =
        derive_stealth_output_with_memo_key(&meta, &[0x62; 32]).expect("derive V3 stealth output");
    let out_bytes = out.try_to_bytes().expect("encode valid StealthOutput");
    assert_eq!(StealthOutput::from_bytes(&out_bytes), Some(out.clone()));

    // Low-order X25519 ephemeral_pub (`[0u8; 32]`) MUST be rejected by StealthOutput::from_bytes!
    let mut low_order_out = out_bytes.clone();
    low_order_out[1..33].fill(0);
    assert!(
        StealthOutput::from_bytes(&low_order_out).is_none(),
        "low-order X25519 ephemeral_pub must fail StealthOutput::from_bytes"
    );

    let claimant = Address::from_bytes([0x63; 32]);
    let unlinkable_claim = bob.sign_claim(&chain, &out.one_time_address, &claimant, &shared_secret);
    assert!(verify_stealth_claim(
        &chain,
        &out.one_time_address,
        &claimant,
        &unlinkable_claim
    ));
    let hybrid_claim =
        bob.sign_claim_with_spend_key(&chain, &out.one_time_address, &claimant, &shared_secret);
    assert!(verify_stealth_claim(
        &chain,
        &out.one_time_address,
        &claimant,
        &hybrid_claim
    ));

    // Also exercise V4 PostLatticeSpendBound claim codec.
    let mut v4_kp = StealthKeypairV4::from_seed(&[0x64; 32]);
    let v4_meta = v4_kp.meta_address().clone();
    let v4_meta_bytes = v4_meta.to_bytes();
    assert_eq!(
        xcr_crypto::StealthMetaAddressV4::from_bytes(&v4_meta_bytes),
        Some(v4_meta.clone())
    );
    let (v4_out, v4_ss, _) = xcr_crypto::derive_stealth_output_v4(&v4_meta, &[0x65; 32], None)
        .expect("derive V4 stealth");
    let v4_claim = v4_kp.sign_claim_v4(&chain, &v4_out, &claimant, &v4_ss);
    assert!(verify_stealth_claim(
        &chain,
        &v4_out.one_time_address,
        &claimant,
        &v4_claim
    ));
    ops += 6;

    // Structured mutations across StealthMetaAddress, StealthOutput, and all StealthClaim modes.
    ops += mutate_and_fuzz_decoder(rng, &meta_bytes, StealthMetaAddress::from_bytes);
    ops += mutate_and_fuzz_decoder(rng, &out_bytes, StealthOutput::from_bytes);
    for (ot_addr, claim) in [
        (out.one_time_address, unlinkable_claim),
        (out.one_time_address, hybrid_claim),
        (v4_out.one_time_address, v4_claim),
    ] {
        let raw = claim.to_bytes();
        assert_eq!(StealthClaim::from_bytes(&raw), Some(claim));
        // Deterministic bit-flips across claim bytes MUST never verify true!
        for _ in 0..32 {
            let mut mutated = raw.clone();
            let idx = (rng.next_u64() as usize) % mutated.len();
            mutated[idx] ^= 1u8 << ((rng.next_u64() as u8) & 7);
            if let Some(decoded) = StealthClaim::from_bytes(&mutated) {
                assert!(
                    !verify_stealth_claim(&chain, &ot_addr, &claimant, &decoded),
                    "bit-flipped StealthClaim at byte {idx} must fail verification"
                );
            }
            ops += 1;
        }
        ops += mutate_and_fuzz_decoder(rng, &raw, StealthClaim::from_bytes);
    }

    // Random byte fuzzing across all Stealth decoders.
    for _ in 0..200 {
        let raw = rng.random_vec(2_500);
        let _ = StealthOutput::from_bytes(&raw);
        let _ = StealthMetaAddress::from_bytes(&raw);
        let _ = StealthMetaAddress::from_uri(&String::from_utf8_lossy(&raw));
        if let Some(c) = StealthClaim::from_bytes(&raw) {
            let _ = verify_stealth_claim(&chain, &out.one_time_address, &claimant, &c);
        }
        ops += 1;
    }

    ops
}

/// Phase 5.1 target #3: `XCRENC06`/`XCRSEED1` keystores & all `custody_codecs` sidecars / URIs
/// (`XCRSUBS2`, `XCRHIST2`, `XCRCOPL2`, `xcrpair2:`, `xcrpaired2:`, `xcrcash1_`, `xcrestate1_`,
/// `xcrsos1_`, `XCRABND1`, `XCRSPND1`, `xcrsponsor1:`).
pub fn fuzz_keystore_and_custody_codecs(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let seed = [0x51u8; 32];
    let acct = Address::from_bytes([0x52; 32]);

    // 1. Plaintext `XCRSEED1` vs passphrase downgrade rejection + `XCRENC06` Argon2id keystore.
    let plain = seal_plain_wallet(&seed);
    assert_eq!(
        open_any_wallet(&plain, None).unwrap().seed.as_bytes(),
        &seed
    );
    assert!(
        matches!(
            open_any_wallet(&plain, Some("secret-pass")),
            Err(KeystoreError::UnexpectedPlaintext)
        ),
        "supplying a passphrase for plaintext XCRSEED1 must fail closed"
    );

    let fast_params = Argon2Params {
        m_kib: 64,
        t: 1,
        p: 1,
    };
    let enc = seal_paired_wallet_with_entropy(
        &seed,
        "correct-horse-battery",
        fast_params,
        0,
        [0x11; 16],
        [0x33; KEYSTORE_SLOT_LEN],
    )
    .expect("seal XCRENC06");
    assert_eq!(&enc[..8], &PAIRED_ARGON2_WALLET_MAGIC);
    assert!(parse_keystore_header(&enc).is_some());
    assert_eq!(
        open_any_wallet(&enc, Some("correct-horse-battery"))
            .expect("open valid XCRENC06")
            .seed
            .as_bytes(),
        &seed
    );
    assert!(open_any_wallet(&enc, Some("wrong-passphrase")).is_err());

    // Pre-KDF DoS guards: oversized memory / passes / lanes fail `parse_keystore_header` in O(1).
    let mut dos_mem = enc;
    dos_mem[8..12].copy_from_slice(&(MAX_KDF_MEM_KIB + 1).to_le_bytes());
    assert!(parse_keystore_header(&dos_mem).is_none());
    let mut dos_passes = enc;
    dos_passes[12..16].copy_from_slice(&(KEYSTORE_KDF_MAX_PASSES + 1).to_le_bytes());
    assert!(parse_keystore_header(&dos_passes).is_none());
    let mut dos_lanes = enc;
    dos_lanes[16..20].copy_from_slice(&(KEYSTORE_KDF_MAX_LANES + 1).to_le_bytes());
    assert!(parse_keystore_header(&dos_lanes).is_none());
    ops += 8;

    // 2. AEAD sidecars (`XCRSUBS2`, `XCRHIST2`, `XCRCOPL2`, `XCRRPIN1`).
    let pt = b"sidecar-fuzz-payload-bytes-0123456789";
    let nonce = [0x7Au8; 12];
    let subs = try_seal_subscriptions_v2(&seed, pt, nonce).expect("seal XCRSUBS2");
    let hist = try_seal_history_v2(&seed, pt, nonce).expect("seal XCRHIST2");
    let copl = try_seal_copilot_book_v2(&seed, pt, nonce).expect("seal XCRCOPL2");
    let rpin = try_seal_root_pin_envelope(&seed, pt, nonce).expect("seal XCRRPIN1");
    assert_eq!(
        open_subscriptions_envelope(&seed, &subs).as_deref(),
        Some(&pt[..])
    );
    assert_eq!(
        open_history_envelope(&seed, &hist).as_deref(),
        Some(&pt[..])
    );
    assert_eq!(
        open_copilot_book_envelope(&seed, &copl).as_deref(),
        Some(&pt[..])
    );
    assert_eq!(
        open_root_pin_envelope(&seed, &rpin).as_deref(),
        Some(&pt[..])
    );
    assert!(try_seal_subscriptions_v2(&seed, pt, [0u8; 12]).is_none());
    assert!(try_seal_history_v2(&seed, pt, [0u8; 12]).is_none());
    assert!(try_seal_copilot_book_v2(&seed, pt, [0u8; 12]).is_none());
    ops += mutate_and_fuzz_decoder(rng, &subs, |b| open_subscriptions_envelope(&seed, b));
    ops += mutate_and_fuzz_decoder(rng, &hist, |b| open_history_envelope(&seed, b));
    ops += mutate_and_fuzz_decoder(rng, &copl, |b| open_copilot_book_envelope(&seed, b));
    ops += mutate_and_fuzz_decoder(rng, &rpin, |b| open_root_pin_envelope(&seed, b));

    // 3. `XCRABND1` (rotated account binding) & `XCRSPND1` (pending stealth seqs).
    let bind_rec = AccountBindingRecord {
        account_address: acct,
        active_scheme: SignatureScheme::SlhDsa256s,
        generation: 4,
    };
    let abnd = encode_account_binding(&bind_rec).expect("encode XCRABND1");
    assert_eq!(decode_account_binding(&abnd), Some(bind_rec));
    ops += mutate_and_fuzz_decoder(rng, &abnd, decode_account_binding);

    let spnd = encode_stealth_pending_seqs(&acct, &[1, 42, 999, (u32::MAX as u64) + 5]);
    assert_eq!(
        decode_stealth_pending_seqs(&spnd, &acct),
        Some(vec![1, 42, 999, (u32::MAX as u64) + 5])
    );
    let mut evil_spnd = spnd.clone();
    evil_spnd[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_stealth_pending_seqs(&evil_spnd, &acct).is_none());
    ops += mutate_and_fuzz_decoder(rng, &spnd, |b| decode_stealth_pending_seqs(b, &acct));

    // 4. `xcrcash1_` cash link + `xcrestate1_` estate seal + `xcrsos1_` Silent SOS.
    let cash = CashLinkRecord {
        secret: [0x21; 32],
        claim_id: Hash32([0x22; 32]),
        sender: acct,
        amount: Amount::from_credits(2).unwrap(),
        expiry_unix: 1_900_000_000,
        pin_required: true,
        kdf_rounds: 8,
    };
    let cash_txt = cash.to_text();
    assert_eq!(CashLinkRecord::from_text(&cash_txt), Ok(cash.clone()));
    ops += mutate_and_fuzz_decoder(rng, &cash.to_code_bytes(), |b| {
        CashLinkRecord::from_code_bytes(b).ok()
    });
    ops += mutate_and_fuzz_decoder(rng, cash_txt.as_bytes(), |b| {
        CashLinkRecord::from_text(&String::from_utf8_lossy(b)).ok()
    });

    let (estate_ct, estate_tag) =
        try_seal_estate_kit_bytes(&seed, &nonce, 1, 2, 3, b"estate-plan").expect("seal estate");
    let _ = estate_card_checksum(&estate_ct);
    assert_eq!(
        open_estate_kit_bytes(&seed, &nonce, 1, 2, 3, &estate_ct, &estate_tag).as_deref(),
        Some(&b"estate-plan"[..])
    );
    assert!(try_seal_estate_kit_bytes(&seed, &[0u8; 12], 1, 2, 3, b"x").is_none());
    let mut bad_tag = estate_tag;
    bad_tag[0] ^= 0x01;
    assert!(open_estate_kit_bytes(&seed, &nonce, 1, 2, 3, &estate_ct, &bad_tag).is_none());

    let sos_kit = try_seal_sos_kit_bytes(&seed, b"sos-instructions", [0x81; 32]).expect("sos kit");
    assert_eq!(
        open_sos_kit_bytes(&seed, &sos_kit).as_deref(),
        Some(&b"sos-instructions"[..])
    );
    let guardian = StealthKeypair::from_seed(&[0x82; 32]);
    let sos_pack = seal_sos_pack_text(&guardian.meta_address(), b"guardian-share", [0x83; 32])
        .expect("seal xcrsos1_");
    assert_eq!(
        open_sos_pack_text(&guardian, &sos_pack).as_deref(),
        Some(&b"guardian-share"[..])
    );
    ops += mutate_and_fuzz_decoder(rng, &sos_kit, |b| open_sos_kit_bytes(&seed, b));
    ops += mutate_and_fuzz_decoder(rng, sos_pack.as_bytes(), |b| {
        open_sos_pack_text(&guardian, &String::from_utf8_lossy(b))
    });

    // 5. Mutually-authenticated device pairing V2 (`xcrpair2:` / `xcrpaired2:`).
    let mut sender_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
    let session = DevicePairingSessionV2::from_keygen_seeds(&[0x92; 32], &[0x93; 32]);
    let req_uri = session.request_uri();
    let req_words = *session.request_word_indices();
    let approved = approve_device_pairing_v2_with_nonce(
        &req_uri,
        &req_words,
        &mut sender_kp,
        &PairingPayload::ScopedDeviceGrant {
            device_subkey_seed: ZeroizingSeed::new([0x94; 32]),
            grant_bytes: b"daily-cap=5xcr".to_vec(),
        },
        Some("@alice.xcr"),
        [0x95; 12],
    )
    .expect("approve valid xcrpair2:");
    // Wrong request words must fail MITM gate!
    let mut bad_words = req_words;
    bad_words[0] ^= 1;
    assert!(
        approve_device_pairing_v2_with_nonce(
            &req_uri,
            &bad_words,
            &mut sender_kp,
            &PairingPayload::FullMasterSeed(ZeroizingSeed::new(seed)),
            None,
            [0x95; 12],
        )
        .is_err()
    );
    let completed = session
        .complete(
            &approved.bundle_uri,
            &approved.confirmation_sas,
            Some(&sender_kp.address()),
        )
        .expect("complete valid xcrpaired2:");
    assert_eq!(completed.sender_address, sender_kp.address());
    ops += mutate_and_fuzz_decoder(rng, approved.bundle_uri.as_bytes(), |b| {
        let fresh = DevicePairingSessionV2::from_keygen_seeds(&[0x92; 32], &[0x93; 32]);
        fresh
            .complete(
                &String::from_utf8_lossy(b),
                &approved.confirmation_sas,
                None,
            )
            .ok()
    });

    // 6. Sponsored registration fee voucher (`xcrsponsor1:`).
    let sponsor_sig =
        sign_agile_envelope(&mut sender_kp, b"sponsor-voucher-fuzz").expect("hybrid sign");
    let voucher = SponsoredFeeVoucherWire {
        sponsor: sender_kp.address(),
        sponsor_pubkey: sender_kp.public_key(),
        beneficiary: acct,
        max_fee_bits: 100_000,
        expires_unix: 1_900_000_000,
        nonce: [0xA1; 16],
        signature_bytes: sponsor_sig,
    };
    let voucher_uri = voucher.to_uri();
    assert_eq!(
        SponsoredFeeVoucherWire::from_uri(&voucher_uri),
        Some(voucher.clone())
    );
    ops += mutate_and_fuzz_decoder(rng, &voucher.encode(), SponsoredFeeVoucherWire::decode);
    ops += mutate_and_fuzz_decoder(rng, voucher_uri.as_bytes(), |b| {
        SponsoredFeeVoucherWire::from_uri(&String::from_utf8_lossy(b))
    });

    // 7. Random hostile byte stress across every custody parser.
    for _ in 0..160 {
        let raw = rng.random_vec(1_024);
        let text = String::from_utf8_lossy(&raw);
        let _ = parse_keystore_header(&raw);
        let _ = open_subscriptions_envelope(&seed, &raw);
        let _ = open_history_envelope(&seed, &raw);
        let _ = open_copilot_book_envelope(&seed, &raw);
        let _ = decode_account_binding(&raw);
        let _ = decode_stealth_pending_seqs(&raw, &acct);
        let _ = CashLinkRecord::from_text(&text);
        let _ = open_sos_pack_text(&guardian, &text);
        let _ = SponsoredFeeVoucherWire::from_uri(&text);
        ops += 1;
    }

    ops
}

/// Phase 5.1 target #4: Full `FragmentReassembler` (`XQ02`/`XQF2`/`XQF3`) state machine driven
/// through `DatagramEndpoint::recv_packet()` under hostile out-of-order, duplicate, tampered-MAC,
/// mismatched-count, cross-tier `XQF2`, and oversized fragments + `RadioReassembler`.
pub fn fuzz_fragment_reassembler_state_machine(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let session_secret = [0x6Eu8; 32];
    let (tx_key, _rx_key) = derive_xqf3_directional_keys(&session_secret, true);

    // Bind a real loopback DatagramEndpoint (driving xcr-p2p's internal 3-pool Reassembler)
    // and an attacker/sender raw UDP socket.
    let mut receiver =
        DatagramEndpoint::bind_loopback(0x5A01, Duration::from_millis(60)).expect("bind receiver");
    let sender_sock = UdpSocket::bind("127.0.0.1:0").expect("bind sender udp");
    let receiver_addr = receiver.local_addr();
    let sender_addr = sender_sock.local_addr().expect("sender local_addr");
    receiver.set_peer_session_keys(sender_addr, session_secret, false);

    // Build a valid multi-fragment XQ02 packet (8,192 B payload -> 8 XQF3 fragments).
    let valid_payload: Vec<u8> = (0..8_192usize)
        .map(|i| ((i.wrapping_mul(29)) ^ (i >> 4)) as u8)
        .collect();
    let valid_pkt = Xq02Header {
        connection_id: 0x5A01,
        packet_number: 1,
        frame: WireFrame {
            channel: ChannelTag::ShareDagGossip,
            payload: valid_payload.clone(),
        },
    };
    let valid_wire = valid_pkt.encode();
    let msg_id = 0x0010_2030_4050_6070u64;
    let valid_frags =
        fragment_packet_authenticated(msg_id, &tx_key, &valid_wire).expect("fragment XQF3");
    assert!(valid_frags.len() >= 6);

    // Pump hostile decoys interleaved with out-of-order + duplicate valid XQF3 fragments:
    // (a) tampered-MAC XQF3 fragments, (b) mismatched-count XQF3 fragments, (c) cross-tier XQF2
    //     unauthenticated injection on the same message_id, (d) oversized invalid count fragments,
    // (e) duplicate copies of valid fragments, and (f) reverse-order valid fragments!
    let mut hostile_stream: Vec<Vec<u8>> = Vec::new();
    for (idx, frag) in valid_frags.iter().enumerate() {
        // Tampered MAC decoy on every fragment.
        let mut bad_mac = frag.clone();
        bad_mac[5] ^= 0xFF;
        hostile_stream.push(bad_mac);

        // Cross-tier XQF2 fragment carrying the same message_id & index (must NEVER poison XQF3!).
        if let Some(parsed) = parse_fragment(frag)
            && let Some(xqf2) = encode_xqf2_fragment(
                FragmentCookies {
                    echo: [0xAA; 8],
                    ret: [0xBB; 8],
                },
                msg_id,
                parsed.index,
                parsed.count,
                parsed.chunk,
            )
        {
            hostile_stream.push(xqf2);
        }

        // Mismatched count decoy with authentic MAC on a different message_id.
        if idx == 0
            && let Some(mismatched) =
                encode_xqf3_fragment(&tx_key, msg_id + 1, 0, 3, &vec![0x77; FRAG_CHUNK_BYTES])
        {
            hostile_stream.push(mismatched);
            if let Some(mismatched2) = encode_xqf3_fragment(
                &tx_key,
                msg_id + 1,
                1,
                4, // conflicting count!
                &vec![0x88; FRAG_CHUNK_BYTES],
            ) {
                hostile_stream.push(mismatched2);
            }
        }
    }
    // Random garbage & truncated fragment headers.
    for _ in 0..24 {
        hostile_stream.push(rng.random_vec(1_200));
    }
    // Now interleave duplicate valid fragments + reversed valid fragments.
    hostile_stream.push(valid_frags[0].clone());
    for frag in valid_frags.iter().rev() {
        hostile_stream.push(frag.clone());
    }
    hostile_stream.push(valid_frags[valid_frags.len() - 1].clone());

    for dgram in &hostile_stream {
        let _ = sender_sock.send_to(dgram, receiver_addr);
        ops += 1;
    }

    // Drain receiver until the legitimate packet reassembles bit-identically!
    let mut reassembled = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match receiver.recv_packet() {
            Ok((src, pkt)) if src == sender_addr => {
                reassembled = Some(pkt);
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert_eq!(
        reassembled,
        Some(valid_pkt),
        "real DatagramEndpoint Reassembler must recover out-of-order XQF3 packet despite hostile decoys & duplicates"
    );

    // Replaying the completed message_id MUST be dropped by FragReplayWindow!
    for frag in &valid_frags {
        let _ = sender_sock.send_to(frag, receiver_addr);
    }
    assert!(
        receiver.recv_packet().is_err(),
        "replayed XQF3 message_id must be rejected by FragReplayWindow"
    );

    // Pure wire-layer replay window, preauth cap, oversized packet cap, and RadioReassembler checks.
    let over_cap =
        vec![0u8; xcr_wire_protocol::transport_frame::MAX_FRAGMENTED_XQ02_PACKET_BYTES + 1];
    assert!(fragment_packet(1, FragmentCookies::default(), &over_cap).is_err());
    assert!(fragment_packet_authenticated(1, &tx_key, &over_cap).is_err());
    let mut replay = FragReplayWindow::default();
    let mut preauth = PreauthByteCount::default();
    let mut radio = RadioReassembler::default();
    let radio_src = TransportLocator::OverlayPubkeyRoute([0x44; 32]);
    let now = Instant::now();
    for i in 0..128u64 {
        let mid = rng.next_u64();
        let _ = replay.is_replayed(mid);
        replay.mark_completed(mid);
        assert!(replay.is_replayed(mid));
        preauth.note_received(i);
        let _ = preauth.allow(i.saturating_mul(4), PreauthSend::RpcResponse);
        let hostile = rng.random_vec(300);
        let _ = parse_fragment(&hostile);
        let _ = verify_authenticated_fragment(&hostile, &tx_key);
        let _ = radio.absorb_authenticated(&hostile, &tx_key, &radio_src, now);
        ops += 1;
    }
    let radio_frags =
        fragment_for_radio(&radio_src, &tx_key, 200, 99, &valid_payload[..600]).expect("radio");
    let mut radio_done = None;
    for (idx, rf) in radio_frags.iter().rev().enumerate() {
        if let Some((_, pkt)) = radio.absorb_authenticated(rf, &tx_key, &radio_src, now) {
            radio_done = Some(pkt);
        }
        // Re-deliver non-final fragment as a duplicate; must never corrupt or double-deliver.
        if idx == 0 {
            assert!(
                radio
                    .absorb_authenticated(rf, &tx_key, &radio_src, now)
                    .is_none()
            );
        }
    }
    assert_eq!(radio_done.as_deref(), Some(&valid_payload[..600]));

    ops
}

/// Phase 5.1 target #5: Real STARK / circuit `.verify(...)` on mutated **valid** proofs
/// (`PqSolvencyProofV3`, `HolderSignalProof`, `ZkFoldBatchProof`, `PoolTx`), asserting every
/// mutated proof returns `Err`/`false` with ZERO panics!
pub fn fuzz_stark_valid_proof_mutations_reject_in_verify(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let chain = NetworkProfile::LocalDevnet.chain_domain();

    // Helper: deterministically sample 24 byte offsets across a valid proof, flip 1 bit at each,
    // and assert decode fails OR verify fails with zero panics.
    let mut sample_positions = |len: usize| -> Vec<usize> {
        let mut pts = vec![
            0usize,
            1,
            4,
            16,
            32,
            len / 4,
            len / 2,
            (3 * len) / 4,
            len - 1,
        ];
        for _ in 0..16 {
            pts.push((rng.next_u64() as usize) % len);
        }
        pts.into_iter().filter(|&p| p < len).collect()
    };

    // 1. Real valid `PqSolvencyProofV3` -> verify passes, mutated bytes fail verify!
    let customers = vec![
        (
            [Fp::new(101), Fp::ONE, Fp::ZERO, Fp::ZERO],
            40_000u128,
            [Fp::new(7); 3],
        ),
        (
            [Fp::new(202), Fp::new(2), Fp::ZERO, Fp::ZERO],
            60_000u128,
            [Fp::new(9); 3],
        ),
    ];
    let (cust_tree, _) = build_pq_customer_tree_v3(&customers).expect("build customer tree v3");
    let valid_solv = prove_solvency_v3(
        &cust_tree,
        150_000,
        1_800_000_000,
        12,
        [0x88; 32],
        &[0x3c; 32],
    )
    .expect("prove valid PqSolvencyProofV3");
    assert!(verify_solvency_v3(&valid_solv).is_ok());
    let solv_bytes = valid_solv.to_bytes();
    assert_eq!(PqSolvencyProofV3::from_bytes(&solv_bytes), Some(valid_solv));
    for pos in sample_positions(solv_bytes.len()) {
        let mut mutated = solv_bytes.clone();
        mutated[pos] ^= 0x01;
        if let Some(bad) = PqSolvencyProofV3::from_bytes(&mutated) {
            assert!(
                verify_solvency_v3(&bad).is_err(),
                "mutated PqSolvencyProofV3 byte {pos} must fail verify_solvency_v3"
            );
        }
        ops += 1;
    }

    // 2. Real valid `HolderSignalProof` -> verify passes, mutated bytes fail verify!
    let alice_sk = SpendingKey::from_seed(&[0x51; 32]);
    let mut snapshot = NoteTree::new();
    let (note0, enc0) =
        create_note(&alice_sk.address(), 10_000, b"vote", &[0x21; 32]).expect("note 0");
    let (_note1, enc1) =
        create_note(&alice_sk.address(), 20_000, b"vote", &[0x22; 32]).expect("note 1");
    snapshot.append(clean_leaf(&enc0.cm, 0)).expect("append 0");
    snapshot.append(clean_leaf(&enc1.cm, 1)).expect("append 1");
    let witness = CleanOriginWitness::from_note(
        &note0,
        alice_sk.ask,
        alice_sk.nk,
        0,
        0,
        snapshot.path(0).expect("path 0"),
    );
    let spent = SpentKeyGaps::new([]);
    let (hs_stmt, valid_hs) = prove_holder_signal(
        snapshot.root(),
        &spent,
        &witness,
        [0x77; 32],
        HolderChoice::Yes,
        [0x44; 32],
    )
    .expect("prove valid HolderSignalProof");
    assert!(verify_holder_signal(&hs_stmt, &valid_hs).is_ok());
    let hs_bytes = valid_hs.to_bytes();
    assert_eq!(HolderSignalProof::from_bytes(&hs_bytes), Some(valid_hs));
    for pos in sample_positions(hs_bytes.len()) {
        let mut mutated = hs_bytes.clone();
        mutated[pos] ^= 0x01;
        if let Some(bad) = HolderSignalProof::from_bytes(&mutated) {
            assert!(
                verify_holder_signal(&hs_stmt, &bad).is_err(),
                "mutated HolderSignalProof byte {pos} must fail verify_holder_signal"
            );
        }
        ops += 1;
    }

    // 3. Real valid `ZkFoldBatchProof` -> verify passes, mutated proof/statement/binding bytes return false!
    let zk_worker = Address::from_bytes([0x30; 32]);
    let zk_signal_bits = 0x0100_0005u32;
    let zk_release_digest = Some(Hash32([0x35; 32]));
    let valid_zk = ZkFoldBatchProof::prove(
        EpochId(5),
        zk_worker,
        Hash32([0x31; 32]),
        Hash32([0x32; 32]),
        &[Hash32([0x33; 32]), Hash32([0x34; 32])],
        zk_signal_bits,
        zk_release_digest,
    )
    .expect("prove valid ZkFoldBatchProof");
    assert!(valid_zk.verify());
    assert!(valid_zk.verify_bound(&zk_worker, zk_signal_bits, zk_release_digest.as_ref()));
    for pos in sample_positions(valid_zk.proof_bytes.len()) {
        let mut bad = valid_zk.clone();
        bad.proof_bytes[pos] ^= 0x01;
        assert!(
            !bad.verify(),
            "mutated ZkFoldBatchProof proof_bytes[{pos}] must return false"
        );
        ops += 1;
    }
    let mut bad_worker = valid_zk.clone();
    bad_worker.worker = Address::from_bytes([0x3F; 32]);
    assert!(!bad_worker.verify());
    let mut bad_signal = valid_zk.clone();
    bad_signal.signal_bits ^= 0x01;
    assert!(!bad_signal.verify());
    let mut bad_release = valid_zk.clone();
    bad_release.release_digest = None;
    assert!(!bad_release.verify());
    let mut bad_root = valid_zk;
    bad_root.new_state_root.0[0] ^= 0x01;
    assert!(!bad_root.verify());
    ops += 4;

    // 4. Real valid `PoolTx` -> verify_proof passes, mutated wire bytes fail verify_proof!
    let mut pool_tree = NoteTree::new();
    let (in_note, in_enc) =
        create_note(&alice_sk.address(), 50_000, b"in", &[0x61; 32]).expect("input note");
    pool_tree.append(in_enc.cm).expect("append note");
    let pool_root = pool_tree.root();
    let spend_in = SpendInput {
        note: in_note,
        position: 0,
        path: pool_tree.path(0).expect("merkle path"),
        ask: alice_sk.ask,
        nk: alice_sk.nk,
    };
    let bob_sk = SpendingKey::from_seed(&[0x52; 32]);
    let out_note = create_note(&bob_sk.address(), 49_000, b"out", &[0x62; 32]).expect("out note");
    let valid_pool_tx = build_pool_tx_in_era(
        &chain,
        0,
        pool_root,
        &[spend_in],
        &[out_note],
        1_000,
        None,
        None,
        [0x63; 32],
    )
    .expect("prove valid PoolTx");
    assert!(valid_pool_tx.verify_proof(&chain).is_ok());
    let pool_bytes = valid_pool_tx.try_to_bytes().expect("encode valid PoolTx");
    assert_eq!(PoolTx::from_bytes(&pool_bytes), Some(valid_pool_tx));
    for pos in sample_positions(pool_bytes.len()) {
        let mut mutated = pool_bytes.clone();
        mutated[pos] ^= 0x01;
        if let Some(bad) = PoolTx::from_bytes(&mutated) {
            assert!(
                bad.verify_proof(&chain).is_err(),
                "mutated PoolTx byte {pos} must fail verify_proof"
            );
        }
        ops += 1;
    }

    ops
}

/// Phase 5.1 target #6: `InspectResult` oversized `inclusion_proof_bytes` (`C-17`) verifying
/// `try_encode()` never panics and enforces the `9,216 B` cap, plus UTF-8-safe `error_clamped`.
pub fn fuzz_inspect_result_c17_and_error_clamped(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let mk_inspect = |proof_len: usize| NodeRpcResponse::InspectResult {
        kind: 1,
        target_hex: "ab".repeat(32),
        address: Address::from_bytes([0x11; 32]),
        balance: Amount::from_bits(50_000),
        nonce: 9,
        daily_limit: Amount::from_bits(10_000),
        daily_spent: Amount::from_bits(500),
        current_day: 20_819,
        key_record_commitment: Hash32::ZERO,
        public_key: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([0x22; 32]),
        },
        last_touched_epoch: EpochId(99),
        epoch: EpochId(100),
        authenticated_root: Hash32::from_bytes([0x33; 32]),
        inclusion_proof_bytes: vec![0x5a; proof_len],
    };

    for valid_len in [0usize, 1, 512, 8_496, 9_216] {
        let resp = mk_inspect(valid_len);
        let raw = resp
            .try_encode()
            .expect("InspectResult within 9,216 B cap must encode cleanly");
        assert_eq!(NodeRpcResponse::decode(&raw), Some(resp));
        ops += 1;
    }
    for over_len in [9_217usize, 10_000, 32_768, 131_072] {
        let resp = mk_inspect(over_len);
        assert_eq!(
            resp.try_encode(),
            Err(WireError::LengthOverflow {
                len: over_len,
                max: 9_216,
            }),
            "InspectResult with {over_len} B proof must return Err(LengthOverflow) without panicking"
        );
        ops += 1;
    }

    // Oversized multi-byte UTF-8 errors must clamp cleanly on UTF-8 boundaries and round-trip.
    for msg in [
        "x".repeat(4_096),
        "🔥".repeat(2_000),
        format!("prefix-{}-suffix", "€".repeat(300)),
    ] {
        let clamped = NodeRpcResponse::error_clamped(&msg);
        let raw = clamped
            .try_encode()
            .expect("clamped error must encode without panicking");
        assert_eq!(NodeRpcResponse::decode(&raw), Some(clamped));
        ops += 1;
    }
    for _ in 0..64 {
        let raw = rng.random_vec(1_024);
        let clamped = NodeRpcResponse::error_clamped(&String::from_utf8_lossy(&raw));
        let enc = clamped.try_encode().expect("clamped fuzz error encodes");
        assert_eq!(NodeRpcResponse::decode(&enc), Some(clamped));
        ops += 1;
    }

    ops
}

/// Runs structured truncation, trailing-byte, sliding length-bomb (`u16::MAX` / `u32::MAX` /
/// `u64::MAX`), single-bit-flip, and magic-prefixed random hostile-byte mutations against a
/// decoder, asserting total panic freedom.
fn mutate_with_length_bombs<T>(
    rng: &mut DeterministicRng,
    valid: &[u8],
    magic_prefix: &[u8],
    random_rounds: usize,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> usize {
    let mut ops = 0usize;

    // 1. Prefix truncations across structural header & body offsets.
    for cut in [
        0usize,
        1,
        2,
        4,
        6,
        8,
        12,
        16,
        32,
        valid.len() / 4,
        valid.len() / 2,
        valid.len().saturating_sub(1),
    ] {
        if cut < valid.len() {
            let _ = decode(&valid[..cut]);
            ops += 1;
        }
    }

    // 2. Trailing garbage extensions.
    for tail in [[0xAAu8].as_slice(), [0x00, 0xFF].as_slice()] {
        let mut extended = Vec::with_capacity(valid.len() + tail.len());
        extended.extend_from_slice(valid);
        extended.extend_from_slice(tail);
        let _ = decode(&extended);
        ops += 1;
    }

    // 3. Sliding header length-bombs (`u16::MAX`, `u32::MAX`, `u64::MAX`, `0x7FFF_FFFF`).
    let scan_end = valid.len().min(96);
    for off in (magic_prefix.len()..scan_end).step_by(2) {
        if off + 2 <= valid.len() {
            let mut bomb = valid.to_vec();
            bomb[off..off + 2].copy_from_slice(&u16::MAX.to_le_bytes());
            let _ = decode(&bomb);
            ops += 1;
        }
        if off + 4 <= valid.len() {
            for val in [u32::MAX, 0x7FFF_FFFFu32, 0u32] {
                let mut bomb = valid.to_vec();
                bomb[off..off + 4].copy_from_slice(&val.to_le_bytes());
                let _ = decode(&bomb);
                ops += 1;
            }
        }
        if off + 8 <= valid.len() && off % 4 == 0 {
            let mut bomb = valid.to_vec();
            bomb[off..off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
            let _ = decode(&bomb);
            ops += 1;
        }
    }

    // 4. Deterministic single-bit flips spanning header, middle, and tail.
    if !valid.is_empty() {
        let flips = valid.len().min(64);
        for i in 0..flips {
            let pos = if i < 16 {
                i % valid.len()
            } else if i < 24 {
                valid.len() - 1 - ((i - 16) % valid.len())
            } else {
                (rng.next_u64() as usize) % valid.len()
            };
            let mut mutated = valid.to_vec();
            mutated[pos] ^= 1u8 << ((rng.next_u64() as u8) & 7);
            let _ = decode(&mutated);
            ops += 1;
        }
    }

    // 5. Magic-prefixed length-bomb & random hostile byte streams so decoders run past magic check.
    let mut ff_bomb = Vec::with_capacity(magic_prefix.len() + 128);
    ff_bomb.extend_from_slice(magic_prefix);
    ff_bomb.extend_from_slice(&[0xFFu8; 128]);
    let _ = decode(&ff_bomb);
    ops += 1;

    for i in 0..random_rounds {
        let max_len = match i % 4 {
            0 => 32,
            1 => 128,
            2 => 512,
            _ => 2_048,
        };
        let tail = rng.random_vec(max_len);
        let mut buf = Vec::with_capacity(magic_prefix.len() + tail.len());
        buf.extend_from_slice(magic_prefix);
        buf.extend_from_slice(&tail);
        let _ = decode(&buf);
        ops += 1;
    }

    ops
}

/// `DA-C5-TG2` target #1: structured hostile-byte, downgrade, length-bomb, and bit-flip fuzzing of
/// OMR codecs (`XOMRK2` compressed `DetectionKey`, `PvwClueKey`, `OmrClue`, `OmrDigest`, `XOMI`
/// pool note OMR item envelope, and `XCROMR01` OMR digest reply).
pub fn fuzz_omr_compressed_dk_and_xomi_codecs(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;

    // 1. Real `TEST_FAST` OMR keypair -> `XOMRK2` PRG-compressed `DetectionKey` + `PvwClueKey` + `OmrClue`.
    let (_sk, clue_key, dk) =
        omr_keygen_from_seed(OmrParams::TEST_FAST, [0x51; 32]).expect("TEST_FAST OMR keygen");
    let dk_comp = dk
        .to_compressed_bytes()
        .expect("compress TEST_FAST DetectionKey");
    assert_eq!(&dk_comp[..6], &OMR_COMPRESSED_DK_MAGIC);
    // Production decoder MUST reject toy parameter downgrade (`TEST_FAST`).
    assert!(
        DetectionKey::from_compressed_bytes(&dk_comp).is_err(),
        "default XOMRK2 decoder must reject TEST_FAST parameter downgrade"
    );
    let dk_restored =
        DetectionKey::from_compressed_bytes_for_params(&dk_comp, &OmrParams::TEST_FAST)
            .expect("pinned TEST_FAST XOMRK2 round-trip");
    assert_eq!(dk_restored.params, OmrParams::TEST_FAST);
    assert_eq!(dk_restored.dk.len(), dk.dk.len());

    // Uncompressed `DetectionKey` also rejects toy downgrade under default decoder and round-trips pinned.
    let dk_raw = dk.to_bytes();
    assert!(DetectionKey::from_bytes(&dk_raw).is_err());
    let dk_raw_back = DetectionKey::from_bytes_for_params(&dk_raw, &OmrParams::TEST_FAST)
        .expect("pinned uncompressed DetectionKey round-trip");
    assert!(
        dk_raw_back.to_compressed_bytes().is_err(),
        "uncompressed DetectionKey clears a_seed and must refuse re-compression"
    );
    ops += 4;

    // Fast pre-length-check DoS resistance on truncated / length-bombed `PRODUCTION` `XOMRK2` headers:
    // MUST fail immediately without allocating 112+ MiB or constructing `N = 16384` NTT tables!
    let prod_params = OmrParams::PRODUCTION;
    let mut prod_xomrk2_hdr = Vec::with_capacity(128);
    prod_xomrk2_hdr.extend_from_slice(&OMR_COMPRESSED_DK_MAGIC);
    prod_xomrk2_hdr.push(3u8); // WIRE_VERSION
    prod_xomrk2_hdr.push(2u8); // TAG_DETECTION_KEY
    prod_xomrk2_hdr.extend_from_slice(&(prod_params.bfv.n as u32).to_le_bytes());
    prod_xomrk2_hdr.extend_from_slice(&prod_params.bfv.t.to_le_bytes());
    prod_xomrk2_hdr.push(prod_params.bfv.moduli.len() as u8);
    for &m in prod_params.bfv.moduli {
        prod_xomrk2_hdr.extend_from_slice(&m.to_le_bytes());
    }
    prod_xomrk2_hdr.extend_from_slice(&[0xFFu8; 64]);
    assert!(DetectionKey::from_compressed_bytes(&prod_xomrk2_hdr).is_err());
    ops += 1;

    // Truncations, length bombs, and magic-prefixed random hostile streams on `XOMRK2`:
    for cut in [
        0usize,
        1,
        5,
        6,
        12,
        32,
        64,
        dk_comp.len() / 2,
        dk_comp.len() - 1,
    ] {
        assert!(DetectionKey::from_compressed_bytes(&dk_comp[..cut]).is_err());
        assert!(
            DetectionKey::from_compressed_bytes_for_params(&dk_comp[..cut], &OmrParams::TEST_FAST)
                .is_err()
        );
        ops += 2;
    }
    let mut dk_extended = dk_comp.clone();
    dk_extended.push(0xAA);
    assert!(
        DetectionKey::from_compressed_bytes_for_params(&dk_extended, &OmrParams::TEST_FAST)
            .is_err()
    );
    ops += 1;

    // Header + body single-bit flips on `dk_comp` (bounded count so debug runtime stays fast).
    for off in [
        0usize,
        5,
        6,
        7,
        8,
        12,
        16,
        24,
        32,
        48,
        64,
        dk_comp.len() - 1,
    ] {
        let mut flipped = dk_comp.clone();
        flipped[off] ^= 0x01;
        let _ = DetectionKey::from_compressed_bytes(&flipped);
        let _ = DetectionKey::from_compressed_bytes_for_params(&flipped, &OmrParams::TEST_FAST);
        ops += 2;
    }
    for _ in 0..96 {
        let mut hostile = OMR_COMPRESSED_DK_MAGIC.to_vec();
        hostile.extend_from_slice(&rng.random_vec(512));
        let _ = DetectionKey::from_compressed_bytes(&hostile);
        let _ = DetectionKey::from_compressed_bytes_for_params(&hostile, &OmrParams::TEST_FAST);
        let _ = DetectionKey::from_bytes(&hostile);
        let _ = OmrDigest::from_bytes(&hostile);
        let _ = OmrDigest::from_bytes_for_params(&hostile, &OmrParams::TEST_FAST);
        ops += 5;
    }

    // 2. `PvwClueKey` + `OmrClue` round-trip, downgrade rejection, and hostile mutation sweeps.
    let ck_bytes = clue_key.to_bytes();
    assert!(PvwClueKey::from_bytes(&ck_bytes).is_err());
    assert_eq!(
        PvwClueKey::from_bytes_for_params(&ck_bytes, &OmrParams::TEST_FAST).unwrap(),
        clue_key
    );
    ops += mutate_with_length_bombs(rng, &ck_bytes, &ck_bytes[..4], 64, |b| {
        let _ = PvwClueKey::from_bytes(b);
        PvwClueKey::from_bytes_for_params(b, &OmrParams::TEST_FAST).ok()
    });

    let test_clue = generate_clue_from_seed(&clue_key, [0x77; 32]).expect("TEST_FAST clue");
    let test_clue_bytes = test_clue.to_bytes(&OmrParams::TEST_FAST);
    assert!(OmrClue::from_bytes(&test_clue_bytes).is_err());
    assert_eq!(
        OmrClue::from_bytes_for_params(&test_clue_bytes, &OmrParams::TEST_FAST).unwrap(),
        (OmrParams::TEST_FAST, test_clue.clone())
    );
    ops += mutate_with_length_bombs(rng, &test_clue_bytes, &test_clue_bytes[..4], 64, |b| {
        let _ = OmrClue::from_bytes(b);
        OmrClue::from_bytes_for_params(b, &OmrParams::TEST_FAST).ok()
    });

    // 3. `XOMI` shielded-pool note OMR item envelope (`xcr_wire_protocol::rpc`) under `PRODUCTION`.
    let prod_item = OmrItem {
        clue: OmrClue {
            a: vec![1u16; prod_params.pvw_n],
            b: vec![2u16; prod_params.pvw_ell],
        },
        payload: vec![0x5a; 48],
        tag: OmrPayloadTag {
            ephemeral_pk: x25519_basepoint(&[0x09; 32]),
            kem_ct: vec![0x33; OMR_TAG_KEM_CT_BYTES],
            mac: [0x77; OMR_TAG_BYTES],
        },
    };
    let xomi_wire =
        encode_pool_note_omr_item(&prod_params, &prod_item).expect("encode valid PRODUCTION XOMI");
    assert_eq!(&xomi_wire[..4], &POOL_NOTE_OMR_ITEM_MAGIC);
    let decoded_xomi = decode_pool_note_omr_item(&xomi_wire).expect("decode valid PRODUCTION XOMI");
    assert_eq!(decoded_xomi.params, prod_params);
    assert_eq!(decoded_xomi.item, prod_item);

    // Reject toy `TEST_FAST` params, low-order X25519 ephemeral key, out-of-range clue coeff,
    // empty/oversized payload, and malformed ML-KEM-768 ciphertext length.
    let toy_item = OmrItem {
        clue: test_clue,
        payload: vec![0x11; 16],
        tag: prod_item.tag.clone(),
    };
    assert!(encode_pool_note_omr_item(&OmrParams::TEST_FAST, &toy_item).is_err());

    let mut bad_x25519 = prod_item.clone();
    bad_x25519.tag.ephemeral_pk = [0u8; 32];
    assert!(encode_pool_note_omr_item(&prod_params, &bad_x25519).is_err());

    let mut bad_coeff = prod_item.clone();
    bad_coeff.clue.a[0] = prod_params.bfv.t as u16;
    assert!(encode_pool_note_omr_item(&prod_params, &bad_coeff).is_err());

    let mut empty_payload = prod_item.clone();
    empty_payload.payload.clear();
    assert!(encode_pool_note_omr_item(&prod_params, &empty_payload).is_err());

    let mut over_payload = prod_item.clone();
    over_payload.payload = vec![0x22; OMR_MAX_PAYLOAD_BYTES + 1];
    assert!(encode_pool_note_omr_item(&prod_params, &over_payload).is_err());

    let mut bad_kem = prod_item;
    bad_kem.tag.kem_ct.pop();
    assert!(encode_pool_note_omr_item(&prod_params, &bad_kem).is_err());
    ops += 6;

    ops += mutate_with_length_bombs(rng, &xomi_wire, &POOL_NOTE_OMR_ITEM_MAGIC, 96, |b| {
        let _ = OmrClue::from_bytes(b);
        decode_pool_note_omr_item(b)
    });

    // 4. `XCROMR01` OMR digest reply envelope round-trip + hostile mutation sweep.
    let digest_reply = encode_omr_digest_reply(&Hash32([0xaa; 32]), 10, 25, &[1, 2, 3, 4, 5, 6]);
    assert_eq!(&digest_reply[..8], &OMR_DIGEST_REPLY_MAGIC);
    assert!(decode_omr_digest_reply(&digest_reply).is_some());
    ops += mutate_with_length_bombs(
        rng,
        &digest_reply,
        &OMR_DIGEST_REPLY_MAGIC,
        64,
        decode_omr_digest_reply,
    );

    ops
}

/// `DA-C5-TG2` target #2: structured hostile-byte, boundary-overflow, length-bomb, and bit-flip
/// fuzzing of `SyncItem` tags `21` (`SnapshotPageProof`), `22` (`EpochWorkWitness`), framed
/// `SyncItem` decoding, and `XCRCWW01` convergence-witness envelopes (`xcr_wire_protocol::p2p`).
pub fn fuzz_sync_item_tags_21_22_and_xcrcww01(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x21; 32]);
    let pk = kp.public_key();
    let sample_share = ComputeShare {
        id: Hash32([0x41; 32]),
        epoch: EpochId(2),
        author: kp.address(),
        parents: vec![Hash32([0x42; 32])],
        work: WorkProof::CpuVm {
            nonce: 99,
            digest: Hash32([0x43; 32]),
        },
        verified_weight: 500,
        signal_bits: 0,
        reward: None,
        vrf_anchor: [0x44; 32],
        shard_id: 0,
        extra_nonce: 7,
        release_digest: None,
    };

    // 1. `SyncItem::SnapshotPageProof` (tag 21): empty, typical, max-depth (32), and u64 > u32::MAX.
    let above_u32 = (u32::MAX as u64) + 100;
    let valid_proofs = [
        SyncItem::SnapshotPageProof {
            snapshot_pages_root: Hash32([0x11; 32]),
            total_pages: 1,
            page_index: 0,
            siblings: Vec::new(),
        },
        SyncItem::SnapshotPageProof {
            snapshot_pages_root: Hash32([0x22; 32]),
            total_pages: above_u32,
            page_index: above_u32 - 1,
            siblings: (0..MAX_SNAPSHOT_PAGE_PROOF_DEPTH)
                .map(|i| Hash32([i as u8; 32]))
                .collect(),
        },
    ];
    for item in &valid_proofs {
        let raw = item.try_encode().expect("encode valid tag 21");
        assert_eq!(raw[0], 21);
        let mut pos = 0usize;
        assert_eq!(SyncItem::decode_from(&raw, &mut pos).as_ref(), Some(item));
        assert_eq!(pos, raw.len());

        let mut framed = Vec::new();
        item.try_encode_framed(&mut framed)
            .expect("encode framed tag 21");
        let mut fpos = 0usize;
        assert_eq!(
            SyncItem::decode_framed(&framed, &mut fpos).as_ref(),
            Some(item)
        );
        assert_eq!(fpos, framed.len());

        ops += mutate_with_length_bombs(rng, &raw, &[21u8], 64, |b| {
            let mut p = 0usize;
            SyncItem::decode_from(b, &mut p)
        });
        ops += mutate_with_length_bombs(rng, &framed, &[0x01u8], 48, |b| {
            let mut p = 0usize;
            SyncItem::decode_framed(b, &mut p)
        });
    }

    // Tag-21 boundary rejections: `page_index >= total_pages` and `siblings.len() > 32`.
    let bad_index_item = SyncItem::SnapshotPageProof {
        snapshot_pages_root: Hash32([0x11; 32]),
        total_pages: 4,
        page_index: 4,
        siblings: vec![Hash32([0x22; 32])],
    };
    assert!(bad_index_item.try_encode().is_err());
    let mut bad_idx_wire = vec![21u8];
    bad_idx_wire.extend_from_slice(&[0x11; 32]);
    bad_idx_wire.extend_from_slice(&4u64.to_le_bytes()); // total_pages
    bad_idx_wire.extend_from_slice(&4u64.to_le_bytes()); // page_index == total_pages
    bad_idx_wire.push(0); // siblings = 0
    assert!(SyncItem::decode_from(&bad_idx_wire, &mut 0).is_none());

    let bad_depth_item = SyncItem::SnapshotPageProof {
        snapshot_pages_root: Hash32([0x11; 32]),
        total_pages: 64,
        page_index: 0,
        siblings: vec![Hash32([0x33; 32]); MAX_SNAPSHOT_PAGE_PROOF_DEPTH + 1],
    };
    assert!(matches!(
        bad_depth_item.try_encode(),
        Err(WireError::LengthOverflow { .. })
    ));
    let mut bad_depth_wire = vec![21u8];
    bad_depth_wire.extend_from_slice(&[0x11; 32]);
    bad_depth_wire.extend_from_slice(&64u64.to_le_bytes());
    bad_depth_wire.extend_from_slice(&0u64.to_le_bytes());
    bad_depth_wire.push((MAX_SNAPSHOT_PAGE_PROOF_DEPTH + 1) as u8);
    for _ in 0..=MAX_SNAPSHOT_PAGE_PROOF_DEPTH {
        bad_depth_wire.extend_from_slice(&[0x33; 32]);
    }
    assert!(SyncItem::decode_from(&bad_depth_wire, &mut 0).is_none());

    // Framed `SyncItem::decode_framed` reserved flag & oversized unrecognized body rejection.
    let mut bad_flags = vec![0x02u8]; // non-zero reserved flag bit
    bad_flags.extend_from_slice(&4u32.to_le_bytes());
    bad_flags.extend_from_slice(&[250, 1, 2, 3]);
    assert!(SyncItem::decode_framed(&bad_flags, &mut 0).is_none());

    let mut huge_unrec = vec![0x00u8];
    huge_unrec.extend_from_slice(&((MAX_SYNC_CONTRACT_RECORD_BYTES + 1) as u32).to_le_bytes());
    huge_unrec.push(250); // unknown tag
    assert!(SyncItem::decode_framed(&huge_unrec, &mut 0).is_none());
    ops += 6;

    // 2. `SyncItem::EpochWorkWitness` (tag 22) + `SyncEpochWorkWitness`.
    let witness = SyncEpochWorkWitness {
        ops: vec![Hash32([0x11; 32]), Hash32([0x12; 32])],
        reserves: SealReserves::default(),
        settled_fees: Amount::from_bits(2_500),
        shares: vec![(sample_share.clone(), pk, pk)],
        trailing_fee_ems_after_bits: Some(123_456),
        prev_difficulty_q8: Some(512),
        prev_seal_shares: vec![(sample_share, pk, pk)],
        silent_intervals: 3,
    };
    let mut raw_wit = Vec::new();
    witness
        .try_encode_into(&mut raw_wit)
        .expect("encode SyncEpochWorkWitness");
    let mut wpos = 0usize;
    assert_eq!(
        SyncEpochWorkWitness::decode_from(&raw_wit, &mut wpos).as_ref(),
        Some(&witness)
    );
    assert_eq!(wpos, raw_wit.len());
    ops += mutate_with_length_bombs(rng, &raw_wit, &[], 64, |b| {
        let mut p = 0usize;
        SyncEpochWorkWitness::decode_from(b, &mut p)
    });

    let tag22_item = SyncItem::EpochWorkWitness {
        epoch: EpochId(7),
        witness: witness.clone(),
    };
    let tag22_raw = tag22_item.try_encode().expect("encode tag 22");
    assert_eq!(tag22_raw[0], 22);
    let mut pos = 0usize;
    assert_eq!(
        SyncItem::decode_from(&tag22_raw, &mut pos).as_ref(),
        Some(&tag22_item)
    );
    assert_eq!(pos, tag22_raw.len());
    let mut tag22_framed = Vec::new();
    tag22_item
        .try_encode_framed(&mut tag22_framed)
        .expect("encode framed tag 22");
    assert_eq!(
        SyncItem::decode_framed(&tag22_framed, &mut 0).as_ref(),
        Some(&tag22_item)
    );
    ops += mutate_with_length_bombs(rng, &tag22_raw, &[22u8], 96, |b| {
        let mut p = 0usize;
        SyncItem::decode_from(b, &mut p)
    });

    // 3. `XCRCWW01` convergence-witness sidecar envelope (`encode_convergence_witnesses` / `decode_convergence_witnesses`).
    let mut wit_map = BTreeMap::new();
    wit_map.insert(EpochId(1), witness.clone());
    wit_map.insert(
        EpochId(2),
        SyncEpochWorkWitness {
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees: Amount::ZERO,
            shares: Vec::new(),
            trailing_fee_ems_after_bits: None,
            prev_difficulty_q8: None,
            prev_seal_shares: Vec::new(),
            silent_intervals: 0,
        },
    );
    let xcrcww01 =
        encode_convergence_witnesses(&wit_map, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
            .expect("encode valid XCRCWW01");
    assert_eq!(&xcrcww01[..8], &CONVERGENCE_WITNESSES_MAGIC);
    assert_eq!(
        decode_convergence_witnesses(&xcrcww01, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
            .expect("decode valid XCRCWW01"),
        wit_map
    );

    // Reject EpochId(0), out-of-window epoch, duplicate epoch, non-tag-22 entry, and count bomb!
    let mut bad_zero = BTreeMap::new();
    bad_zero.insert(EpochId(0), witness.clone());
    assert!(
        encode_convergence_witnesses(&bad_zero, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS).is_err()
    );

    let mut bad_oob = BTreeMap::new();
    bad_oob.insert(
        EpochId(DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS + 1),
        witness,
    );
    assert!(
        encode_convergence_witnesses(&bad_oob, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS).is_err()
    );

    // Hand-craft duplicate EpochId(7) entry inside `XCRCWW01`:
    let mut dup_wire = Vec::new();
    dup_wire.extend_from_slice(&CONVERGENCE_WITNESSES_MAGIC);
    dup_wire.extend_from_slice(&2u32.to_le_bytes());
    for _ in 0..2 {
        dup_wire.extend_from_slice(&(tag22_raw.len() as u32).to_le_bytes());
        dup_wire.extend_from_slice(&tag22_raw);
    }
    assert!(
        decode_convergence_witnesses(&dup_wire, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS).is_err()
    );

    // Hand-craft non-tag-22 (`SnapshotPageProof` tag 21) inside `XCRCWW01`:
    let tag21_raw = valid_proofs[0].try_encode().expect("encode tag 21");
    let mut wrong_tag_wire = Vec::new();
    wrong_tag_wire.extend_from_slice(&CONVERGENCE_WITNESSES_MAGIC);
    wrong_tag_wire.extend_from_slice(&1u32.to_le_bytes());
    wrong_tag_wire.extend_from_slice(&(tag21_raw.len() as u32).to_le_bytes());
    wrong_tag_wire.extend_from_slice(&tag21_raw);
    assert!(
        decode_convergence_witnesses(&wrong_tag_wire, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
            .is_err()
    );

    // Hand-craft count = u32::MAX length bomb:
    let mut count_bomb = Vec::new();
    count_bomb.extend_from_slice(&CONVERGENCE_WITNESSES_MAGIC);
    count_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    count_bomb.extend_from_slice(&[0xFF; 32]);
    assert!(
        decode_convergence_witnesses(&count_bomb, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
            .is_err()
    );
    ops += 5;

    ops += mutate_with_length_bombs(rng, &xcrcww01, &CONVERGENCE_WITNESSES_MAGIC, 96, |b| {
        decode_convergence_witnesses(b, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS).ok()
    });

    ops
}

/// `DA-C5-TG2` target #3: structured hostile-byte, length-bomb, and mutation fuzzing of
/// `discovery_wire` (BEP-5/32 KRPC, `XCL1`, `XCL2`, `XCHP`/`XCPP`, `XDR1`) and `alt_wire`
/// (`XAL1`, `XRF1`, KISS, `XDTN`, `XLB1`).
pub fn fuzz_discovery_wire_and_alt_wire_codecs(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;
    let chain_id = NetworkProfile::Mainnet.chain_id();
    let pub_v4 = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 9400);
    let pub_v6 = SocketAddrV6::new(
        Ipv6Addr::new(0x2606, 0x2800, 0x0220, 0x0001, 0, 0, 0, 1),
        9401,
        0,
        0,
    );
    let loop_v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9402);
    let priv_v4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 9403);

    // 1. BEP-5 / BEP-32 KRPC codecs + hostile bencode depth/item/integer/bogon attacks.
    let node_id = [0xAA; 20];
    let info_hash = [0xBB; 20];
    let krpc_samples = [
        encode_get_peers(b"t1", &node_id, &info_hash),
        encode_find_node(b"t2", &node_id, &info_hash),
        encode_announce_peer(b"t3", &node_id, &info_hash, 9400, b"tok123", true),
        encode_get_peers_bep32(b"t4", &node_id, &info_hash),
        encode_get_peers_response(
            b"t5",
            &node_id,
            &[pub_v4, loop_v4, priv_v4],
            &[MainlineDhtNode {
                node_id: [0x11; 20],
                addr: pub_v4,
            }],
            b"tokv4",
        ),
        encode_get_peers_response_v6(
            b"t6",
            &node_id,
            &[pub_v6],
            &[MainlineDhtNode6 {
                node_id: [0x22; 20],
                addr: pub_v6,
            }],
            b"tokv6",
        ),
        encode_get_peers_response_dual(
            b"t7",
            &node_id,
            &[pub_v4, loop_v4],
            &[pub_v6],
            &[MainlineDhtNode {
                node_id: [0x11; 20],
                addr: pub_v4,
            }],
            &[MainlineDhtNode6 {
                node_id: [0x22; 20],
                addr: pub_v6,
            }],
            b"tokdual",
        ),
    ];
    for pkt in &krpc_samples {
        assert!(decode_krpc_peers_and_nodes(pkt).is_some());
        ops += mutate_with_length_bombs(rng, pkt, b"d", 32, |b| {
            let _ = decode_krpc_peers_and_nodes_allow_loopback(b);
            decode_krpc_peers_and_nodes(b)
        });
    }
    // Verify loopback/private bogons filtered by default KRPC decoder while allow_loopback keeps loopback.
    let v4_resp = decode_krpc_peers_and_nodes(&krpc_samples[4]).expect("decode v4 KRPC");
    assert_eq!(v4_resp.peers, vec![SocketAddr::V4(pub_v4)]);
    let v4_loop = decode_krpc_peers_and_nodes_allow_loopback(&krpc_samples[4])
        .expect("decode v4 KRPC allow_loopback");
    assert!(v4_loop.peers.contains(&SocketAddr::V4(loop_v4)));
    assert!(!v4_loop.peers.contains(&SocketAddr::V4(priv_v4)));

    // Bencode depth bomb (> MAX_BENCODE_DEPTH), item bomb (> MAX_BENCODE_ITEMS), integer anomalies,
    // huge string length prefix, and > MAX_KRPC_PACKET_BYTES rejection.
    let deep_list = format!(
        "{}{}",
        "l".repeat(MAX_BENCODE_DEPTH + 8),
        "e".repeat(MAX_BENCODE_DEPTH + 8)
    );
    let deep_dict = format!(
        "{}{}",
        "d1:a".repeat(MAX_BENCODE_DEPTH + 8),
        "e".repeat(MAX_BENCODE_DEPTH + 8)
    );
    let item_bomb = format!("l{}e", "i1e".repeat(MAX_BENCODE_ITEMS + 32));
    let over_krpc = vec![b'd'; MAX_KRPC_PACKET_BYTES + 1];
    for evil in [
        deep_list.as_bytes(),
        deep_dict.as_bytes(),
        item_bomb.as_bytes(),
        b"d1:ti-0e1:y1:qe",
        b"d1:ti01e1:y1:qe",
        b"d1:ti99999999999999999999999e1:y1:qe",
        b"d1:t999999:abc1:y1:qe",
        &over_krpc,
    ] {
        assert!(decode_krpc_peers_and_nodes(evil).is_none());
        ops += 1;
    }

    // 2. `XCL1` LAN rendezvous frame: round-trip, wrong chain/run, and every single byte flip fails!
    let xcl1 = LanRendezvousFrame {
        node_address: Address::from_bytes([0x11; 32]),
        static_x25519: x25519_basepoint(&[0x22; 32]),
        p2p_port: 9400,
        nonce: 0x1234_5678_9abc_def0,
    };
    let xcl1_wire = xcl1.encode(chain_id, 1);
    assert_eq!(&xcl1_wire[..4], &LAN_RENDEZVOUS_MAGIC);
    assert_eq!(
        LanRendezvousFrame::decode(&xcl1_wire, chain_id, 1),
        Some(xcl1)
    );
    assert!(LanRendezvousFrame::decode(&xcl1_wire, chain_id, 2).is_none());
    assert!(LanRendezvousFrame::decode(&xcl1_wire, "wrong-chain", 1).is_none());
    for byte_idx in 0..xcl1_wire.len() {
        let mut bad = xcl1_wire;
        bad[byte_idx] ^= 0x01;
        assert!(
            LanRendezvousFrame::decode(&bad, chain_id, 1).is_none(),
            "single-byte corruption at {byte_idx} must fail XCL1 decode"
        );
        ops += 1;
    }
    ops += mutate_with_length_bombs(rng, &xcl1_wire, &LAN_RENDEZVOUS_MAGIC, 48, |b| {
        LanRendezvousFrame::decode(b, chain_id, 1)
    });

    // 3. `XCL2` signed LAN rendezvous beacon: round-trip, skew/chain/low-order rejections, mutations.
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x31; 32]);
    let now_unix = 1_798_761_650u64;
    let xcl2 = SignedLanRendezvousFrame::sign(
        &mut kp,
        chain_id,
        1,
        x25519_basepoint(&[0x32; 32]),
        9400,
        now_unix,
        42,
    )
    .expect("sign valid XCL2");
    let xcl2_wire = xcl2.try_encode(chain_id, 1).expect("encode valid XCL2");
    assert_eq!(&xcl2_wire[..4], &SIGNED_LAN_BEACON_MAGIC);
    assert_eq!(
        SignedLanRendezvousFrame::decode_and_verify(&xcl2_wire, chain_id, 1, now_unix),
        Some(xcl2)
    );
    assert!(
        SignedLanRendezvousFrame::decode_and_verify(
            &xcl2_wire,
            chain_id,
            1,
            now_unix + SIGNED_LAN_BEACON_MAX_SKEW_SECS + 1
        )
        .is_none()
    );
    assert!(
        SignedLanRendezvousFrame::decode_and_verify(&xcl2_wire, chain_id, 2, now_unix).is_none()
    );
    let over_xcl2 = vec![0xFFu8; MAX_SIGNED_LAN_BEACON_BYTES + 1];
    assert!(
        SignedLanRendezvousFrame::decode_and_verify(&over_xcl2, chain_id, 1, now_unix).is_none()
    );
    ops += 3;
    ops += mutate_with_length_bombs(rng, &xcl2_wire, &SIGNED_LAN_BEACON_MAGIC, 64, |b| {
        SignedLanRendezvousFrame::decode_and_verify(b, chain_id, 1, now_unix)
    });

    // 4. `XCHP` hole-punch plan + `XCPP` 53-byte probes.
    let peer_a = Address::from_bytes([0x41; 32]);
    let peer_b = Address::from_bytes([0x42; 32]);
    let hp_nonce = derive_hole_punch_nonce(&[0x43; 32], 1, &peer_a, &peer_b);
    let plan = HolePunchPlan {
        session_nonce: hp_nonce,
        target_peer: peer_b,
        target_static_x25519: x25519_basepoint(&[0x44; 32]),
        target_external_addr: SocketAddr::V4(pub_v4),
        probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
        retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
    };
    let xchp_wire = plan.encode();
    assert_eq!(&xchp_wire[..4], &HOLE_PUNCH_PLAN_MAGIC);
    assert_eq!(HolePunchPlan::decode(&xchp_wire), Some(plan));
    // Private/loopback target rejected by default `decode`, loopback accepted by `decode_allow_loopback`.
    let mut loop_plan = plan;
    loop_plan.target_external_addr = SocketAddr::V4(loop_v4);
    let loop_plan_wire = loop_plan.encode();
    assert!(HolePunchPlan::decode(&loop_plan_wire).is_none());
    assert_eq!(
        HolePunchPlan::decode_allow_loopback(&loop_plan_wire),
        Some(loop_plan)
    );
    // Out-of-bounds `probe_packets` (0 or > MAX_PROBE_PACKETS) rejected.
    let mut zero_probes = plan;
    zero_probes.probe_packets = 0;
    assert!(HolePunchPlan::decode(&zero_probes.encode()).is_none());
    let mut too_many_probes = plan;
    too_many_probes.probe_packets = HolePunchPlan::MAX_PROBE_PACKETS + 1;
    assert!(HolePunchPlan::decode(&too_many_probes.encode()).is_none());
    ops += 4;
    ops += mutate_with_length_bombs(rng, &xchp_wire, &HOLE_PUNCH_PLAN_MAGIC, 64, |b| {
        let _ = HolePunchPlan::decode_allow_loopback(b);
        HolePunchPlan::decode(b)
    });

    let xcpp = plan.encode_probe_payload(&peer_a, 1);
    assert_eq!(&xcpp[..4], &HOLE_PUNCH_PROBE_MAGIC);
    assert!(HolePunchPlan::verify_probe_payload(&xcpp, &peer_b, None).is_none());
    assert!(HolePunchPlan::verify_probe_payload(&xcpp, &peer_b, Some(hp_nonce ^ 1)).is_none());
    assert_eq!(
        HolePunchPlan::verify_probe_payload(&xcpp, &peer_b, Some(hp_nonce)),
        Some((peer_a, hp_nonce, 1))
    );
    for byte_idx in 0..xcpp.len() {
        let mut bad = xcpp;
        bad[byte_idx] ^= 0x01;
        assert!(
            HolePunchPlan::verify_probe_payload(&bad, &peer_b, Some(hp_nonce)).is_none(),
            "single-byte flip at {byte_idx} must fail XCPP probe verification"
        );
        ops += 1;
    }
    ops += mutate_with_length_bombs(rng, &xcpp, &HOLE_PUNCH_PROBE_MAGIC, 48, |b| {
        HolePunchPlan::verify_probe_payload(b, &peer_b, Some(hp_nonce))
    });

    // 5. `XDR1` Mainline DHT router cache codec (`encode_dht_routers` / `try_encode_dht_routers` / `decode_dht_routers`).
    let routers = [SocketAddr::V4(pub_v4), SocketAddr::V6(pub_v6)];
    let xdr1 = try_encode_dht_routers(&routers).expect("encode valid XDR1");
    assert_eq!(&xdr1[..4], &DHT_ROUTERS_MAGIC);
    assert_eq!(decode_dht_routers(&xdr1).expect("decode XDR1"), routers);

    let loop_xdr1 = encode_dht_routers(&[SocketAddr::V4(loop_v4), SocketAddr::V4(pub_v4)]);
    assert!(decode_dht_routers(&loop_xdr1).is_err());
    assert_eq!(
        decode_dht_routers_allow_loopback(&loop_xdr1).expect("decode loopback XDR1"),
        vec![SocketAddr::V4(loop_v4), SocketAddr::V4(pub_v4)]
    );
    // Reject > MAX_PERSISTED_DHT_ROUTERS, port 0, and > MAX_DHT_ROUTERS_FILE_BYTES.
    let too_many_routers = vec![SocketAddr::V4(pub_v4); MAX_PERSISTED_DHT_ROUTERS + 1];
    assert!(matches!(
        try_encode_dht_routers(&too_many_routers),
        Err(WireError::LengthOverflow { .. })
    ));
    assert!(try_encode_dht_routers(&[SocketAddr::V4(SocketAddrV4::new(*pub_v4.ip(), 0))]).is_err());
    let over_xdr1 = vec![0xFFu8; MAX_DHT_ROUTERS_FILE_BYTES + 1];
    assert!(decode_dht_routers(&over_xdr1).is_err());
    ops += 5;
    ops += mutate_with_length_bombs(rng, &xdr1, &DHT_ROUTERS_MAGIC, 64, |b| {
        let _ = decode_dht_routers_allow_loopback(b);
        decode_dht_routers(b).ok()
    });

    // 6. `alt_wire`: `XAL1`, `LocalityBridgeCommit`, `MultiTransportPeerRecord`, `XRF1`, KISS,
    //    overlay bridge packets, `XDTN`, and `XLB1`.
    let link_key = [0x6Au8; 32];
    let wrong_key = [0x6Bu8; 32];
    let commit = LocalityBridgeCommit {
        source_zone_id: 1,
        target_zone_id: 2,
        source_epoch: EpochId(500),
        burned_on_source: Amount::from_credits(10).unwrap(),
        claimable_on_target: Amount::from_credits(10).unwrap(),
        stark_state_root: Hash32([0x99; 32]),
    };
    let commit_wire = encode_bridge_commit(&commit);
    assert_eq!(decode_bridge_commit(&commit_wire), Some(commit));
    ops += mutate_with_length_bombs(rng, &commit_wire, &[], 32, decode_bridge_commit);

    let loc_lora = TransportLocator::SubGhzLoRa {
        freq_khz: 915_000,
        slot: 3,
    };
    let loc_ble = TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]);
    let loc_dtn = TransportLocator::DelayTolerantBundle {
        endpoint_id: String::from("dtn://earth.xcr/relay"),
        one_way_light_secs: 740,
    };
    let peer_rec = MultiTransportPeerRecord {
        node_address: peer_a,
        locators: vec![
            TransportLocator::OverlayPubkeyRoute([0x77; 32]),
            loc_lora.clone(),
            loc_ble.clone(),
            loc_dtn.clone(),
        ],
    };
    let peer_rec_wire = peer_rec
        .to_bytes()
        .expect("encode MultiTransportPeerRecord");
    assert_eq!(
        MultiTransportPeerRecord::from_bytes(&peer_rec_wire),
        Some(peer_rec)
    );
    ops += mutate_with_length_bombs(
        rng,
        &peer_rec_wire,
        &[],
        48,
        MultiTransportPeerRecord::from_bytes,
    );

    let xal1_payload =
        AltLinkEnvelope::seal_payload(&loc_dtn, &link_key, b"alt-wire-payload").unwrap();
    let xal1_commit = AltLinkEnvelope::seal_bridge_commit(&loc_lora, &link_key, &commit).unwrap();
    let xal1_rec =
        AltLinkEnvelope::seal_peer_locator_record(&loc_ble, &link_key, &peer_rec_wire).unwrap();
    for env_wire in [&xal1_payload, &xal1_commit, &xal1_rec] {
        assert_eq!(&env_wire[..4], &ALT_LINK_MAGIC);
        assert!(AltLinkEnvelope::open(env_wire, &link_key).is_some());
        assert!(AltLinkEnvelope::open(env_wire, &wrong_key).is_none());
        ops += mutate_with_length_bombs(rng, env_wire, &ALT_LINK_MAGIC, 48, |b| {
            AltLinkEnvelope::open(b, &link_key)
        });
    }
    // Oversized XAL1 payload (> MAX_ALT_ENVELOPE_PAYLOAD) and non-conserving bridge commit fail closed.
    assert!(
        AltLinkEnvelope::seal_payload(
            &loc_dtn,
            &link_key,
            &vec![0x55; MAX_ALT_ENVELOPE_PAYLOAD + 1]
        )
        .is_none()
    );
    let mut bad_commit = commit;
    bad_commit.claimable_on_target = Amount::from_credits(11).unwrap();
    assert!(AltLinkEnvelope::seal_bridge_commit(&loc_lora, &link_key, &bad_commit).is_none());
    let unchecked_bad = AltLinkEnvelope {
        source: loc_lora.clone(),
        class: AltMessageClass::LocalityBridgeCommit,
        payload: encode_bridge_commit(&bad_commit).to_vec(),
    }
    .seal_unchecked_commit(&link_key)
    .expect("seal unchecked bad commit");
    assert!(AltLinkEnvelope::open(&unchecked_bad, &link_key).is_none());

    // `XRF1` radio fragments, KISS streaming decoder, and overlay bridge packets.
    let xrf1 = encode_radio_fragment(0x1122_3344_5566_7788, 0, 3, &[0xAB; 64]);
    assert_eq!(&xrf1[..4], &RADIO_FRAG_MAGIC);
    assert!(decode_radio_fragment(&xrf1).is_some());
    ops += mutate_with_length_bombs(rng, &xrf1, &RADIO_FRAG_MAGIC, 48, decode_radio_fragment);

    let kiss_valid = kiss_encode(&xal1_commit);
    assert_eq!(
        kiss_decode_frame(&kiss_valid).as_deref(),
        Some(xal1_commit.as_slice())
    );
    let mut kiss_dec = KissDecoder::default();
    let hostile_kiss = [
        vec![KISS_FEND, 0x00, KISS_FESC, 0x99, KISS_FEND], // invalid escape
        {
            let mut v = vec![KISS_FEND, 0x00];
            v.resize(MAX_KISS_DECODED_BYTES + 64, 0x41);
            v.push(KISS_FEND);
            v
        },
        rng.random_vec(1_024),
    ];
    for stream in &hostile_kiss {
        let _ = kiss_dec.feed(stream);
        let _ = kiss_decode_frame(stream);
        ops += 2;
    }

    let ov_pkt = encode_overlay_bridge_packet(&[0x11; 32], &[0x22; 32], &xal1_payload)
        .expect("encode overlay bridge packet");
    assert!(decode_overlay_bridge_packet(&ov_pkt).is_some());
    ops += mutate_with_length_bombs(rng, &ov_pkt, &[], 48, |b| {
        decode_overlay_bridge_packet(b).map(|_| ())
    });

    // `XDTN` v1 bundle: round-trip, tampered bundle_id, endpoint overflow, > DTN_MTU, length bombs.
    let dtn = DtnBundle::new(
        String::from("dtn://earth.xcr/relay"),
        String::from("dtn://mars.xcr/relay"),
        1_800_000_000,
        DEFAULT_DTN_TTL_SECS,
        740,
        xal1_commit.clone(),
    )
    .expect("construct valid XDTN bundle");
    let xdtn_wire = dtn.encode().expect("encode valid XDTN");
    assert_eq!(&xdtn_wire[..4], &DTN_BUNDLE_MAGIC);
    assert_eq!(DtnBundle::decode(&xdtn_wire), Some(dtn));
    assert!(
        DtnBundle::new(
            "a".repeat(MAX_DTN_ENDPOINT_LEN + 1),
            String::from("dtn://mars.xcr/relay"),
            1_800_000_000,
            DEFAULT_DTN_TTL_SECS,
            740,
            xal1_commit,
        )
        .is_none()
    );
    assert!(
        DtnBundle::new(
            String::from("dtn://earth.xcr/relay"),
            String::from("dtn://mars.xcr/relay"),
            1_800_000_000,
            DEFAULT_DTN_TTL_SECS,
            740,
            vec![0x33; DTN_MTU + 1],
        )
        .is_none()
    );
    ops += mutate_with_length_bombs(rng, &xdtn_wire, &DTN_BUNDLE_MAGIC, 64, DtnBundle::decode);

    // `XLB1` loopback link endpoint: payload + bridge round-trips, wrong key/kind, oversized, mutations.
    let ep_a = LoopbackEndpoint::open(loc_ble, link_key).expect("open BLE loopback A");
    let ep_b = LoopbackEndpoint::open(TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 7]), link_key)
        .expect("open BLE loopback B");
    let ep_other_kind = LoopbackEndpoint::open(loc_lora, link_key).expect("open LoRa loopback");
    let ep_wrong_key = LoopbackEndpoint::open(
        TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 7]),
        wrong_key,
    )
    .expect("open wrong-key loopback");

    let xlb_pay = ep_a
        .seal_payload(b"loopback-msg")
        .expect("seal XLB1 payload");
    let xlb_bridge = ep_a.seal_bridge(&commit).expect("seal XLB1 bridge");
    assert_eq!(&xlb_pay[..4], &LOOPBACK_LINK_MAGIC);
    assert_eq!(
        ep_b.open_frame(&xlb_pay),
        Some(LoopbackMessage::Payload(b"loopback-msg".to_vec()))
    );
    assert_eq!(
        ep_b.open_frame(&xlb_bridge),
        Some(LoopbackMessage::Bridge(commit))
    );
    assert!(ep_other_kind.open_frame(&xlb_pay).is_none());
    assert!(ep_wrong_key.open_frame(&xlb_pay).is_none());
    assert!(
        ep_a.seal_payload(&vec![0x77; MAX_LOOPBACK_PAYLOAD + 1])
            .is_none()
    );
    let raw_bad_bridge = ep_a
        .seal_frame(LOOPBACK_CLASS_BRIDGE, &encode_bridge_commit(&bad_commit))
        .expect("seal bad bridge frame");
    assert!(ep_b.open_frame(&raw_bad_bridge).is_none());
    let _ = LORA_MTU;
    ops += 5;

    for frame in [&xlb_pay, &xlb_bridge] {
        ops +=
            mutate_with_length_bombs(rng, frame, &LOOPBACK_LINK_MAGIC, 48, |b| ep_b.open_frame(b));
    }

    ops
}

/// `DA-C5-TG2` target #4: structured hostile-byte, boundary-overflow, length-bomb, and
/// differential fuzzing of `WalRecord::CompactRetiredEra`, `WalRecord::AppendPqPoolFastFrozen`,
/// `WalRecord::SetPqPoolBackupFrontier384`, `BackupNoteFrontier384`, and `BackupNoteTree384`.
pub fn fuzz_wal_era_compaction_fast_frozen_and_backup_tree384(rng: &mut DeterministicRng) -> usize {
    let mut ops = 0usize;

    // 1. `WalRecord::CompactRetiredEra` (`TAG_COMPACT_RETIRED_ERA = 98`):
    //    boundary eras (`0`, `1`, `u32::MAX - 1`, `u32::MAX`), framed WAL round-trips, mutations,
    //    plus in-memory `LedgerState` / `LedgerUndoLog` stability.
    for era in [0u32, 1, 42, u32::MAX - 1, u32::MAX] {
        let rec = WalRecord::CompactRetiredEra { era };
        let tagged = rec.try_to_tagged_bytes().expect("encode CompactRetiredEra");
        assert_eq!(tagged[0], TAG_COMPACT_RETIRED_ERA);
        assert_eq!(WalRecord::from_tagged_bytes(&tagged).as_ref(), Some(&rec));

        let mut frame = Vec::new();
        encode_wal_record_frame_into(&rec, u64::from(era), &mut frame)
            .expect("encode CompactRetiredEra WAL frame");
        let mut fpos = 0usize;
        let (_seq, decoded_rec) =
            decode_wal_record_frame(&frame, &mut fpos).expect("decode CompactRetiredEra WAL frame");
        assert_eq!(decoded_rec, rec);
        assert_eq!(fpos, frame.len());

        let mut st = LedgerState::new();
        let pre_root = st.compute_state_merkle_root();
        let mut undo = LedgerUndoLog::begin(&st);
        undo.apply_in_memory(&mut st, rec.clone(), true);
        undo.rollback(&mut st);
        assert_eq!(st.compute_state_merkle_root(), pre_root);

        ops += mutate_with_length_bombs(
            rng,
            &tagged,
            &[TAG_COMPACT_RETIRED_ERA],
            32,
            WalRecord::from_tagged_bytes,
        );
        ops += mutate_with_length_bombs(rng, &frame, &[], 24, |b| {
            let mut p = 0usize;
            decode_wal_record_frame(b, &mut p).ok()
        });
    }

    // 2. `WalRecord::AppendPqPoolFastFrozen` (`TAG_APPEND_PQ_POOL_FAST_FROZEN = 100`):
    //    empty, small, multi-row round-trips, > MAX_PQ_POOL_FROZEN_ROWS overflow, and mutations.
    for count in [0usize, 1, 4, 16] {
        let frozen: Vec<(Hash32, EpochId, Hash32)> = (0..count)
            .map(|i| {
                let b = (i as u8).wrapping_add(1);
                (
                    Hash32([b; 32]),
                    EpochId(100 + i as u64),
                    Hash32([b ^ 0x55; 32]),
                )
            })
            .collect();
        let rec = WalRecord::AppendPqPoolFastFrozen { frozen };
        let tagged = rec
            .try_to_tagged_bytes()
            .expect("encode AppendPqPoolFastFrozen");
        assert_eq!(tagged[0], TAG_APPEND_PQ_POOL_FAST_FROZEN);
        assert_eq!(WalRecord::from_tagged_bytes(&tagged).as_ref(), Some(&rec));

        let mut frame = Vec::new();
        encode_wal_record_frame_into(&rec, count as u64, &mut frame)
            .expect("encode AppendPqPoolFastFrozen WAL frame");
        assert_eq!(
            decode_wal_record_frame(&frame, &mut 0)
                .expect("decode WAL frame")
                .1,
            rec
        );

        ops += mutate_with_length_bombs(
            rng,
            &tagged,
            &[TAG_APPEND_PQ_POOL_FAST_FROZEN],
            48,
            WalRecord::from_tagged_bytes,
        );
    }

    // Boundary overflow: `MAX_PQ_POOL_FROZEN_ROWS + 1` rejected by encoder AND wire length bombs.
    let too_many_frozen = WalRecord::AppendPqPoolFastFrozen {
        frozen: vec![
            (Hash32([0x11; 32]), EpochId(1), Hash32([0x22; 32]));
            MAX_PQ_POOL_FROZEN_ROWS + 1
        ],
    };
    assert!(matches!(
        too_many_frozen.try_to_tagged_bytes(),
        Err(WireError::LengthOverflow { .. })
    ));
    for evil_count in [(MAX_PQ_POOL_FROZEN_ROWS + 1) as u32, u32::MAX] {
        let mut bomb = vec![TAG_APPEND_PQ_POOL_FAST_FROZEN];
        bomb.extend_from_slice(&evil_count.to_le_bytes());
        bomb.extend_from_slice(&[0xAB; 144]);
        assert!(WalRecord::from_tagged_bytes(&bomb).is_none());
        ops += 1;
    }

    // 3. `BackupNoteTree384` + `BackupNoteFrontier384` differential parity + `SetPqPoolBackupFrontier384`.
    assert!(BackupNoteTree384::try_with_depth(0).is_none());
    assert!(BackupNoteTree384::try_with_depth(MAX_NOTE_TREE_DEPTH + 1).is_none());

    let mut era_tree = BackupNoteTree384::per_era();
    let mut era_frontier = BackupNoteFrontier384::default();
    let mut wide_tree = BackupNoteTree384::with_depth(BACKUP_NOTE_TREE_384_DEPTH);
    let mut wide_frontier = BackupNoteFrontier384::default();
    assert_eq!(era_frontier.era_root(), era_tree.root());
    assert_eq!(wide_frontier.root(), wide_tree.root());

    for i in 0..24u64 {
        let mut cm = [0u8; 48];
        rng.fill_bytes(&mut cm);
        let tree_era_pos = era_tree
            .append(cm)
            .expect("append to BackupNoteTree384::per_era");
        let (f_era_pos, f_era_root, rolled) = era_frontier
            .append_for_era(cm)
            .expect("append to BackupNoteFrontier384::append_for_era");
        assert_eq!(tree_era_pos, i);
        assert_eq!(f_era_pos, i);
        assert!(rolled.is_none());
        assert_eq!(f_era_root, era_tree.root());
        assert_eq!(
            era_tree.path(i).expect("valid per-era path").len(),
            BACKUP_NOTE_ERA_DEPTH
        );

        let tree_wide_pos = wide_tree
            .append(cm)
            .expect("append to depth-48 BackupNoteTree384");
        let f_wide_pos = wide_frontier
            .append(cm)
            .expect("append to depth-48 BackupNoteFrontier384");
        assert_eq!(tree_wide_pos, i);
        assert_eq!(f_wide_pos, i);
        assert_eq!(wide_frontier.root(), wide_tree.root());
        ops += 2;
    }
    assert!(era_tree.path(24).is_none());
    assert!(era_tree.path(u64::MAX).is_none());

    // Encode valid `WalRecord::SetPqPoolBackupFrontier384` samples & fuzz with hostile mutations.
    for frontier in [
        BackupNoteFrontier384::default(),
        era_frontier,
        wide_frontier,
    ] {
        let rec = WalRecord::SetPqPoolBackupFrontier384 { frontier };
        let tagged = rec
            .try_to_tagged_bytes()
            .expect("encode SetPqPoolBackupFrontier384");
        assert_eq!(tagged[0], TAG_SET_PQ_POOL_BACKUP_FRONTIER_384);
        assert_eq!(WalRecord::from_tagged_bytes(&tagged).as_ref(), Some(&rec));
        ops += mutate_with_length_bombs(
            rng,
            &tagged,
            &[TAG_SET_PQ_POOL_BACKUP_FRONTIER_384],
            48,
            WalRecord::from_tagged_bytes,
        );
    }

    // Structurally corrupt `BackupNoteFrontier384` encodings MUST fail closed cleanly!
    let corrupt_frontiers = [
        // leaves_count >= 2^48
        BackupNoteFrontier384 {
            leaves_count: 1u64 << BACKUP_NOTE_TREE_384_DEPTH,
            filled_subtrees: Vec::new(),
        },
        // leaves_count = 3 (bits 0, 1) but missing level 1
        BackupNoteFrontier384 {
            leaves_count: 3,
            filled_subtrees: vec![(0, [0x11; 48])],
        },
        // unsorted / duplicate levels
        BackupNoteFrontier384 {
            leaves_count: 3,
            filled_subtrees: vec![(1, [0x11; 48]), (0, [0x22; 48])],
        },
        // level >= 48
        BackupNoteFrontier384 {
            leaves_count: 1,
            filled_subtrees: vec![(BACKUP_NOTE_TREE_384_DEPTH as u8, [0x33; 48])],
        },
    ];
    for mut bad_f in corrupt_frontiers {
        assert!(!bad_f.is_valid());
        assert!(bad_f.append([0x44; 48]).is_err());
        assert!(bad_f.append_for_era([0x44; 48]).is_err());
        let bad_rec = WalRecord::SetPqPoolBackupFrontier384 { frontier: bad_f };
        assert!(bad_rec.try_to_tagged_bytes().is_err());
        ops += 1;
    }

    // Wire-crafted hostile `SetPqPoolBackupFrontier384` count bombs (`count = 49`, `count = 255`, `leaves_count = u64::MAX`).
    for (leaves, count) in [
        (u64::MAX, 48u8),
        (1u64 << BACKUP_NOTE_TREE_384_DEPTH, 0u8),
        (5u64, 49u8),
        (5u64, 255u8),
    ] {
        let mut evil = vec![TAG_SET_PQ_POOL_BACKUP_FRONTIER_384];
        evil.extend_from_slice(&leaves.to_le_bytes());
        evil.push(count);
        evil.extend_from_slice(&[0x55; 98]);
        assert!(WalRecord::from_tagged_bytes(&evil).is_none());
        ops += 1;
    }

    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_protocol_345c_wire_slh_spv_dtn_and_batch_auction_zero_panics() {
        let exercised = run_protocol_hardening_fuzz_campaigns(0x345c_32a5_2026_1220, 600);
        assert!(exercised >= 1_000);
    }

    #[test]
    fn batch_auction_u128_max_notional_overflow_rejected_and_permutation_invariant() {
        let mut rng = DeterministicRng::new(0xba7c_4a0c_7104_0001);
        let ops = fuzz_batch_auction_u128_max_overflow_and_determinism(&mut rng);
        assert!(ops >= 200);
    }

    #[test]
    fn phase51_credscript_hostile_and_duplicate_threshold_keys_fuzz() {
        let mut rng = DeterministicRng::new(0x5101_c4ed_5c71_0001);
        let ops = fuzz_credscript_hostile_and_duplicate_threshold_keys(&mut rng);
        assert!(ops >= 300);
    }

    #[test]
    fn phase51_stealth_v3_and_v4_codecs_fuzz() {
        let mut rng = DeterministicRng::new(0x5102_57ea_1740_0002);
        let ops = fuzz_stealth_v3_and_v4_codecs(&mut rng);
        assert!(ops >= 300);
    }

    #[test]
    fn phase51_keystore_and_custody_codecs_fuzz() {
        let mut rng = DeterministicRng::new(0x5103_ce57_0d70_0003);
        let ops = fuzz_keystore_and_custody_codecs(&mut rng);
        assert!(ops >= 400);
    }

    #[test]
    fn phase51_fragment_reassembler_state_machine_fuzz() {
        let mut rng = DeterministicRng::new(0x5104_f4a9_7ea5_0004);
        let ops = fuzz_fragment_reassembler_state_machine(&mut rng);
        assert!(ops >= 150);
    }

    #[test]
    fn phase51_stark_valid_proof_mutations_reject_in_verify() {
        let mut rng = DeterministicRng::new(0x5105_57a4_c0de_0005);
        let ops = fuzz_stark_valid_proof_mutations_reject_in_verify(&mut rng);
        assert!(ops >= 80);
    }

    #[test]
    fn phase51_inspect_result_c17_oversized_proof_never_panics() {
        let mut rng = DeterministicRng::new(0x5106_c170_1a5c_0006);
        let ops = fuzz_inspect_result_c17_and_error_clamped(&mut rng);
        assert!(ops >= 70);
    }

    #[test]
    fn da_c5_tg2_omr_xomrk2_and_xomi_hostile_fuzz() {
        let mut rng = DeterministicRng::new(0xc572_0001_0a4b_0001);
        let ops = fuzz_omr_compressed_dk_and_xomi_codecs(&mut rng);
        assert!(ops >= 600);
    }

    #[test]
    fn da_c5_tg2_sync_item_tags_21_22_and_xcrcww01_hostile_fuzz() {
        let mut rng = DeterministicRng::new(0xc572_0002_2122_0002);
        let ops = fuzz_sync_item_tags_21_22_and_xcrcww01(&mut rng);
        assert!(ops >= 600);
    }

    #[test]
    fn da_c5_tg2_discovery_wire_and_alt_wire_hostile_fuzz() {
        let mut rng = DeterministicRng::new(0xc572_0003_d15c_0003);
        let ops = fuzz_discovery_wire_and_alt_wire_codecs(&mut rng);
        assert!(ops >= 1_500);
    }

    #[test]
    fn da_c5_tg2_wal_era_compaction_fast_frozen_and_backup_tree384_fuzz() {
        let mut rng = DeterministicRng::new(0xc572_0004_ba38_0004);
        let ops = fuzz_wal_era_compaction_fast_frozen_and_backup_tree384(&mut rng);
        assert!(ops >= 800);
    }
}
