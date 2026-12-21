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

//! Targeted hostile-input fuzzing & property tests for `xcr-protocol#345c32a5` wire, contract,
//! self-update, and suite-agile post-quantum signature codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Offline adversarial decoder & property fuzzing harness only; safe to extend
//!   locally without affecting Mainnet consensus, wire protocols, or stored custody files.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use xcr_codec::wire::WireError;
use xcr_consensus::NetworkProfile;
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::credscript::{
    CovenantEvalCtx, CredEvalContext, CredOp, CredScript, CredScriptError, CredScriptOutput,
    CredScriptTxContext, CredWitnessItem, analyze_script, decode_witness_stack,
    encode_witness_stack,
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
use xcr_crypto::zeroize::ZeroizingSeed;
use xcr_crypto::{
    Argon2Params, Keypair, PublicKey, SLH_DSA_256S_WIRE_SIG_BYTES, Signature, SignatureScheme,
    StealthClaim, StealthKeypair, StealthKeypairV4, StealthMetaAddress, StealthOutput,
    derive_stealth_output_with_memo_key, sign_agile_envelope, verify_agile_signature,
    verify_stealth_claim,
};
use xcr_p2p::{
    ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse, P2pMessage, PeerEndpointRecord,
    RadioReassembler, SwarmBitfieldWire, TransportLocator, WireFrame, Xq02Header,
    fragment_for_radio,
};
use xcr_ponc::ZkFoldBatchProof;
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_stark::Fp;
use xcr_stark_circuits::association_set_air::{CleanOriginWitness, clean_leaf};
use xcr_stark_circuits::holder_signal::{
    HolderChoice, HolderSignalProof, SpentKeyGaps, prove_holder_signal, verify_holder_signal,
};
use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note};
use xcr_stark_circuits::pool_air::SpendInput;
use xcr_stark_circuits::pool_tx::{PoolTx, build_pool_tx_in_era};
use xcr_stark_circuits::pq_reserves::{
    PqSolvencyProofV3, build_pq_customer_tree_v3, prove_solvency_v3, verify_solvency_v3,
};
use xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire;
use xcr_wire_protocol::p2p::MAX_SWARM_BITFIELD_CHUNKS;
use xcr_wire_protocol::release_wire::{
    CompactSealedComputeWindow, EpochReleaseWorkTally, MAX_COMPACT_COMPUTE_WINDOW_BYTES,
    ReleaseHandoverRules,
};
use xcr_wire_protocol::rpc::MAX_POOL_WITNESS_POSITIONS;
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

    exercised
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
    let dup_raw = dup_script.to_bytes();
    assert!(
        CredScript::from_bytes(&dup_raw).is_none(),
        "CredScript::from_bytes must reject CheckThreshold with duplicate pubkeys"
    );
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

        let w_raw = encode_witness_stack(witness);
        assert_eq!(decode_witness_stack(&w_raw).as_deref(), Some(witness));
        ops += mutate_and_fuzz_decoder(rng, &w_raw, |w_bytes| {
            let w = decode_witness_stack(w_bytes)?;
            let _ = script.evaluate(&w, &ctx);
            let _ = script.evaluate_with_covenant(&w, &ctx, &cov);
            Some(w)
        });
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
    let over_cap = vec![0u8; xcr_wire_protocol::MAX_FRAGMENTED_PACKET_BYTES + 1];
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
}
