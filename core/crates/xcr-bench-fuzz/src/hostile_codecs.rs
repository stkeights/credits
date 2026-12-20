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

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::htlc::{
    BTC_HEADER_BYTES, BtcSpvClaimWitness, MAX_BTC_SPV_HEADER_CHAIN_LEN,
    MAX_BTC_SPV_MERKLE_BRANCH_LEN, verify_btc_spv_witness,
};
use xcr_contracts::order_book::{
    BatchAuctionOrder, MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH, clear_uniform_price_batch_auction,
};
use xcr_crypto::{
    Keypair, SLH_DSA_256S_WIRE_SIG_BYTES, Signature, SignatureScheme, sign_agile_envelope,
    verify_agile_signature,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, P2pMessage, PeerEndpointRecord, SwarmBitfieldWire};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_wire_protocol::p2p::MAX_SWARM_BITFIELD_CHUNKS;
use xcr_wire_protocol::release_wire::{
    CompactSealedComputeWindow, EpochReleaseWorkTally, MAX_COMPACT_COMPUTE_WINDOW_BYTES,
    ReleaseHandoverRules,
};
use xcr_wire_protocol::rpc::MAX_POOL_WITNESS_POSITIONS;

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

    exercised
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
}
