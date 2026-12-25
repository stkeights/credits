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

#![forbid(unsafe_code)]
// Offline adversarial fuzzing, Byzantine simulation, and benchmarking harness (never deployed on
// Mainnet; zero runtime dependents). Fixture assertions intentionally panic on invariant failure.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage-3 **Adversarial Decoder Fuzzing**, **Byzantine `< 1/3` Attacker Simulations**,
//! and **Sharded Throughput Benchmarking** (`xcr-bench-fuzz`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Offline fuzzing, Byzantine simulation, and benchmarking harness; never
//!   deployed on Mainnet and safe to modify locally.
//!
//! Guarantees two critical production invariants across the workspace:
//! 1. **Total Parser & Verifier Panic Freedom:** Feeds thousands of pseudo-random, truncated,
//!    oversized, and bit-flipped byte payloads into every wire codec (`WireFrame`, `Xq02Header`,
//!    `NodeRpcRequest`, `NodeRpcResponse`, `P2pHandshakePacket`, `P2pMessage`), cryptographic
//!    decoder (`EdwardsPoint`, `Scalar`, `Signature`, `HandshakeInit`, `SessionCipher`), and ZK
//!    verifier (`BulletproofRange64`, `EpochStateHeader`, `StateInclusionProof`).
//! 2. **Byzantine Safety Under Active `f < N/3` Attack (`3f + 1 = 7, f = 2`):** Proves double-spend
//!    equivocation fails, split-brain BFT DAG proposals cannot commit two histories, Sybil PoNC
//!    floods gain zero weight, and a forged work spike cannot move the work rate by more than 1%.

use xcr_bulletproofs::{BulletproofRange64, PedersenCommitment};
use xcr_codec::lz77::{compress_lz77, decompress_lz77};
use xcr_consensus::btc_genesis::BitcoinGenesisChainProof;
use xcr_consensus::{
    BftDagEngine, ConsensusError, DagVertex, FastPathEngine, QuorumCommittee, QuorumMember,
    ShardConfig, ShardedFastPathCluster, VerifiableGenesisBeacon, WorkPerCreditEma,
    assign_validators_to_shards, decode_holder_signal_op, tx_signing_digest,
};
use xcr_crypto::{
    EdwardsPoint, HandshakeAuth, HandshakeInit, HandshakeResp, Keypair, PeerIdentity, Scalar,
    SessionCipher, Signature, SignatureScheme, domain_hash,
};
use xcr_p2p::{
    NodeRpcRequest, NodeRpcResponse, P2pHandshakePacket, P2pMessage, RadioReassembler, WireFrame,
    Xq02Header, fragment_for_radio,
};
use xcr_ponc::{ComputeShare, EpochShareDag, PoncVmConfig, WorkProof};
use xcr_primitives::{
    AccountState, Address, Amount, EpochId, Hash32, Transaction, TransactionKind,
};
use xcr_stark::{AggregatedProof, EpochCommitteeTransitionProof, ProofEnvelope, StarkProof};
use xcr_stark_circuits::association_set_proof::CleanSet;
use xcr_stark_circuits::holder_signal::HolderSignalProof;
use xcr_stark_circuits::pool_tx::PoolTx;
use xcr_stark_circuits::pq_reserves::PqSolvencyProofV3;
use xcr_state::disk_formats::{
    BRIDGE_NULLIFIER_STORE_MAGIC_V1, BRIDGE_NULLIFIER_STORE_MAGIC_V2, PAYMENT_GUARDS_MAGIC_V1,
    PAYMENT_GUARDS_MAGIC_V2, decode_bridge_nullifiers_strict, decode_epoch_state_envelope,
    decode_payment_guards_journal_strict, decode_seal_snapshot_envelope, decode_wal_record_frame,
    encode_wal_parity_sidecar, parse_wal_parity_header, verify_and_heal_wal_bytes,
};
use xcr_state::wal_engine::WalEngine;
use xcr_state::{EpochStateHeader, StateInclusionProof, WalRecord};
use xcr_wire_protocol::rpc_node_update::SeedNodeReleaseChunkWire;
use xcr_wire_protocol::transport_frame::{
    fragment_packet_authenticated, parse_fragment, verify_authenticated_fragment,
};

/// Deterministic SplitMix64 PRNG for reproducible adversarial fuzzing without external crates.
#[derive(Clone, Debug)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    pub fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = (self.next_u64() as usize) % (max_len + 1);
        let mut v = vec![0u8; len];
        self.fill_bytes(&mut v);
        v
    }
}

/// Fuzzes every wire, compression, storage, transport-fragment, crypto, Bulletproof, and STARK
/// deserializer/verifier across `iterations` random, boundary-length (up to `65,536` bytes), and
/// structured-mutation payloads (`17 H-08`). Any panic or out-of-bounds slice access fails immediately.
pub fn run_all_decoder_fuzz_campaigns(seed: u64, iterations: usize) -> usize {
    let mut rng = DeterministicRng::new(seed);
    let mut cipher = SessionCipher::new(Hash32::from_bytes([0x42; 32]), [1; 32], [2; 32]);
    let sample_commit = PedersenCommitment::commit(Amount::from_bits(500), Scalar::from_u64(9));
    let mut exercised = 0usize;
    let frag_key = [0x5Au8; 32];

    for i in 0..iterations {
        // Test boundary sizes (0, 1, 32, 129, 188, 672, Handshake sizes, 4 KiB, 16 KiB, 65_536 B)
        // + arbitrary lengths so large PQ/hybrid RPC, P2P, WAL, and STARK decoders are exercised:
        let payload = match i % 16 {
            0 => Vec::new(),
            1 => vec![0xff],
            2 => rng.random_vec(32),
            3 => {
                let mut exact = vec![0u8; 129];
                rng.fill_bytes(&mut exact);
                exact
            }
            4 => {
                let mut exact = vec![0u8; 188];
                rng.fill_bytes(&mut exact);
                exact
            }
            5 => {
                let mut exact = vec![0u8; 672];
                rng.fill_bytes(&mut exact);
                exact
            }
            6..=8 => {
                let len = [
                    HandshakeInit::WIRE_LEN,
                    HandshakeResp::WIRE_LEN,
                    HandshakeAuth::WIRE_LEN,
                ][i % 16 - 6];
                let mut exact = vec![0u8; len];
                rng.fill_bytes(&mut exact);
                exact[0] = xcr_crypto::HANDSHAKE_VERSION;
                exact
            }
            9 => rng.random_vec(4_096),
            10 => rng.random_vec(16_384),
            11 => {
                // Full 65,536-byte PQ/STARK/WAL ceiling sample (periodically to keep debug speed fast).
                if i % 64 == 11 {
                    let mut exact = vec![0u8; 65_536];
                    rng.fill_bytes(&mut exact);
                    exact
                } else {
                    rng.random_vec(8_192)
                }
            }
            _ => rng.random_vec(2_048),
        };

        let _ = WireFrame::decode(&payload);
        let _ = Xq02Header::decode(&payload);
        let _ = parse_fragment(&payload);
        let _ = verify_authenticated_fragment(&payload, &frag_key);
        let _ = NodeRpcRequest::decode(&payload);
        let _ = NodeRpcResponse::decode(&payload);
        let _ = P2pHandshakePacket::decode(&payload);
        let _ = P2pMessage::decode(&payload);
        let _ = HandshakeInit::from_bytes(&payload);
        let _ = HandshakeResp::from_bytes(&payload);
        let _ = HandshakeAuth::from_bytes(&payload);
        for tag in 1u8..=8 {
            let mut tagged = Vec::with_capacity(1 + payload.len());
            tagged.push(tag);
            tagged.extend_from_slice(&payload);
            let _ = P2pHandshakePacket::decode(&tagged);
        }
        let _ = Signature::from_bytes(&payload);
        let _ = cipher.open(&payload);
        let _ = EpochStateHeader::from_bytes(&payload);
        let _ = StateInclusionProof::from_bytes(&payload);
        let _ = decode_holder_signal_op(&payload);
        let _ = WalRecord::from_tagged_bytes(&payload);

        // LZ77 bounded decompression (never panics or exceeds cap).
        let lz_cap = 4_096usize;
        if let Ok(decompressed) = decompress_lz77(&payload, lz_cap) {
            assert!(decompressed.len() <= lz_cap);
        }

        // Bitcoin genesis header-chain proof decoder.
        let _ = BitcoinGenesisChainProof::from_bytes(&payload);

        // WAL engine + disk format decoders (`XCRPGRD2`, `XBN2`, RAID-6 parity, envelopes).
        let _ = decode_wal_record_frame(&payload, &mut 0);
        let _ = decode_payment_guards_journal_strict(&payload);
        let _ = decode_bridge_nullifiers_strict(&payload);
        let _ = parse_wal_parity_header(&payload);
        let _ = decode_seal_snapshot_envelope(&payload);
        let _ = decode_epoch_state_envelope(&payload);
        if i % 8 == 0 {
            let _ = WalEngine::from_replayed_wal_bytes(&payload, None);
        }

        // STARK envelopes, recursive/committee proofs, and circuit codecs.
        let _ = ProofEnvelope::decode(&payload);
        let _ = StarkProof::from_bytes(&payload);
        let _ = AggregatedProof::from_bytes(&payload);
        let _ = EpochCommitteeTransitionProof::from_bytes(&payload);
        let _ = PoolTx::from_bytes(&payload);
        let _ = CleanSet::from_bytes(&payload);
        let _ = HolderSignalProof::from_bytes(&payload);
        let _ = PqSolvencyProofV3::from_bytes(&payload);

        if let Some(bp) = BulletproofRange64::from_bytes(&payload, 64) {
            assert!(!bp.verify(&sample_commit, 64));
        }
        if payload.len() == 32 {
            let arr: [u8; 32] = payload.as_slice().try_into().unwrap();
            let _ = EdwardsPoint::from_bytes(&arr);
            let _ = Scalar::from_canonical_bytes(&arr);
        }
        exercised += 1;
    }

    // Structured differential & mutation fuzz campaigns (`17 H-08`, Phase 5.1).
    fuzz_structured_wire_and_crypto_mutations(&mut rng, &frag_key);
    fuzz_lz77_decompression_bombs(&mut rng);
    fuzz_bulletproof_deterministic_mutations();
    fuzz_wal_and_raid6_ecc_mutations(&mut rng);
    fuzz_btc_genesis_and_stark_headers(&mut rng);
    let _ = hostile_codecs::run_phase51_offline_fuzz_campaigns(&mut rng);
    let _ = hostile_codecs::run_da_c5_tg2_hostile_codec_fuzz_campaigns(&mut rng);

    exercised
}

fn mutate_codec<T>(rng: &mut DeterministicRng, valid: &[u8], decode: impl Fn(&[u8]) -> Option<T>) {
    // Prefix truncations across boundary offsets.
    for cut in [
        0usize,
        1,
        4,
        8,
        16,
        32,
        64,
        valid.len() / 2,
        valid.len().saturating_sub(1),
    ] {
        if cut < valid.len() {
            let _ = decode(&valid[..cut]);
        }
    }
    // Trailing garbage byte.
    let mut with_tail = valid.to_vec();
    with_tail.push(0xAA);
    let _ = decode(&with_tail);

    // Deterministic single-byte bit-flips across payload regions.
    if !valid.is_empty() {
        for _ in 0..32 {
            let mut mutated = valid.to_vec();
            let pos = (rng.next_u64() as usize) % mutated.len();
            mutated[pos] ^= 1u8 << ((rng.next_u64() as u8) & 7);
            let _ = decode(&mutated);
        }
    }
}

/// Structured mutation fuzzing of full-size PQ/hybrid `NodeRpcRequest`, `NodeRpcResponse`,
/// `P2pMessage`, `WireFrame`, `XQF2`/`XQF3` fragments, and `RadioReassembler`.
fn fuzz_structured_wire_and_crypto_mutations(rng: &mut DeterministicRng, frag_key: &[u8; 32]) {
    let peer = PeerIdentity::from_seed([0x33; 32]);
    let mut hybrid_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let chain = xcr_consensus::NetworkProfile::LocalDevnet.chain_domain();

    // 1. WireFrame single-bit authentication integrity across every bit.
    let valid_req = NodeRpcRequest::GetLightAccountProof {
        address: peer.address(),
    };
    let valid_wire = WireFrame {
        channel: xcr_p2p::ChannelTag::ClientRpcRequest,
        payload: valid_req.encode(),
    }
    .encode();
    for bit_idx in 0..(valid_wire.len() * 8) {
        let mut corrupted = valid_wire.clone();
        corrupted[bit_idx / 8] ^= 1u8 << (bit_idx % 8);
        assert!(
            WireFrame::decode(&corrupted).is_none(),
            "single-bit corruption at bit {bit_idx} must fail XCR1 SHA-256 tag"
        );
    }

    // 2. Full-size PQ/hybrid NodeRpcRequest variants (FastTransfer, PqPoolTransact,
    //    SeedNodeReleaseChunk, SubmitHolderSignal, AcceptSwapOffer, CancelSwapOffer).
    let ft_kind = TransactionKind::FastTransfer {
        from: hybrid_kp.address(),
        to_stealth: Address::from_bytes([0x99; 32]),
        stealth_view_tag: 0x2A,
        amount: Amount::from_credits(5).unwrap(),
        fee: Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: Hash32::from_bytes([0x44; 32]),
        innocence_nullifier: None,
    };
    let ft_id = tx_signing_digest(&chain, &ft_kind);
    let ft_sig = hybrid_kp.sign(ft_id.as_bytes()).to_bytes();
    let rpc_samples: Vec<NodeRpcRequest> = vec![
        NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction::new(ft_id, ft_kind, ft_sig),
            value_commitment: [0x22; 32],
            bulletproof_672: vec![0x33; 672],
        },
        NodeRpcRequest::PqPoolTransact {
            tx_bytes: vec![0x55; 4_096],
        },
        NodeRpcRequest::SeedNodeReleaseChunk(SeedNodeReleaseChunkWire {
            manifest_text: String::from("format=XCR_NODE_RELEASE_V1\n"),
            target: String::from("linux-x86_64"),
            chunk_index: 0,
            total_chunks: 4,
            chunk_bytes: vec![0xA5; 16_384],
            merkle_proof: vec![Hash32([0x11; 32]); 4],
        }),
        NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: vec![0x77; 2_048],
        },
        NodeRpcRequest::AcceptSwapOffer {
            offer_id: Hash32::from_bytes([0x12; 32]),
            taker: hybrid_kp.address(),
            taker_pubkey: hybrid_kp.public_key(),
            fee: Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
            signature_bytes: vec![0x88; 3_400],
        },
        NodeRpcRequest::CancelSwapOffer {
            offer_id: Hash32::from_bytes([0x12; 32]),
            maker: hybrid_kp.address(),
            maker_pubkey: hybrid_kp.public_key(),
            fee: Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
            signature_bytes: vec![0x88; 3_400],
        },
    ];
    for req in &rpc_samples {
        let raw = req.encode();
        assert_eq!(NodeRpcRequest::decode(&raw).as_ref(), Some(req));
        mutate_codec(rng, &raw, NodeRpcRequest::decode);
    }

    // 3. NodeRpcResponse structured mutations (FeeMarketInfo, HolderTally, ContractReceipt).
    let resp_samples: Vec<NodeRpcResponse> = vec![
        NodeRpcResponse::FeeMarketInfo {
            epoch: EpochId(42),
            elastic_active: true,
            fast_pay_min_fee_bits: xcr_primitives::MIN_BASE_FEE_BITS,
            contract_min_fee_bits: xcr_primitives::MIN_BASE_FEE_BITS * 2,
            pool_min_fee_bits: xcr_primitives::MIN_BASE_FEE_BITS * 3,
        },
        NodeRpcResponse::HolderTally {
            found: true,
            proposal_id: Hash32::from_bytes([0xAB; 32]),
            version: 2,
            yes_weight: 10_000_000_000_000,
            no_weight: 1_000_000_000_000,
            pool_value_at_snapshot: 50_000_000_000_000,
            transparent_yes_weight: 5_000_000_000_000,
            transparent_no_weight: 0,
            snapshot_transparent_supply: Some(100_000_000_000_000),
            signal_count: 17,
            refuses: false,
        },
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: Hash32::from_bytes([0xCD; 32]),
            amount: Amount::from_credits(10).unwrap(),
            new_state_root: Hash32::from_bytes([0xEF; 32]),
            message: String::from("ok"),
        },
    ];
    for resp in &resp_samples {
        let raw = resp.encode();
        assert_eq!(NodeRpcResponse::decode(&raw).as_ref(), Some(resp));
        mutate_codec(rng, &raw, NodeRpcResponse::decode);
    }

    // 4. P2pMessage structured mutations (GossipStealthOutputV3, GossipHolderSignal).
    let p2p_samples: Vec<P2pMessage> = vec![
        P2pMessage::GossipStealthOutputV3 {
            one_time_address: Address::from_bytes([0x31; 32]),
            kem_ciphertext: vec![0x42; xcr_crypto::ML_KEM_768.ciphertext_bytes],
            ephemeral_x25519: [0x53; 32],
            view_tag: 0x64,
            memo_encrypted: vec![0x75; 64],
            janus_tag: [0x86; 16],
            out_ciphertext: vec![0x97; 64],
            epoch: EpochId(9),
        },
        P2pMessage::GossipHolderSignal {
            signal_bytes: vec![0xAA; 2_048],
        },
    ];
    for msg in &p2p_samples {
        let raw = msg.encode();
        assert_eq!(P2pMessage::decode(&raw).as_ref(), Some(msg));
        mutate_codec(rng, &raw, P2pMessage::decode);
    }

    // 5. Authenticated XQF2/XQF3 fragment parsing & RadioReassembler hostile fragments.
    let big_packet = vec![0x5Eu8; 12_000];
    let frags = fragment_packet_authenticated(0x0102_0304_0506_0708, frag_key, &big_packet)
        .expect("authenticated fragmentation succeeds");
    assert!(frags.len() > 1);
    for frag in &frags {
        assert!(verify_authenticated_fragment(frag, frag_key));
        assert!(parse_fragment(frag).is_some());
        let mut flipped = frag.clone();
        if let Some(last) = flipped.last_mut() {
            *last ^= 0x01;
        }
        assert!(
            !verify_authenticated_fragment(&flipped, frag_key),
            "tampered XQF3 fragment must fail MAC verification"
        );
        mutate_codec(rng, frag, |b| parse_fragment(b).map(|_| ()));
    }
    let radio_src = xcr_p2p::TransportLocator::OverlayPubkeyRoute([0x11; 32]);
    let radio_frags = fragment_for_radio(&radio_src, frag_key, 200, 7, &big_packet[..1_024])
        .expect("radio fragmentation succeeds");
    let mut reasm = RadioReassembler::default();
    let now = std::time::Instant::now();
    for rf in &radio_frags {
        let mut bad = rf.clone();
        if let Some(last) = bad.last_mut() {
            *last ^= 0xFF;
        }
        assert!(
            reasm
                .absorb_authenticated(&bad, frag_key, &radio_src, now)
                .is_none(),
            "tampered radio fragment must fail MAC gate"
        );
    }
    let mut completed = None;
    for rf in radio_frags.iter().rev() {
        if let Some((_src, pkt)) = reasm.absorb_authenticated(rf, frag_key, &radio_src, now) {
            completed = Some(pkt);
        }
    }
    assert_eq!(completed.as_deref(), Some(&big_packet[..1_024]));
}

/// Deterministic LZ77 decompression-bomb and malformed-stream resistance campaign (`17 H-08`).
fn fuzz_lz77_decompression_bombs(rng: &mut DeterministicRng) {
    // 1. Extreme-ratio decompression bomb (65,536 repeated bytes -> >16x expansion) MUST be
    //    rejected by BOTH `max_uncompressed_len` AND the `16x` expansion-ratio cap!
    let bomb_plain = vec![0x41u8; 65_536];
    let bomb_compressed = compress_lz77(&bomb_plain);
    assert!(
        bomb_compressed.len() < 4_096,
        "repeated 64 KiB buffer should compress tightly"
    );
    assert!(
        decompress_lz77(&bomb_compressed, 1_024).is_err(),
        "LZ77 decompression bomb exceeding max_uncompressed_len must fail closed"
    );
    assert!(
        decompress_lz77(&bomb_compressed, 65_536).is_err(),
        "LZ77 >16x expansion bomb must fail closed with ExpansionRatioExceeded"
    );

    // 2. Normal-ratio payload round-trips at exact cap and fails closed at cap - 1.
    let mut normal_plain = Vec::with_capacity(4_096);
    for idx in 0..4_096usize {
        normal_plain.push(((idx.wrapping_mul(37)) ^ (idx >> 3)) as u8);
    }
    let normal_compressed = compress_lz77(&normal_plain);
    assert!(decompress_lz77(&normal_compressed, 4_095).is_err());
    assert_eq!(
        decompress_lz77(&normal_compressed, 4_096).unwrap(),
        normal_plain
    );

    // 2. Hostile crafted streams with maximal match lengths & invalid backward offsets.
    for _ in 0..256 {
        let mut hostile = rng.random_vec(512);
        if hostile.len() >= 4 {
            // Bias toward back-reference opcodes / extreme length headers.
            hostile[0] = 0xFF;
            hostile[1] = 0xFF;
        }
        if let Ok(out) = decompress_lz77(&hostile, 2_048) {
            assert!(out.len() <= 2_048);
        }
    }
}

/// 100% deterministic `BulletproofRange64` decode + verify mutation coverage (`17 H-08`).
fn fuzz_bulletproof_deterministic_mutations() {
    let gamma = Scalar::from_u64(42_424_242);
    let amount = Amount::from_bits(123_456_789_012);
    let (commit, proof) =
        BulletproofRange64::prove(amount, gamma, 64, &[0x9Cu8; 32]).expect("prove valid 64-bit BP");
    let raw = proof.to_bytes();
    assert_eq!(raw.len(), 672);

    // Valid proof round-trips and verifies.
    let decoded = BulletproofRange64::from_bytes(&raw, 64).expect("decode valid 672B BP");
    assert!(decoded.verify(&commit, 64));

    // Every single byte flip across the entire 672-byte proof MUST either fail decode or fail verify!
    let mut verified_after_flip = 0usize;
    for byte_idx in 0..raw.len() {
        let mut mutated = raw.clone();
        mutated[byte_idx] ^= 0x01;
        if let Some(bp) = BulletproofRange64::from_bytes(&mutated, 64)
            && bp.verify(&commit, 64)
        {
            verified_after_flip += 1;
        }
    }
    assert_eq!(
        verified_after_flip, 0,
        "every single-byte mutation of a valid 672B Bulletproof must be rejected"
    );

    // Truncations & trailing bytes must be rejected.
    for cut in [0usize, 1, 31, 32, 336, 671] {
        assert!(BulletproofRange64::from_bytes(&raw[..cut], 64).is_none());
    }
    let mut extended = raw;
    extended.push(0x00);
    assert!(BulletproofRange64::from_bytes(&extended, 64).is_none());
}

/// Fuzzes `WalEngine::from_replayed_wal_bytes`, RAID-6 `XCRSCRB2` parity healing, `XCRPGRD2`, and `XBN2`.
fn fuzz_wal_and_raid6_ecc_mutations(rng: &mut DeterministicRng) {
    let mut valid_wal = Vec::from(&xcr_state::wal_record::WAL_MAGIC[..]);
    valid_wal.extend_from_slice(&[0x00; 8_192]);
    let parity = encode_wal_parity_sidecar(&valid_wal);
    assert!(parse_wal_parity_header(&parity).is_ok());

    // Corrupting 1 or 2 4 KiB sectors heals deterministically via RAID-6 P/Q parity;
    // corrupting parity header/MAC fails closed cleanly without panicking.
    let mut damaged = valid_wal.clone();
    damaged[128] ^= 0x5A;
    damaged[4_200] ^= 0xA5;
    let healed = verify_and_heal_wal_bytes(&mut damaged, &parity).expect("2-sector RAID-6 heal");
    assert_eq!(healed, 2);
    assert_eq!(damaged, valid_wal);

    // Mutate parity bytes and feed into parser + healer + WalEngine replay.
    for _ in 0..48 {
        let mut bad_parity = parity.clone();
        let pos = (rng.next_u64() as usize) % bad_parity.len();
        bad_parity[pos] ^= 1u8 << ((rng.next_u64() as u8) & 7);
        let _ = parse_wal_parity_header(&bad_parity);
        let mut scratch = valid_wal.clone();
        let _ = verify_and_heal_wal_bytes(&mut scratch, &bad_parity);
        let _ = WalEngine::from_replayed_wal_bytes(&scratch, Some(&bad_parity));
    }

    // Magic-prefixed hostile payloads for `XCRPGRD2` and `XBN2` so decoders exercise past magic check!
    for magic in [
        PAYMENT_GUARDS_MAGIC_V2.as_slice(),
        PAYMENT_GUARDS_MAGIC_V1.as_slice(),
    ] {
        for _ in 0..64 {
            let mut buf = magic.to_vec();
            buf.extend_from_slice(&rng.random_vec(512));
            let _ = decode_payment_guards_journal_strict(&buf);
        }
    }
    for magic in [
        BRIDGE_NULLIFIER_STORE_MAGIC_V2.as_slice(),
        BRIDGE_NULLIFIER_STORE_MAGIC_V1.as_slice(),
    ] {
        for _ in 0..64 {
            let mut buf = magic.to_vec();
            buf.extend_from_slice(&rng.random_vec(512));
            let _ = decode_bridge_nullifiers_strict(&buf);
        }
    }
}

/// Structured mutation fuzzing of `BitcoinGenesisChainProof` and STARK / circuit proof envelopes.
fn fuzz_btc_genesis_and_stark_headers(rng: &mut DeterministicRng) {
    let valid_btc = VerifiableGenesisBeacon::devnet_rehearsal_genesis_proof().to_bytes();
    assert!(BitcoinGenesisChainProof::from_bytes(&valid_btc).is_some());
    mutate_codec(rng, &valid_btc, BitcoinGenesisChainProof::from_bytes);

    // Craft ProofEnvelope headers for every suite ID (0x01..=0x05 + invalid 0xFF) with mutated bodies.
    for suite_id in [0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0xFF] {
        for len in [0usize, 1, 32, 256, 4_096, 32_768] {
            let mut payload = vec![0u8; len];
            rng.fill_bytes(&mut payload);
            let env = ProofEnvelope::new(suite_id, payload);
            let raw = env.encode();
            assert_eq!(ProofEnvelope::decode(&raw), Some(env));
            mutate_codec(rng, &raw, ProofEnvelope::decode);
        }
    }

    // Oversized length-prefix DoS resistance for STARK / PoolTx / CleanSet / HolderSignal / SolvencyV3.
    let bomb_hdr = vec![0xFFu8; 256];
    assert!(ProofEnvelope::decode(&bomb_hdr).is_none());
    assert!(StarkProof::from_bytes(&bomb_hdr).is_none());
    assert!(AggregatedProof::from_bytes(&bomb_hdr).is_none());
    assert!(EpochCommitteeTransitionProof::from_bytes(&bomb_hdr).is_none());
    assert!(PoolTx::from_bytes(&bomb_hdr).is_none());
    assert!(CleanSet::from_bytes(&bomb_hdr).is_none());
    assert!(HolderSignalProof::from_bytes(&bomb_hdr).is_none());
    assert!(PqSolvencyProofV3::from_bytes(&bomb_hdr).is_none());
}

/// Report summarizing a `3f + 1 = 7` (`f = 2` Byzantine) adversarial network simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByzantineAuditReport {
    pub double_spend_blocked: bool,
    pub minority_collusion_blocked: bool,
    pub split_brain_dag_blocked: bool,
    pub sybil_share_flood_blocked: bool,
    pub rate_spike_clamped: bool,
}

/// Simulates a 7-validator network (`700` total weight, quorum threshold `467`) where `2` Byzantine
/// validators (`200` weight = `28.5%`) actively collude to attack every protocol layer.
pub fn run_byzantine_adversary_simulation() -> ByzantineAuditReport {
    let mut vals: Vec<Keypair> = (1u8..=7)
        .map(|s| Keypair::from_seed(SignatureScheme::Ed25519, [s; 32]))
        .collect();
    let members: Vec<QuorumMember> = vals
        .iter()
        .map(|kp| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 165,
        })
        .collect();
    let committee = QuorumCommittee::new(EpochId(1), members);
    assert_eq!(committee.total_weight(), 700);
    assert_eq!(committee.quorum_threshold(), 467);

    let chain = xcr_consensus::NetworkProfile::LocalDevnet.chain_domain();

    // 1. Minority Collusion Attack: 2 Byzantine validators (`200 < 467`) try to finalize alone:
    let mut engine = FastPathEngine::new(committee.clone(), chain);
    let mut mallory = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x99; 32]);
    let mallory_addr = engine.register_account(
        mallory.public_key(),
        AccountState::new(
            Amount::from_credits(20).unwrap(),
            Amount::from_credits(25).unwrap(),
        ),
    );

    let tx_a_kind = TransactionKind::FastTransfer {
        from: mallory_addr,
        to_stealth: Address::from_bytes([0xa1; 32]),
        stealth_view_tag: 1,
        amount: Amount::from_credits(15).unwrap(),
        fee: engine.fee_controller.base_fee(),
        nonce: 0,
        commitment: Hash32::from_bytes([0x11; 32]),
        innocence_nullifier: None,
    };
    let tx_a_id = tx_signing_digest(&chain, &tx_a_kind);
    let tx_a_sig = mallory.sign(tx_a_id.as_bytes()).to_bytes();
    let tx_a = Transaction::new(tx_a_id, tx_a_kind, tx_a_sig);

    let mut only_byzantine: Vec<(Address, Keypair)> = vals[5..7]
        .iter()
        .map(|k| (k.address(), k.try_clone().expect("stateless Ed25519 key")))
        .collect();
    let minority_collusion_blocked = matches!(
        engine.execute_1rtt_transfer(&tx_a, &mut only_byzantine, 1),
        Err(ConsensusError::InsufficientQuorumWeight { .. })
    );

    // 2. Honest quorum (`5` honest validators = `500 >= 467`) settles `tx_a`, then Mallory + 2 Byzantine
    //    validators attempt an equivocating double-spend `tx_b` at the same `nonce = 0`:
    let mut honest_signers: Vec<(Address, Keypair)> = vals[0..5]
        .iter()
        .map(|k| (k.address(), k.try_clone().expect("stateless Ed25519 key")))
        .collect();
    assert!(
        engine
            .execute_1rtt_transfer(&tx_a, &mut honest_signers, 1)
            .is_ok()
    );

    let tx_b_kind = TransactionKind::FastTransfer {
        from: mallory_addr,
        to_stealth: Address::from_bytes([0xb2; 32]),
        stealth_view_tag: 2,
        amount: Amount::from_credits(15).unwrap(),
        fee: engine.fee_controller.base_fee(),
        nonce: 0,
        commitment: Hash32::from_bytes([0x22; 32]),
        innocence_nullifier: None,
    };
    let tx_b_id = tx_signing_digest(&chain, &tx_b_kind);
    let tx_b_sig = mallory.sign(tx_b_id.as_bytes()).to_bytes();
    let tx_b = Transaction::new(tx_b_id, tx_b_kind, tx_b_sig);
    let mut all_signers: Vec<(Address, Keypair)> = vals
        .iter()
        .map(|k| (k.address(), k.try_clone().expect("stateless Ed25519 key")))
        .collect();
    let double_spend_blocked = matches!(
        engine.execute_1rtt_transfer(&tx_b, &mut all_signers, 1),
        Err(ConsensusError::EquivocationDetected { .. })
    );

    // 3. Split-Brain BFT DAG Attack: Byzantine validator proposes a conflicting round-0 anchor backed
    //    only by the 2 Byzantine nodes (`200 < 467`) while honest quorum backs canonical `anchor_honest`:
    let dag_epoch = committee.epoch;
    let mut dag = BftDagEngine::new(committee.clone(), chain);
    let mut r0_honest_ids = Vec::new();
    let mut anchor_honest = None;
    for (idx, v) in vals[0..5].iter_mut().enumerate() {
        let txs = if idx == 0 { vec![tx_a_id] } else { vec![] };
        let vtx = DagVertex::sign(chain, dag_epoch, 0, v, vec![], txs).unwrap();
        r0_honest_ids.push(vtx.id);
        if idx == 0 {
            anchor_honest = Some(vtx.clone());
        }
        assert!(dag.insert_vertex(vtx));
    }
    let anchor_honest = anchor_honest.expect("honest round-0 anchor");

    let mut r0_evil_ids = Vec::new();
    let mut anchor_evil = None;
    for (idx, v) in vals[5..7].iter_mut().enumerate() {
        let txs = if idx == 0 { vec![tx_b_id] } else { vec![] };
        let vtx = DagVertex::sign(chain, dag_epoch, 0, v, vec![], txs).unwrap();
        r0_evil_ids.push(vtx.id);
        if idx == 0 {
            anchor_evil = Some(vtx.clone());
        }
        assert!(dag.insert_vertex(vtx));
    }
    let anchor_evil = anchor_evil.expect("evil round-0 anchor");

    let mut r1_honest_ids = Vec::new();
    for v in &mut vals[0..5] {
        let vtx = DagVertex::sign(chain, dag_epoch, 1, v, r0_honest_ids.clone(), vec![]).unwrap();
        r1_honest_ids.push(vtx.id);
        assert!(dag.insert_vertex(vtx));
    }
    for v in &mut vals[0..5] {
        let vtx = DagVertex::sign(chain, dag_epoch, 2, v, r1_honest_ids.clone(), vec![]).unwrap();
        assert!(dag.insert_vertex(vtx));
    }

    // Evil fork only gets the 2 Byzantine validators (`weight = 200 < 467`):
    let mut r1_evil_ids = Vec::new();
    for v in &mut vals[5..7] {
        let vtx = DagVertex::sign(chain, dag_epoch, 1, v, r0_evil_ids.clone(), vec![]).unwrap();
        r1_evil_ids.push(vtx.id);
        let _ = dag.insert_vertex(vtx);
    }
    for v in &mut vals[5..7] {
        let vtx = DagVertex::sign(chain, dag_epoch, 2, v, r1_evil_ids.clone(), vec![]).unwrap();
        let _ = dag.insert_vertex(vtx);
    }
    let split_brain_dag_blocked =
        dag.is_committed_3round(&anchor_honest.id) && !dag.is_committed_3round(&anchor_evil.id);

    // 4. Sybil Forged PoNC Share Flood: 50 forged shares with fake digests/unknown parents -> 0 accepted!
    let seed = domain_hash("BYZ.SEED", &[b"epoch-0"]);
    let mut share_dag = EpochShareDag::new(EpochId(0), seed, 4, PoncVmConfig::devnet_profile());
    let mut forged_accepted = 0usize;
    for fake_nonce in 0..50u64 {
        let forged = ComputeShare {
            id: Hash32::from_bytes([fake_nonce as u8; 32]),
            epoch: EpochId(0),
            author: vals[5].address(),
            parents: vec![],
            work: WorkProof::CpuVm {
                nonce: fake_nonce,
                digest: Hash32::ZERO, // Forged all-zero hash not matching `execute_ponc_vm`!
            },
            verified_weight: 999_999,
            signal_bits: 0,
            reward: None,
            vrf_anchor: [0u8; 32],
            shard_id: 0,
            extra_nonce: 0,
            release_digest: None,
        };
        if share_dag.submit_share(forged).is_ok() {
            forged_accepted += 1;
        }
    }
    let sybil_share_flood_blocked = forged_accepted == 0;

    // 5. A forged mountain of work cannot move the sealed rate by more than 1% in one epoch.
    let mut rate = WorkPerCreditEma::new(1_000_000);
    let spiked = rate.observe_epoch(u128::MAX / 4, Amount::from_bits(1));
    let rate_spike_clamped = spiked > 1_000_000 && spiked <= 1_010_000;

    let _ = ShardConfig::new(0);
    let _ = ShardedFastPathCluster::new;
    let _ = assign_validators_to_shards;

    ByzantineAuditReport {
        double_spend_blocked,
        minority_collusion_blocked,
        split_brain_dag_blocked,
        sybil_share_flood_blocked,
        rate_spike_clamped,
    }
}

mod hostile_codecs;
pub use hostile_codecs::{
    fuzz_credscript_hostile_and_duplicate_threshold_keys, fuzz_discovery_wire_and_alt_wire_codecs,
    fuzz_fragment_reassembler_state_machine, fuzz_inspect_result_c17_and_error_clamped,
    fuzz_keystore_and_custody_codecs, fuzz_omr_compressed_dk_and_xomi_codecs,
    fuzz_stark_valid_proof_mutations_reject_in_verify, fuzz_stealth_v3_and_v4_codecs,
    fuzz_sync_item_tags_21_22_and_xcrcww01, fuzz_wal_era_compaction_fast_frozen_and_backup_tree384,
    run_da_c5_tg2_hostile_codec_fuzz_campaigns, run_phase51_offline_fuzz_campaigns,
    run_protocol_hardening_fuzz_campaigns,
};

mod release_probe;
pub use release_probe::release_probe;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_all_wire_crypto_and_zk_decoders_zero_panics() {
        let count = run_all_decoder_fuzz_campaigns(0xc0ff_ee20_2611_2701, 2_500);
        assert_eq!(count, 2_500);
    }

    #[test]
    fn fuzz_da_c5_tg2_omr_sync_discovery_alt_and_wal_codecs_zero_panics() {
        let mut rng = DeterministicRng::new(0xda0c_5792_2026_1221);
        let ops = run_da_c5_tg2_hostile_codec_fuzz_campaigns(&mut rng);
        assert!(ops >= 3_500);
    }

    #[test]
    fn byzantine_two_of_seven_adversary_attacks_all_defeated() {
        let report = run_byzantine_adversary_simulation();
        assert_eq!(
            report,
            ByzantineAuditReport {
                double_spend_blocked: true,
                minority_collusion_blocked: true,
                split_brain_dag_blocked: true,
                sybil_share_flood_blocked: true,
                rate_spike_clamped: true,
            }
        );
    }
}
