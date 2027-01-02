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

//! Focused Wave D2a hardening, §3.4 Sans-I/O wiring, and consensus-boundary regression tests.
//!
//! Every test here runs without OS ACL mutations on pre-created temp directories so the entire
//! regression suite executes deterministically on Low-Integrity Windows sandboxes and Linux CI.

use super::*;

use std::net::{Ipv4Addr, Ipv6Addr};
use xcr_consensus::{
    DagOrderVote, NetworkProfile, QuorumCommittee, QuorumMember, dag_order_vote_message,
    tx_signing_digest,
};
use xcr_crypto::{Keypair, SessionCipher, SignatureScheme, StealthKeypair, derive_stealth_output};
use xcr_epoch_kernel::epoch::{
    MAX_DOWNWARD_EPOCH_STEP_Q8, derive_epoch_difficulty_bounded_q8, effective_prev_difficulty_q8,
};
use xcr_epoch_kernel::node_consensus_rules::{
    COMMITTEE_HISTORY_EPOCHS, DagOrderVoteIngestOutcome, DagOrderVotePool,
};
use xcr_epoch_kernel::snapshot_commitment::SnapshotPageManifest;
use xcr_p2p::Session;
use xcr_primitives::{Amount, EpochId, Hash32, MIN_BASE_FEE_BITS, StealthTransferOutput};
use xcr_state::{StoredLaneFeeMarket, WalRecord};
use xcr_state_transition::epoch_ordering::{
    SealOpReserveCaps, SealOpSpenderCheck, select_runnable_seal_ops_with_ctx,
};
use xcr_state_transition::fast_pay::{next_stealth_claim_nullifier, stealth_claim_nullifier_v1};
use xcr_wal_store::PersistentLedger;
use xcr_wire_protocol::p2p::{
    ENCRYPTED_STEALTH_LOOKUP_PREFIX, decode_encrypted_stealth_lookup_reply,
    encode_encrypted_stealth_lookup_reply,
};
use xcr_wire_protocol::rpc_key_rotation::EscapeKeyReplacementWire;
use xcr_wire_protocol::session_machine::{
    MisbehaviorVerdict, PeerAdmissionConfig, PeerAdmissionTable, PeerDirection,
};

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xcr_wave_d2a_{name}_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

/// Proves `BI-H07`: `xcr_crypto_simd` backend passes bit-exact parity against scalar reference
/// (and installs globally when compiled optimized; skipped as process-wide global replacement in
/// debug unit tests because `xcr-core/Cargo.toml` builds `xcr-crypto` at `opt-level = 2` while
/// `xcr-crypto-simd` defaults to `opt-level = 0`).
#[test]
fn simd_backend_installs_and_passes_bit_exact_parity() {
    #[cfg(not(debug_assertions))]
    {
        match xcr_crypto_simd::install_simd_backend() {
            Ok(_) | Err(xcr_crypto::BackendParityError::AlreadyRegistered) => {}
            Err(err) => panic!("SIMD backend failed parity verification on install: {err:?}"),
        }
    }
    xcr_crypto_simd::SimdBackend::detect()
        .verify_bit_exact()
        .expect("SIMD backend must match scalar reference bit-for-bit");
}

/// Proves `NODE-H1`: a dedicated loopback admin UDP socket isolates loopback privilege from a
/// wildcard public socket (`0.0.0.0`) so cloud/public validators still serve local admin RPCs
/// without ever granting admin privilege on their public interface.
#[test]
fn admin_socket_binds_loopback_and_rejects_wildcard_public_bind() {
    assert!(!client_rpc::admin_bind_is_loopback(SocketAddr::from((
        Ipv4Addr::UNSPECIFIED,
        9730,
    ))));
    assert!(!client_rpc::admin_bind_is_loopback(SocketAddr::from((
        Ipv6Addr::UNSPECIFIED,
        9730,
    ))));
    assert!(!client_rpc::admin_bind_is_loopback(SocketAddr::from((
        Ipv4Addr::new(203, 0, 113, 10),
        9730,
    ))));
    assert!(client_rpc::admin_bind_is_loopback(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        0,
    ))));
    assert!(client_rpc::admin_bind_is_loopback(SocketAddr::from((
        Ipv6Addr::LOCALHOST,
        0,
    ))));

    let public_ep = DatagramEndpoint::bind(
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        0x7270_0001,
        Duration::from_millis(50),
    )
    .expect("bind wildcard public socket");
    let mut admin_ep = DatagramEndpoint::bind_loopback(0x7270_0002, Duration::from_millis(200))
        .expect("bind loopback admin socket");
    let admin_addr = admin_ep.local_addr();
    assert!(!public_ep.is_local_loopback_only());
    assert!(admin_ep.is_local_loopback_only());
    assert!(client_rpc::admin_bind_is_loopback(admin_addr));
    let mut sender = DatagramEndpoint::bind_loopback(0x7270_0002, Duration::from_millis(200))
        .expect("bind loopback sender");
    let req_bytes = NodeRpcRequest::GetStatus
        .try_encode()
        .expect("encode GetStatus");
    sender
        .send_1rtt_raw(admin_addr, ChannelTag::ClientRpcRequest, &req_bytes)
        .expect("send loopback admin ping");
    let (src, pkt) = admin_ep.recv_packet().expect("receive loopback frame");
    assert_eq!(pkt.frame.channel, ChannelTag::ClientRpcRequest);
    assert_eq!(pkt.frame.payload, req_bytes);
    assert!(src.ip().is_loopback());
    assert!(admin_ep.admin_received_on_loopback(src));
    assert!(
        !public_ep.admin_received_on_loopback(src),
        "wildcard 0.0.0.0 public socket must NEVER grant loopback admin privilege"
    );
}

/// Proves `C-02`: `last_epoch_difficulty_q8` persists across WAL reopen and anchors bounded
/// difficulty derivation identically without collapsing downward on sparse epochs.
#[test]
fn difficulty_anchor_persists_across_wal_reopen_and_clamps_downward_step() {
    let dir = fresh_dir("c02_diff");
    let wal = dir.join("credit.wal");
    let anchor_q8 = 16 * xcr_ponc::DIFFICULTY_Q8_ONE_BIT;
    {
        let mut ledger = PersistentLedger::open(&wal).unwrap();
        assert_eq!(ledger.last_epoch_difficulty_q8_opt(), None);
        ledger
            .append_batch(vec![WalRecord::SetEpochDifficulty {
                difficulty_q8: anchor_q8,
            }])
            .unwrap();
        assert_eq!(ledger.last_epoch_difficulty_q8_opt(), Some(anchor_q8));
    }
    let reloaded = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reloaded.last_epoch_difficulty_q8_opt(), Some(anchor_q8));

    let rules = *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(50));
    let eff_prev =
        effective_prev_difficulty_q8(&rules, EpochId(50), reloaded.last_epoch_difficulty_q8_opt());
    assert_eq!(eff_prev, Some(anchor_q8));
    let next_q8 = derive_epoch_difficulty_bounded_q8(&rules, eff_prev, &[]);
    assert!(
        next_q8 >= anchor_q8.saturating_sub(MAX_DOWNWARD_EPOCH_STEP_Q8),
        "sparse epoch must clamp to at most 1 downward bit step (got {next_q8}, prev {anchor_q8})"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-05`: `select_runnable_seal_ops_with_ctx` (`SealOpReserveCaps::CANONICAL`) cleanly
/// bounds `> 256` candidate ops and produces deterministic reserves with zero proposer/judge drift.
#[test]
fn canonical_seal_op_selection_caps_over_256_candidates_without_deadlock() {
    let dir = fresh_dir("c05_ops");
    let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let chain = crate::test_chain();

    let mut ordered_ids: Vec<Hash32> = Vec::new();
    let mut by_id: BTreeMap<Hash32, (usize, NodeRpcRequest)> = BTreeMap::new();
    for i in 0..300u32 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        let (addr, pk, sig) = xcr_contracts::account_registration::sign_account_registration(
            &chain,
            &seed,
            Amount::from_credits(10).unwrap(),
            Amount::ZERO,
        );
        let req = NodeRpcRequest::RegisterAccount {
            address: addr,
            public_key: pk,
            grant_from_miner: Amount::ZERO,
            daily_limit: Amount::from_credits(10).unwrap(),
            signature: sig,
        };
        let encoded = req.try_encode().expect("encode RegisterAccount");
        let id = xcr_p2p::rpc::contract_op_id(&encoded);
        ordered_ids.push(id);
        by_id.insert(id, (encoded.len(), req));
    }

    let mut ctx = (&ledger, &by_id);
    let first = select_runnable_seal_ops_with_ctx(
        &mut ctx,
        &chain,
        &ordered_ids,
        SealOpReserveCaps::CANONICAL,
        |c| c.0,
        |c, id| c.1.get(id).cloned(),
        |_, _, _| SealOpSpenderCheck::WouldRun(BTreeSet::new()),
        |_, _| false,
        |_, _| false,
    );
    let second = select_runnable_seal_ops_with_ctx(
        &mut ctx,
        &chain,
        &ordered_ids,
        SealOpReserveCaps::CANONICAL,
        |c| c.0,
        |c, id| c.1.get(id).cloned(),
        |_, _, _| SealOpSpenderCheck::WouldRun(BTreeSet::new()),
        |_, _| false,
        |_, _| false,
    );
    assert_eq!(first.ops.len(), SealOpReserveCaps::CANONICAL.max_ops);
    assert_eq!(first.ops, second.ops);
    assert_eq!(first.account_nonce_pins, second.account_nonce_pins);
    assert_eq!(first.stealth, second.stealth);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-10` & `NODE-H3`: V3 stealth gossip (`tag 90`) and snapshot sync (`tag 20`) preserve
/// `janus_tag` + `out_ciphertext`, and `stealth_v3_meta` persists cleanly across restarts.
#[test]
fn stealth_v3_gossip_sync_round_trip_and_disk_persistence() {
    let dir = fresh_dir("c10_stealth_v3");
    let ota = Address::from_bytes([0x41; 32]);
    let eph = [0x42; 32];
    let view_tag = 0x7au8;
    let kem = vec![0x55; 1088];
    let memo = b"encrypted-memo".to_vec();
    let janus_tag = [0x99; 16];
    let out_ct = vec![0xab; 48];

    // Tag 90: P2pMessage::GossipStealthOutputV3 round-trip.
    let gossip = P2pMessage::GossipStealthOutputV3 {
        one_time_address: ota,
        ephemeral_x25519: eph,
        view_tag,
        memo_encrypted: memo.clone(),
        kem_ciphertext: kem.clone(),
        janus_tag,
        out_ciphertext: out_ct.clone(),
        epoch: EpochId(9),
    };
    assert_eq!(
        P2pMessage::decode(&gossip.try_encode().expect("encode V3 gossip")),
        Some(gossip)
    );

    // Tag 20: SyncItem::StealthOutputV3 round-trip inside SyncPages.
    let sync_item = SyncItem::StealthOutputV3 {
        one_time_address: ota,
        ephemeral_x25519: eph,
        view_tag,
        memo_encrypted: memo,
        kem_ciphertext: kem.clone(),
        janus_tag,
        out_ciphertext: out_ct.clone(),
        epoch: EpochId(9),
    };
    let page = P2pMessage::SyncChunkResponse {
        snapshot_id: 1,
        page: 0,
        total_pages: 1,
        items: vec![sync_item],
    };
    assert_eq!(
        P2pMessage::decode(&page.try_encode().expect("encode SyncPages V3")),
        Some(page)
    );

    // Disk persistence round-trip for stealth_v3_meta.bin.
    let key = stealth_v3_meta_key(&eph, view_tag, &kem);
    append_stealth_v3_meta(&dir, &ota, &key, &janus_tag, &out_ct);
    let loaded = load_stealth_v3_meta(&dir);
    assert_eq!(loaded.get(&(ota, key)), Some(&(janus_tag, out_ct)));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-17`: `encode_rpc_response_safe` clamps oversized multi-byte UTF-8 errors and never
/// panics on untrusted or oversized RPC responses.
#[test]
fn rpc_response_safe_encoder_clamps_oversized_multibyte_errors_without_panicking() {
    let huge_utf8 = "🔥".repeat(20_000); // 80 KB of 4-byte UTF-8 codepoints!
    let encoded = client_rpc::encode_rpc_response_safe(&NodeRpcResponse::Error(huge_utf8));
    let decoded = NodeRpcResponse::decode(&encoded).expect("clamped response must decode");
    match decoded {
        NodeRpcResponse::Error(msg) => {
            assert!(!msg.is_empty());
            assert!(msg.len() <= 4096, "clamped error must stay bounded");
        }
        other => panic!("expected clamped Error response, got {other:?}"),
    }
}

/// Proves `C-22`: when Wave-0 stealth claim nullifier is already spent, `next_stealth_claim_nullifier`
/// resolves the Wave-1 nullifier so Wave-`>= 1` `DirectStealthTransfer` commits are NOT dropped.
#[test]
fn wave_ge_1_stealth_claim_resolves_distinct_nullifier_and_commits() {
    let dir = fresh_dir("c22_wave1");
    let chain = crate::test_chain();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();

    let bob_seed = [0x61; 32];
    let bob = StealthKeypair::from_seed(&bob_seed);
    let (bob_in, bob_tweak) = derive_stealth_output(&bob.meta_address(), &[0x62; 32]).unwrap();
    let ota = bob_in.one_time_address;
    let amount = Amount::from_credits(5).unwrap();
    let wave0_null = stealth_claim_nullifier_v1(&ota);

    // Spend Wave-0 nullifier and fund `ota` again in Wave-1.
    ledger
        .append_batch(vec![
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: amount,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![wave0_null],
            },
            WalRecord::KeepStealthRemainder {
                one_time_address: ota,
                amount,
            },
        ])
        .unwrap();

    let wave1_null = next_stealth_claim_nullifier(&ledger, &ota)
        .expect("Wave-1 stealth claim nullifier must be available");
    assert_ne!(wave1_null, wave0_null);
    assert!(!ledger.spent_nullifiers.contains(&wave1_null));

    let carol = StealthKeypair::from_seed(&[0x63; 32]);
    let (carol_out, _) = derive_stealth_output(&carol.meta_address(), &[0x64; 32]).unwrap();
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let pay = amount.checked_sub(fee).unwrap();
    let kind = TransactionKind::DirectStealthTransfer {
        input_one_time_address: ota,
        input_amount: amount,
        spend_pub: bob.meta_address().spend_pub,
        stealth_tweak: bob_tweak,
        outputs: vec![StealthTransferOutput {
            to_stealth: carol_out.one_time_address,
            stealth_view_tag: carol_out.view_tag,
            amount: pay,
        }],
        fee,
        expires_epoch: EpochId(20),
    };
    let id = tx_signing_digest(&chain, &kind);
    let sig = bob
        .sign_claim(&chain, &ota, &Address(id.0), &bob_tweak)
        .to_bytes();
    let tx = Transaction::new(id, kind, sig);

    let mut locks = BTreeMap::new();
    let applied =
        apply_finalized_tx_to_wal(&tx, EpochId(5), 1_700_000_000, 0, &mut ledger, &mut locks)
            .expect("Wave-1 DirectStealthTransfer must commit");
    assert!(applied);
    assert!(ledger.spent_nullifiers.contains(&wave1_null));
    assert_eq!(
        ledger.stealth_utxos.get(&carol_out.one_time_address),
        Some(&pay)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-24`: `LaneFeeMarket` restores identically from WAL (`WalRecord::SetLaneFeeMarket`)
/// across restarts, eliminating local `finalized_txs.len()` fee drift.
#[test]
fn lane_fee_market_persists_deterministically_across_wal_reopen() {
    let dir = fresh_dir("c24_fee_market");
    let wal = dir.join("credit.wal");
    let mut rooms = xcr_primitives::LaneFeeMarket::new_with_capacities(1, true, 8_672, 256, 3_072);
    rooms.on_epoch_sealed(8_000, 256, 2_000);
    let stored = StoredLaneFeeMarket::from_lane_fee_market_for_rules(&rooms, 1, true);
    {
        let mut ledger = PersistentLedger::open(&wal).unwrap();
        ledger
            .append_batch(vec![WalRecord::SetLaneFeeMarket { market: stored }])
            .unwrap();
        assert_eq!(ledger.lane_fee_market, Some(stored));
    }
    let reloaded = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reloaded.lane_fee_market, Some(stored));
    let restored = reloaded
        .lane_fee_market
        .expect("lane_fee_market restored")
        .to_lane_fee_market();
    assert_eq!(
        restored.contract_seal.base_fee(),
        rooms.contract_seal.base_fee()
    );
    assert_eq!(restored.fast_pay.base_fee(), rooms.fast_pay.base_fee());
    assert_eq!(
        restored.shielded_pool.base_fee(),
        rooms.shielded_pool.base_fee()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-25` & `BI-H07`: `InFlightWanSync` enforces the 16 MiB unverified RAM cap, verifies
/// per-page Merkle proofs via `SnapshotPageManifest`, attributes mirror peers accurately without
/// blaming an honest primary, and drives `WanSyncMachine` ticks.
#[test]
fn state_sync_enforces_16mib_cap_merkle_proofs_and_mirror_attribution() {
    assert_eq!(MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES, 16 * 1024 * 1024);

    let primary = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 9730));
    let mirror = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 2), 9730));
    let page0 = vec![SyncItem::FinalizedTx(Hash32([0x11; 32]))];
    let page1 = vec![SyncItem::FinalizedTx(Hash32([0x22; 32]))];
    let manifest = SnapshotPageManifest::from_pages(&[page0.as_slice(), page1.as_slice()]);
    let proof0 = manifest.prove_page(0).expect("proof for page 0");
    let proof1 = manifest.prove_page(1).expect("proof for page 1");

    let mut sync = InFlightWanSync::default();
    sync.begin(primary);
    sync.restart_on_snapshot(42, 2);
    sync.page_manifest_root = Some(manifest.root());

    // Valid per-page Merkle proofs pass; tampered page fails immediately!
    assert!(sync.verify_page_with_proof(0, &page0, &proof0));
    assert!(sync.verify_page_with_proof(1, &page1, &proof1));
    let tampered = vec![SyncItem::FinalizedTx(Hash32([0xff; 32]))];
    assert!(!sync.verify_page_with_proof(1, &tampered, &proof1));

    // Mirror attribution isolates `mirror` strictly from `primary`.
    sync.contributors.insert(primary);
    sync.contributors.insert(mirror);
    assert_eq!(sync.mirror_contributors(), vec![mirror]);

    // 16 MiB unverified RAM cap stops 16 GiB OOM immediately (`SyncProgress::OverLimit`).
    let mut big_sync = InFlightWanSync::default();
    big_sync.begin(primary);
    let now = Instant::now();
    // Each ContractRecord stays under the 96 KiB wire cap; 32 items ≈ 1 MiB per page.
    let chunk_blob = vec![0xaa; 32 * 1024];
    let one_mib_page: Vec<SyncItem> = (0..32)
        .map(|_| SyncItem::ContractRecord(chunk_blob.clone()))
        .collect();
    let mut hit_over_limit = false;
    for page_idx in 0..24u64 {
        let outcome = big_sync.accept_bounded_u64(
            7,
            page_idx,
            24,
            one_mib_page.clone(),
            now,
            24,
            MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES,
        );
        if outcome == SyncProgress::OverLimit {
            hit_over_limit = true;
            break;
        }
    }
    assert!(
        hit_over_limit,
        "accept_bounded_u64 must fail closed with OverLimit past 16 MiB unverified RAM"
    );
    assert!(big_sync.unverified_bytes() <= MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES);
}

/// Proves `11 HIGH-01`: a single Byzantine validator cannot saturate `DagOrderVotePool`'s 64
/// order-hash buckets and starve honest quorum.
#[test]
fn bft_dag_vote_pool_blocks_single_validator_bucket_flood() {
    let chain = crate::test_chain();
    let epoch = EpochId(3);
    let mut kps: Vec<Keypair> = (1..=4u8)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x20 + i; 32]))
        .collect();
    let comm = QuorumCommittee::new(
        epoch,
        kps.iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 50,
            })
            .collect(),
    );
    let mut pool = DagOrderVotePool::new(epoch);

    let sign_vote = |kp: &mut Keypair, anchor_id: Hash32, batch_digest: Hash32| -> DagOrderVote {
        let msg = dag_order_vote_message(&chain, epoch, 0, anchor_id, batch_digest);
        let sig = kp.sign(msg.as_bytes()).to_bytes();
        DagOrderVote {
            epoch,
            wave: 0,
            anchor_id,
            batch_digest,
            validator: kp.address(),
            signature: sig,
        }
    };

    // Validator 0 spams 80 conflicting `(anchor, batch_digest)` votes for wave 0.
    let first = sign_vote(&mut kps[0], Hash32([0x01; 32]), Hash32([0x01; 32]));
    assert_eq!(
        pool.ingest_vote(&chain, &comm, first),
        DagOrderVoteIngestOutcome::Accepted
    );
    for i in 2..=80u8 {
        let flood = sign_vote(&mut kps[0], Hash32([i; 32]), Hash32([i; 32]));
        assert_eq!(
            pool.ingest_vote(&chain, &comm, flood),
            DagOrderVoteIngestOutcome::Equivocation
        );
    }
    assert_eq!(
        pool.wave_bucket_count(0),
        1,
        "one Byzantine validator must occupy at most 1 vote bucket"
    );

    // Honest validators 1, 2, 3 still reach quorum on the legitimate order!
    let good_anchor = Hash32([0xee; 32]);
    let good_digest = Hash32([0xdd; 32]);
    for kp in &mut kps[1..4] {
        let v = sign_vote(kp, good_anchor, good_digest);
        assert_eq!(
            pool.ingest_vote(&chain, &comm, v),
            DagOrderVoteIngestOutcome::Accepted
        );
    }
    assert_eq!(pool.bucket_weight(0, good_anchor, good_digest), 300);
}

/// Proves `11 HIGH-02`: `RelayBook` caps cached bundles per relay author at `MAX_BUNDLES_PER_RELAY`
/// (`2`) and never evicts a seal-referenced receipt root under flood.
#[test]
fn relay_book_caps_per_relay_bundles_and_protects_seal_referenced_roots() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let epoch = EpochId(4);
    let relay = Address::from_bytes([0xcc; 32]);
    let mut r1 = PeerIdentity::from_seed([0x31; 32]);
    let mut bundles = BTreeMap::new();
    bundles.insert(r1.address(), r1.validator_key_bundle().clone());

    let mut book = relay_rewards::RelayBook::new(epoch);
    let mut roots = Vec::new();
    for i in 1..=5u8 {
        let pkt = relay_rewards::relay_packet_digest(i, &Hash32([i; 32]));
        let rec = xcr_ponc::SignedRelayReceipt::sign_with_hybrid(
            chain,
            epoch,
            relay,
            xcr_ponc::RelayTrafficKind::FastPayment,
            pkt,
            r1.validator_keypair_mut(),
        )
        .unwrap();
        let root = xcr_ponc::compute_receipt_root(epoch, relay, std::slice::from_ref(&rec));
        if i == 1 {
            book.mark_seal_referenced(&[(relay, 1, root)]);
        }
        let _ = book.ingest_verified_bundle(&chain, epoch, relay, vec![rec], &bundles);
        roots.push(root);
    }
    // Protected seal-referenced root[0] must survive eviction, and total bundles for `relay` <= 2.
    assert!(
        book.bundle_for(relay, roots[0]).is_some(),
        "seal-referenced relay bundle must never be evicted"
    );
    let retained = roots
        .iter()
        .filter(|&&r| book.bundle_for(relay, r).is_some())
        .count();
    assert!(
        retained <= 2,
        "single relay author must hold at most 2 cached bundles, held {retained}"
    );

    // Equal-length bundles beyond `MAX_BUNDLES_PER_RELAY` MUST NOT thrash or trigger re-relays
    // (Mainnet Epoch 196 UDP amplification storm regression test).
    for &r in &roots {
        assert!(book.mark_relayed(relay, r));
        assert!(!book.mark_relayed(relay, r), "same root must never relay twice");
    }
    let pkt_extra = relay_rewards::relay_packet_digest(99, &Hash32([99; 32]));
    let rec_extra = xcr_ponc::SignedRelayReceipt::sign_with_hybrid(
        chain,
        epoch,
        relay,
        xcr_ponc::RelayTrafficKind::FastPayment,
        pkt_extra,
        r1.validator_keypair_mut(),
    )
    .unwrap();
    assert_eq!(
        book.ingest_verified_bundle(&chain, epoch, relay, vec![rec_extra], &bundles),
        Ok(None),
        "equal-length bundle at per-relay cap must return Ok(None) without thrashing"
    );
}

/// Proves `06 HIGH-04` & `11 HIGH-05`: corrupt `payment_guards.bin` fails closed with `InvalidData`
/// and expired fast-path locks release past `expires_epoch + COMMITTEE_HISTORY_EPOCHS`.
#[test]
fn corrupt_payment_guards_fails_closed_and_expired_locks_prune() {
    let dir = fresh_dir("high04_05_guards");
    // Fresh folder loads cleanly.
    assert!(payment_guards::PaymentGuards::load(&dir).is_ok());
    // Corrupt journal fails closed (`InvalidData`).
    fs::write(dir.join("payment_guards.bin"), b"corrupt-guard-bytes").unwrap();
    let err = payment_guards::PaymentGuards::load(&dir)
        .err()
        .expect("corrupt payment_guards.bin must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let _ = fs::remove_file(dir.join("payment_guards.bin"));

    // Expired lock past `expires_epoch + COMMITTEE_HISTORY_EPOCHS` must prune.
    let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let chain = crate::test_chain();
    let ota = Address::from_bytes([0x55; 32]);
    let kind = TransactionKind::DirectStealthTransfer {
        input_one_time_address: ota,
        input_amount: Amount::from_credits(1).unwrap(),
        spend_pub: [0x56; 32],
        stealth_tweak: [0x57; 32],
        outputs: vec![StealthTransferOutput {
            to_stealth: Address::from_bytes([0x58; 32]),
            stealth_view_tag: 1,
            amount: Amount::from_credits(1)
                .unwrap()
                .checked_sub(Amount::from_bits(MIN_BASE_FEE_BITS))
                .unwrap(),
        }],
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        expires_epoch: EpochId(10),
    };
    let id = tx_signing_digest(&chain, &kind);
    let payment = payment_guards::LockedPayment {
        tx: Transaction::new(id, kind, vec![0x59; 64]),
        value_commitment: xcr_consensus::plain_wire_value_commitment(&id),
        bulletproof_672: Vec::new(),
    };
    let mut guards = payment_guards::PaymentGuards::default();
    let mut equivocation = BTreeMap::from([((ota, 0), id)]);
    guards.lock(payment);

    // Still within grace window at epoch `10 + COMMITTEE_HISTORY_EPOCHS`: kept.
    let grace_edge = EpochId(10 + COMMITTEE_HISTORY_EPOCHS as u64);
    guards.release_applied_for_test(&chain, &ledger, grace_edge, &mut equivocation);
    assert!(guards.has_locked_stealth(&ota));

    // One epoch past grace window: pruned cleanly (`11 HIGH-05`).
    let past_grace = EpochId(grace_edge.0 + 1);
    guards.release_applied_for_test(&chain, &ledger, past_grace, &mut equivocation);
    assert!(!guards.has_locked_stealth(&ota));
    assert!(!equivocation.contains_key(&(ota, 0)));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `NODE-H5`: Dandelion++ `PrivateRelay` holds submitted `ContractOp`s pending during the
/// stem phase and cancels cleanly upon peer echo without redundant fluffing.
#[test]
fn dandelion_private_relay_defers_contract_op_until_fluff_or_echo_cancel() {
    let mut relay = dandelion_relay::PrivateRelay::new();
    let id = Hash32([0x77; 32]);
    let peer_a = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 9), 9730));
    let peer_b = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 10), 9730));
    let now = Instant::now();
    let msg = P2pMessage::ContractOp {
        encoded_rpc: vec![1, 2, 3, 4],
    };

    let route = relay.submit_local(id, msg, &[peer_a, peer_b], now);
    assert!(matches!(
        route,
        dandelion_relay::RelayRoute::SingleHop { peer, evicted: None }
            if peer == peer_a || peer == peer_b
    ));
    assert!(relay.is_pending(&id));
    assert!(relay.drain_due_broadcasts(now).is_empty());

    // Peer echo cancels fluff immediately.
    assert!(relay.cancel(&id));
    assert!(!relay.is_pending(&id));
    assert!(
        relay
            .drain_due_broadcasts(now + Duration::from_secs(60))
            .is_empty()
    );
}

/// Proves `BI-H02`, `10 F-04`, `NODE-H9`, and new RPC routing (`SubmitHolderSignal`,
/// `GetHolderTally`, `AcceptSwapOffer`, `CancelSwapOffer`, `ReplaceEscapeKey`).
#[test]
fn encrypted_stealth_lookup_session_admission_and_new_rpcs_are_wired() {
    // BI-H02: protocol-delegated encrypted stealth lookup reply round-trip.
    let req_id = Hash32([0x44u8; 32]);
    let reply_bytes = b"encrypted-stealth-page-body";
    let wire = encode_encrypted_stealth_lookup_reply(req_id, reply_bytes)
        .expect("encode encrypted stealth lookup");
    assert!(wire.starts_with(&ENCRYPTED_STEALTH_LOOKUP_PREFIX));
    let (decoded_id, decoded_body) =
        decode_encrypted_stealth_lookup_reply(&wire).expect("decode encrypted stealth lookup");
    assert_eq!(decoded_id, req_id);
    assert_eq!(decoded_body, reply_bytes);

    // 10 F-04: xcr_p2p::Session seals & opens frames with replay protection.
    let now = Instant::now();
    let sid = Hash32([0x5au8; 32]);
    let mut alice =
        Session::with_default_policy(SessionCipher::new(sid, [0x11; 32], [0x22; 32]), now);
    let mut bob =
        Session::with_default_policy(SessionCipher::new(sid, [0x22; 32], [0x11; 32]), now);
    let sealed = alice.seal(b"hello-session", now).expect("seal frame");
    assert_eq!(
        bob.open(&sealed, now).expect("open frame"),
        b"hello-session"
    );
    assert!(bob.open(&sealed, now).is_err(), "replayed frame must fail");

    // NODE-H9 / S4-02: PeerAdmissionTable enforces `/24` IPv4 and `/48` IPv6 buckets + misbehavior ban.
    let mut table = PeerAdmissionTable::new(PeerAdmissionConfig {
        max_total_peers: 16,
        max_inbound_peers: 16,
        max_peers_per_ip: 1,
        max_peers_per_subnet: 1,
        max_inbound_peers_per_subnet: 1,
        ban_threshold: 100,
        ban_duration_ms: 60_000,
        max_penalty_entries: 64,
        max_preauth_entries: 64,
    });
    let v4_a = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 9730));
    let v4_b = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 2), 9730));
    let v6_a = SocketAddr::from((Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0, 0, 0, 0, 1), 9730));
    let v6_b = SocketAddr::from((
        Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0xffff, 0, 0, 0, 2),
        9730,
    ));
    assert!(table.try_admit(v4_a, PeerDirection::Inbound, 1_000).is_ok());
    assert!(
        table
            .try_admit(v4_b, PeerDirection::Inbound, 1_000)
            .is_err(),
        "same /24 IPv4 subnet must be capped"
    );
    assert!(table.try_admit(v6_a, PeerDirection::Inbound, 1_000).is_ok());
    assert!(
        table
            .try_admit(v6_b, PeerDirection::Inbound, 1_000)
            .is_err(),
        "same /48 IPv6 subnet must be capped"
    );
    let verdict = table.record_misbehavior(v4_a, 100, 1_000);
    assert!(
        matches!(verdict, MisbehaviorVerdict::Banned { .. }),
        "severe misbehavior must ban peer"
    );
    assert!(
        table
            .try_admit(v4_a, PeerDirection::Inbound, 1_001)
            .is_err()
    );

    // New contract RPCs all route through `is_contract_request`.
    assert!(is_contract_request(&NodeRpcRequest::GetHolderTally {
        proposal_id: Hash32::ZERO,
    }));
    assert!(is_contract_request(&NodeRpcRequest::SubmitHolderSignal {
        signal_bytes: Vec::new(),
    }));
    assert!(is_contract_request(&NodeRpcRequest::AcceptSwapOffer {
        offer_id: Hash32::ZERO,
        taker: Address::ZERO,
        taker_pubkey: Keypair::from_seed(SignatureScheme::Ed25519, [1; 32]).public_key(),
        fee: Amount::ZERO,
        signature_bytes: Vec::new(),
    }));
    assert!(is_contract_request(&NodeRpcRequest::CancelSwapOffer {
        offer_id: Hash32::ZERO,
        maker: Address::ZERO,
        maker_pubkey: Keypair::from_seed(SignatureScheme::Ed25519, [2; 32]).public_key(),
        fee: Amount::ZERO,
        signature_bytes: Vec::new(),
    }));
    assert!(is_contract_request(&NodeRpcRequest::ReplaceEscapeKey(
        EscapeKeyReplacementWire {
            tx_id: Hash32::ZERO,
            account: Address::ZERO,
            old_escape_root: Hash32::ZERO,
            new_escape_root: Hash32::ZERO,
            fee: Amount::ZERO,
            escape_sig_slot: 0,
            escape_sig: Vec::new(),
        },
    )));
}

fn fresh_uncreated_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xcr_wave_d2a_{name}_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn fc1_devnet_cfg(data_dir: PathBuf) -> MeshPeerConfig {
    MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().expect("loopback addr"),
        data_dir,
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        epoch_interval: Duration::from_secs(60),
        rules: None,
    }
}

fn fc1_synthetic_peer(address: Address, seed: u8, now: Instant) -> EstablishedPeer {
    EstablishedPeer {
        address,
        static_x25519: [seed; 32],
        session: Session::with_default_policy(
            SessionCipher::new(
                Hash32::from_bytes([seed; 32]),
                [seed; 32],
                [seed.wrapping_add(1); 32],
            ),
            now,
        ),
        last_heard: now,
        hello: Some((1, 1, 1)),
        hello_sent: true,
        hello_sent_at: now,
        last_hello_sent: Some(now),
        since: now,
        outbound: true,
        v4_inbound_flight4_pending: false,
        telemetry: PeerTelemetryState::default(),
    }
}

/// Proves Task 2 (`WanSyncMachine` live): `on_chunk` aborts strictly on mismatched pinned targets
/// (never discarded via `let _ =`), `poll_sync_machine_tick` emits `RequestChunk` and `Abort`,
/// and `NodeState::drive_sync` invokes `poll_sync_machine_tick` live to quarantine stalled peers.
#[test]
fn fc1_wan_sync_machine_live_tick_and_abort_enforced() {
    let dir = fresh_uncreated_dir("fc1_wan_sync_live");
    let mut node =
        build_mesh_node_state_with_options(fc1_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    let peer: SocketAddr = "127.0.0.1:41901".parse().expect("peer addr");
    let start = Instant::now();

    // 1. Pinned target mismatch MUST abort immediately via `WanSyncMachine::on_chunk`!
    let mut sync = InFlightWanSync::default();
    sync.begin(peer);
    sync.set_sync_target(
        xcr_wire_protocol::sync_machine::SyncTarget {
            target_epoch: EpochId(9),
            expected_state_root: Hash32([0x11; 32]),
            expected_items_digest: Hash32([0x22; 32]),
        },
        start,
    );
    let wrong_page = vec![SyncItem::FinalizedTx(Hash32([0x99; 32]))];
    let prog = sync.accept_bounded(
        77,
        0,
        1,
        wrong_page,
        start + Duration::from_millis(10),
        MAX_SYNC_PAGES,
        MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES,
    );
    assert_eq!(prog, SyncProgress::OverLimit);
    assert!(matches!(
        sync.last_machine_abort,
        Some(xcr_wire_protocol::sync_machine::SyncAbortReason::ItemsDigestMismatch { .. })
    ));

    // 2. Live `poll_sync_machine_tick` emits retry at >= 300 ms and Stalled Abort at >= 2,000 ms,
    //    and `NodeState::drive_sync` drives it live to drop the stalled peer!
    node.peers.wan_sync.begin(peer);
    let t0 = node.peers.wan_sync.started_at.expect("started_at set");
    assert!(matches!(
        node.peers
            .wan_sync
            .poll_sync_machine_tick(t0 + Duration::from_millis(350)),
        Some(xcr_wire_protocol::sync_machine::SyncAction::RequestChunk { cursor: 0 })
    ));
    // Rewind `started_at` past the 2,000 ms stall threshold while keeping `last_progress_at` fresh
    // so ONLY `poll_sync_machine_tick` triggers the abort inside `drive_sync()`!
    node.peers.wan_sync.started_at = Some(Instant::now() - Duration::from_millis(2_500));
    node.peers.wan_sync.last_progress_at = Some(Instant::now());
    node.drive_sync().expect("drive_sync");
    assert!(
        node.peers.wan_sync.peer.is_none(),
        "live poll_sync_machine_tick inside drive_sync must abort and clear stalled peer"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves Task 3 (`C-25`):
/// 1. `SyncPages` builds `SnapshotPageManifest` + per-page `SnapshotPageProof`s, and live
///    `InFlightWanSync::accept_bounded` calls `verify_page_with_proof` to accept genuine pages
///    and reject tampered pages immediately (`OverLimit`) BEFORE absorbing into RAM.
/// 2. Strict `MAX_STAGED_SYNC_DISK_BYTES` disk cap rejects oversized `sync_stage_sst` streams and
///    cleans up staged SST files.
/// 3. `adopt_certified_snapshot_at` verifies certified headers & disk caps BEFORE rehydrating
///    `sync_stage_sst` into RAM and fails closed without OOM or ledger mutation.
#[test]
fn fc1_c25_per_page_merkle_proof_disk_cap_and_pre_rehydration_fail_closed() {
    let dir = fresh_uncreated_dir("fc1_c25_sync");
    let stage_root = fresh_dir("fc1_c25_stage");
    let peer: SocketAddr = "127.0.0.1:41902".parse().expect("peer addr");
    let now = Instant::now();

    // 1. Build a multi-page `SyncPages` snapshot with real `SnapshotPageManifest` + page proofs.
    let items: Vec<SyncItem> = (0u8..4)
        .map(|i| SyncItem::FinalizedTx(Hash32([i.wrapping_add(1); 32])))
        .collect();
    let pages = SyncPages::new(items);
    let root = pages.manifest_root();
    assert_ne!(root, Hash32::ZERO);
    let p0 = pages.page(0).expect("page 0").into_owned();
    let proof0 = pages.page_proof(0).expect("proof 0");
    let proof_item = encode_page_proof_item(&root, &proof0).expect("encode proof item");

    // Genuine page + proof passes `verify_page_with_proof` live inside `accept_bounded`.
    let mut good_wire = p0.clone();
    good_wire.push(proof_item.clone());
    let mut ok_sync = InFlightWanSync::default();
    ok_sync.begin(peer);
    let res = ok_sync.accept_bounded(
        10,
        0,
        pages.page_count(),
        good_wire,
        now,
        MAX_SYNC_PAGES,
        MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES,
    );
    assert_eq!(res, SyncProgress::Complete);
    assert_eq!(ok_sync.page_manifest_root, Some(root));
    assert!(ok_sync.verify_completed_page_manifest());

    // Tampered page with the same proof MUST fail `verify_page_with_proof` BEFORE RAM absorption!
    let mut bad_wire = p0;
    bad_wire[0] = SyncItem::FinalizedTx(Hash32([0xEE; 32]));
    bad_wire.push(proof_item);
    let mut bad_sync = InFlightWanSync::default();
    bad_sync.begin(peer);
    let bad_res = bad_sync.accept_bounded(
        10,
        0,
        pages.page_count(),
        bad_wire,
        now,
        MAX_SYNC_PAGES,
        MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES,
    );
    assert_eq!(bad_res, SyncProgress::OverLimit);
    assert!(bad_sync.finalized_txs.is_empty());

    // 2. Strict disk-staging cap on `sync_stage_sst` fails closed and cleans up staged SSTs.
    let stage_dir = stage_root.join("sync_stage_sst");
    let store = Arc::new(
        xcr_wal_store::DiskStateStore::open(
            &stage_dir,
            xcr_wal_store::DiskStateStoreConfig::default(),
        )
        .expect("open staging store"),
    );
    let mut cap_sync = InFlightWanSync::default();
    cap_sync.begin(peer);
    cap_sync.chain_verified = true;
    // Cap staging disk at 256 bytes so flushing 32 finalized tx records MUST fail closed.
    cap_sync.attach_staging_store_with_cap(Arc::clone(&store), 4 * 1024, 256, 1_000);
    for i in 0u8..32 {
        cap_sync
            .finalized_txs
            .insert(Hash32([i.wrapping_add(1); 32]));
    }
    assert!(
        cap_sync.flush_verified_records_to_staging_sst().is_err(),
        "oversized staging flush must fail closed against MAX_STAGED_SYNC_DISK_BYTES"
    );
    cap_sync.cleanup_staged_ssts();
    assert!(cap_sync.staged_sst_paths.is_empty());

    // 3. `adopt_certified_snapshot_at` fails closed BEFORE rehydrating `sync_stage_sst` when
    //    staged SSTs are unverified or exceed the disk cap (and deletes `sync_stage_sst`).
    let mut node =
        build_mesh_node_state_with_options(fc1_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    let before_root = node.durability.ledger.state_merkle_root();
    let mut unverified_staged = InFlightWanSync::default();
    unverified_staged.begin(peer);
    unverified_staged.active_epoch = EpochId(2);
    unverified_staged.chain_verified = true;
    unverified_staged.attach_staging_store_with_cap(Arc::clone(&store), 4 * 1024, 64 * 1024, 1_000);
    for i in 0u8..16 {
        unverified_staged
            .finalized_txs
            .insert(Hash32([0xA0u8.wrapping_add(i); 32]));
    }
    let flushed = unverified_staged
        .flush_verified_records_to_staging_sst()
        .expect("stage records");
    assert_eq!(flushed, 16);
    assert!(!unverified_staged.staged_sst_paths.is_empty());
    // Set an impossibly tight cap AND omit valid seal chain => MUST fail closed pre-rehydration.
    unverified_staged.max_staged_disk_bytes = 8;
    let adopt_res = node.adopt_certified_snapshot_at(unverified_staged, 1_800_000_000);
    assert!(adopt_res.is_err());
    assert_eq!(node.durability.ledger.state_merkle_root(), before_root);
    assert!(
        !dir.join("sync_stage_sst").exists(),
        "failed pre-rehydration adoption must clean up sync_stage_sst"
    );
    let _ = fs::remove_dir_all(&stage_root);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves Task 4 (`C-01`): `NodeState` rejects a forged `ZkFoldBatchProof` built over a dummy
/// `prev_state_root` (both on `on_gossip_zk_fold_batch_proof` and via
/// `verify_seal_shares_with_zk_proofs_bound`), while accepting a real proof bound to the node's
/// canonical finalized `state_merkle_root()`.
#[test]
fn fc1_c01_node_rejects_dummy_prev_state_root_zk_fold_proof() {
    let dir = fresh_uncreated_dir("fc1_c01_zk_bound");
    let mut node =
        build_mesh_node_state_with_options(fc1_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    // Seed a real account so `node.ledger.state_merkle_root()` is non-zero.
    let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]);
    node.durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: xcr_primitives::AccountState::new(
                Amount::from_credits(10).unwrap(),
                xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
            ),
        })
        .expect("seed account");
    let real_prev_root = node
        .expected_zk_prev_state_root()
        .expect("non-zero ledger state_merkle_root");
    let dummy_prev_root = Hash32([0xAB; 32]);
    assert_ne!(real_prev_root, dummy_prev_root);

    let epoch = node.consensus.active_epoch;
    let worker = node.identity.local_address;
    let seed = node.consensus.active_epoch_seed;
    let tx_digests = vec![Hash32([0x51; 32]), Hash32([0x52; 32])];
    let dummy_proof = xcr_ponc::ZkFoldBatchProof::prove(
        epoch,
        worker,
        seed,
        dummy_prev_root,
        &tx_digests,
        0,
        None,
    )
    .expect("prove dummy-root ZK batch");
    assert!(
        dummy_proof.verify(),
        "proof is cryptographically self-valid"
    );
    let real_proof = xcr_ponc::ZkFoldBatchProof::prove(
        epoch,
        worker,
        seed,
        real_prev_root,
        &tx_digests,
        0,
        None,
    )
    .expect("prove real-root ZK batch");
    assert!(real_proof.verify());

    // 1. `on_gossip_zk_fold_batch_proof` MUST reject the dummy-root proof!
    let peer: SocketAddr = "127.0.0.1:41903".parse().expect("peer");
    node.on_gossip_zk_fold_batch_proof(
        peer,
        P2pMessage::GossipZkFoldBatchProof {
            proof: dummy_proof.clone(),
        },
    )
    .expect("handle dummy gossip");
    assert!(
        node.consensus.zk_batch_proofs.is_empty(),
        "node MUST reject ZK fold batch proof with mismatched dummy prev_state_root"
    );

    // 2. Direct node-layer `verify_seal_shares_with_zk_proofs_bound` MUST also reject dummy proof!
    let dummy_check = verify_seal_shares_with_zk_proofs_bound(
        &node.config.rules,
        epoch,
        &seed,
        None,
        Some(real_prev_root),
        &[],
        &[],
        0,
        std::slice::from_ref(&dummy_proof),
    );
    assert!(
        dummy_check.is_err(),
        "verify_seal_shares_with_zk_proofs_bound must reject dummy prev_state_root"
    );

    // 3. Genuine proof bound to `real_prev_root` IS accepted and cached by `on_gossip_zk_fold_batch_proof`
    //    once off-loop `CryptoVerifyPool` completes (`HI-25`).
    let real_digest = real_proof.transcript_digest();
    node.on_gossip_zk_fold_batch_proof(
        peer,
        P2pMessage::GossipZkFoldBatchProof { proof: real_proof },
    )
    .expect("handle real gossip");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !node.consensus.zk_batch_proofs.contains_key(&real_digest) && Instant::now() < deadline {
        node.drain_verified_work().expect("drain zk fold worker");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(node.consensus.zk_batch_proofs.contains_key(&real_digest));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves Task 6: legacy Stealth V1 (`AnnounceStealthOutput`) and V2 (`AnnounceStealthOutputV2`)
/// client RPCs route through Dandelion++ `private_relay` instead of immediate full-mesh
/// `broadcast_reliable`, and cancel cleanly when echoed back over gossip.
#[test]
fn fc1_dandelion_stem_routes_legacy_stealth_v1_and_v2_rpcs() {
    let dir = fresh_uncreated_dir("fc1_dandelion_v1v2");
    let mut node =
        build_mesh_node_state_with_options(fc1_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    let now = Instant::now();
    // Attach two ready peer sessions so `relay_local_gossip` chooses a single-hop Dandelion++ stem
    // peer and queues a pending fallback entry (instead of immediately broadcasting to both).
    let peer1: SocketAddr = "127.0.0.1:41911".parse().expect("peer1");
    let peer2: SocketAddr = "127.0.0.1:41912".parse().expect("peer2");
    node.peers
        .sessions
        .insert(peer1, fc1_synthetic_peer(Address([0x11; 32]), 1, now));
    node.peers
        .sessions
        .insert(peer2, fc1_synthetic_peer(Address([0x22; 32]), 2, now));

    let recipient = StealthKeypair::from_seed(&[0x31; 32]);
    let client: SocketAddr = "127.0.0.1:41919".parse().expect("client");

    // V1 stealth announcement RPC: fund stealth UTXO, announce via RPC, confirm pending stem!
    let (out_v1, _) = derive_stealth_output(&recipient.meta_address(), &[0x41; 32])
        .expect("derive v1 stealth output");
    node.durability
        .ledger
        .stealth_utxos
        .insert(out_v1.one_time_address, Amount::from_bits(1_000));
    node.rpc_announce_stealth_output(
        client,
        NodeRpcRequest::AnnounceStealthOutput {
            one_time_address: out_v1.one_time_address,
            ephemeral_pub: out_v1.ephemeral_pub,
            view_tag: out_v1.view_tag,
            kem_ciphertext: out_v1.kem_ciphertext.clone(),
        },
    )
    .expect("rpc v1");
    let mut v1_id = stealth_v3_meta_key(
        &out_v1.ephemeral_pub,
        out_v1.view_tag,
        &out_v1.kem_ciphertext,
    );
    v1_id.0[0] ^= 0x01;
    assert!(
        node.peers.private_relay.is_pending(&v1_id),
        "V1 AnnounceStealthOutput MUST route through Dandelion++ single-hop stem"
    );
    // Echo cancels pending Dandelion++ fallback.
    node.on_gossip_stealth_output(
        peer1,
        P2pMessage::GossipStealthOutput {
            one_time_address: out_v1.one_time_address,
            ephemeral_pub: out_v1.ephemeral_pub,
            view_tag: out_v1.view_tag,
            kem_ciphertext: out_v1.kem_ciphertext,
        },
    )
    .expect("echo v1");
    assert!(!node.peers.private_relay.is_pending(&v1_id));

    // V2 stealth announcement RPC (with empty memo triggering both V2 + V1 compat stem relays):
    let (out_v2, _) = derive_stealth_output(&recipient.meta_address(), &[0x42; 32])
        .expect("derive v2 stealth output");
    node.durability
        .ledger
        .stealth_utxos
        .insert(out_v2.one_time_address, Amount::from_bits(2_000));
    node.rpc_announce_stealth_output_v2(
        client,
        NodeRpcRequest::AnnounceStealthOutputV2 {
            one_time_address: out_v2.one_time_address,
            ephemeral_pub: out_v2.ephemeral_pub,
            view_tag: out_v2.view_tag,
            encrypted_memo: Vec::new(),
            kem_ciphertext: out_v2.kem_ciphertext.clone(),
        },
    )
    .expect("rpc v2");
    let v2_id = stealth_v3_meta_key(
        &out_v2.ephemeral_pub,
        out_v2.view_tag,
        &out_v2.kem_ciphertext,
    );
    let mut v2_compat_id = v2_id;
    v2_compat_id.0[0] ^= 0x01;
    assert!(
        node.peers.private_relay.is_pending(&v2_id),
        "V2 AnnounceStealthOutputV2 MUST route through Dandelion++ single-hop stem"
    );
    assert!(
        node.peers.private_relay.is_pending(&v2_compat_id),
        "V2 empty-memo V1 compat echo MUST use a distinct Dandelion++ stem entry"
    );
    node.on_gossip_stealth_output_v2(
        peer2,
        P2pMessage::GossipStealthOutputV2 {
            one_time_address: out_v2.one_time_address,
            ephemeral_pub: out_v2.ephemeral_pub,
            view_tag: out_v2.view_tag,
            encrypted_memo: Vec::new(),
            kem_ciphertext: out_v2.kem_ciphertext,
        },
    )
    .expect("echo v2");
    assert!(!node.peers.private_relay.is_pending(&v2_id));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves Task 7A (`ConsensusTx`): full `ConsensusTx` carrying `builder_tip`, `access_list`, and
/// `paymaster_voucher` is preserved untouched in `contract_ops`, broadcast as
/// `P2pMessage::ConsensusTxOp`, reserves BOTH payer and sponsor in `choose_seal_ops_at`, and
/// executes via `execute_consensus_tx_on_shard` during `run_sealed_contract_ops`.
#[test]
fn fc1_consensus_tx_executes_builder_tip_access_list_paymaster_and_broadcasts() {
    use xcr_codec::account_ref::AccountRef;
    use xcr_contracts::burn_receipts::sign_burn_receipt_with_fee;
    use xcr_contracts::consensus_tx::{
        BuilderTip, CONSENSUS_TX_VERSION_V1, ConsensusTx, consensus_chain_id_hash, opcodes,
    };
    use xcr_contracts::fee_sponsorship::{PaymasterVoucher, paymaster_voucher_digest};
    use xcr_contracts::keys::{account_keypair, sign_self_contained};
    use xcr_state_transition::consensus_dispatch::access_list_for_accounts;

    let dir = fresh_uncreated_dir("fc1_consensus_tx_full");
    let mut node =
        build_mesh_node_state_with_options(fc1_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    let chain = node.config.chain;
    let now_unix = 1_900_000_000u64;

    // Seed alice (payer), sponsor (paymaster), and builder (builder_tip recipient).
    let alice_seed = [0x61; 32];
    let mut alice = account_keypair(&alice_seed);
    let mut sponsor = account_keypair(&[0x62; 32]);
    let builder = account_keypair(&[0x63; 32]);
    for (kp, credits) in [(&alice, 10u128), (&sponsor, 10u128), (&builder, 1u128)] {
        let amt = Amount::from_credits(credits).unwrap();
        node.durability
            .ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(node.durability.ledger.latest_epoch.0 + 1),
                minted_emission: amt,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .expect("mint");
        node.durability
            .ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: xcr_primitives::AccountState::new(
                    amt,
                    xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
                ),
            })
            .expect("upsert");
    }

    // Build an inner `BurnWithReceipt` op (contract op) wrapped in a full `ConsensusTx` with
    // `access_list`, `builder_tip`, `paymaster_voucher`, and `outer_auth`.
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS * 64);
    let tip = Amount::from_bits(50_000);
    let burn_amt = 10_000u128;
    let salt = [0x88; 16];
    let (burner, burner_pubkey, burn_id, burn_sig) = sign_burn_receipt_with_fee(
        &chain,
        &alice_seed,
        None,
        burn_amt,
        "consensus-tx",
        fee,
        salt,
    )
    .expect("sign burn receipt");
    let inner_req = NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey,
        asset_id: None,
        amount_bits_or_units: burn_amt,
        memo: "consensus-tx".to_owned(),
        fee,
        salt,
        signature_bytes: burn_sig,
    };
    let mut ctx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        opcode: opcodes::OP_BURN_RECEIPTS,
        shard_id: 0,
        chain_id_hash: consensus_chain_id_hash(&chain),
        expiry_epoch: EpochId(node.consensus.active_epoch.0 + 10),
        fee_cap: fee.checked_add(tip).unwrap(),
        payload: inner_req.try_encode().expect("encode inner req"),
        access_list: Some(access_list_for_accounts(
            &[],
            &[alice.address(), sponsor.address(), builder.address()],
        )),
        builder_tip: Some(BuilderTip {
            recipient: AccountRef::Hash32(builder.address().0),
            amount: tip,
        }),
        paymaster_voucher: None,
        extensions: Vec::new(),
    };
    ctx.sign_outer_auth(&chain, &mut alice)
        .expect("sign outer auth pre-voucher");
    let target_id = ctx.try_paymaster_tx_id(&chain).expect("paymaster tx id");
    let mut voucher = PaymasterVoucher {
        sponsor: sponsor.address(),
        payer: alice.address(),
        nonce: 1,
        tx_id: target_id,
        token_id: Hash32::ZERO,
        max_token_fee: Amount::ZERO,
        max_xcr_fee: fee.checked_add(tip).unwrap(),
        expiry_epoch: EpochId(node.consensus.active_epoch.0 + 10),
        sponsor_sig: Vec::new(),
    };
    let vd = paymaster_voucher_digest(&chain, &voucher);
    voucher.sponsor_sig = sign_self_contained(&mut sponsor, vd.as_bytes());
    ctx.paymaster_voucher = Some(voucher);
    ctx.sign_outer_auth(&chain, &mut alice)
        .expect("sign outer auth with voucher");
    let tx_bytes = ctx.encode().expect("encode ConsensusTx");
    let op_id = xcr_p2p::rpc::consensus_tx_op_id(&chain, &tx_bytes).expect("consensus_tx_op_id");

    // Submit via `on_consensus_tx_op` (and confirm `P2pMessage::ConsensusTxOp` broadcast path!).
    let peer: SocketAddr = "127.0.0.1:41921".parse().expect("peer");
    let peer2: SocketAddr = "127.0.0.1:41922".parse().expect("peer2");
    let now = Instant::now();
    node.peers
        .sessions
        .insert(peer, fc1_synthetic_peer(Address([0x51; 32]), 5, now));
    node.peers
        .sessions
        .insert(peer2, fc1_synthetic_peer(Address([0x52; 32]), 6, now));
    node.on_consensus_tx_op(
        peer,
        P2pMessage::ConsensusTxOp {
            tx: tx_bytes.clone(),
        },
    )
    .expect("on_consensus_tx_op");
    let (held_bytes, is_ctx) = node
        .settlement
        .contract_ops
        .body_with_kind(&op_id)
        .expect("full ConsensusTx must be held by consensus_tx_op_id");
    assert!(is_ctx, "must preserve ConsensusTx envelope flag");
    assert_eq!(held_bytes, tx_bytes.as_slice());

    // Seal selection MUST include op_id and reserve BOTH alice AND sponsor!
    let (ops, reserves) = node.choose_seal_ops_at(now_unix);
    assert!(ops.contains(&op_id));
    let reserved_addrs: BTreeSet<Address> = reserves
        .account_nonce_pins
        .iter()
        .map(|(a, _)| *a)
        .collect();
    assert!(reserved_addrs.contains(&alice.address()));
    assert!(reserved_addrs.contains(&sponsor.address()));

    let builder_before = node.durability.ledger.accounts[&builder.address()]
        .state
        .balance;
    let sponsor_before = node.durability.ledger.accounts[&sponsor.address()]
        .state
        .balance;
    node.run_sealed_contract_ops(node.consensus.active_epoch, now_unix, &ops, &reserves)
        .expect("run_sealed_contract_ops");

    // Builder received `builder_tip`, sponsor paid `fee + tip` (minus access-list discount), and
    // receipt succeeded!
    let receipt = node
        .settlement
        .contract_ops
        .receipt(&op_id)
        .expect("stored receipt");
    assert!(
        matches!(
            receipt,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "expected accepted ConsensusTx receipt, got {receipt:?}"
    );
    assert_eq!(
        node.durability.ledger.accounts[&builder.address()]
            .state
            .balance,
        builder_before.checked_add(tip).unwrap(),
        "builder_tip must be credited to builder recipient"
    );
    assert!(
        node.durability.ledger.accounts[&sponsor.address()]
            .state
            .balance
            < sponsor_before,
        "paymaster sponsor must pay the sponsored fee + tip"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves Task 7B: end-to-end `RequestHolePunch` (tag 3) & `HolePunchRelay` (tag 88) initiation,
/// relay coordination, and bidirectional `HolePunchPlan` installation across 3 real `NodeState`s.
#[test]
fn fc1_hole_punch_request_and_relay_end_to_end() {
    let dir_a = fresh_uncreated_dir("fc1_hp_a");
    let dir_r = fresh_uncreated_dir("fc1_hp_r");
    let dir_b = fresh_uncreated_dir("fc1_hp_b");
    let mut node_a = build_mesh_node_state_with_options(
        fc1_devnet_cfg(dir_a.clone()),
        NodeRunOptions::default(),
    )
    .expect("node A");
    let mut node_r = build_mesh_node_state_with_options(
        fc1_devnet_cfg(dir_r.clone()),
        NodeRunOptions::default(),
    )
    .expect("node R");
    let mut node_b = build_mesh_node_state_with_options(
        fc1_devnet_cfg(dir_b.clone()),
        NodeRunOptions::default(),
    )
    .expect("node B");

    let addr_a = node_a.peers.actual_bind;
    let addr_r = node_r.peers.actual_bind;
    let addr_b = node_b.peers.actual_bind;
    let now = Instant::now();

    // Wire paired encrypted sessions: A <-> R and B <-> R (using matching bidirectional cipher keys).
    assert_ne!(node_a.identity.local_address, node_r.identity.local_address);
    assert_ne!(node_b.identity.local_address, node_r.identity.local_address);
    assert_ne!(node_a.identity.local_address, node_b.identity.local_address);
    let wire_pair = |left: &mut NodeState, right: &mut NodeState, seed: u8| {
        let l_addr = left.peers.actual_bind;
        let r_addr = right.peers.actual_bind;
        let k_lr = [seed; 32];
        let k_rl = [seed.wrapping_add(1); 32];
        let sid = Hash32([seed.wrapping_add(2); 32]);
        let l_peer = EstablishedPeer {
            address: right.identity.local_address,
            static_x25519: [seed; 32],
            session: Session::with_default_policy(SessionCipher::new(sid, k_lr, k_rl), now),
            last_heard: now,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: now,
            last_hello_sent: Some(now),
            since: now,
            outbound: true,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        };
        let r_peer = EstablishedPeer {
            address: left.identity.local_address,
            static_x25519: [seed.wrapping_add(3); 32],
            session: Session::with_default_policy(SessionCipher::new(sid, k_rl, k_lr), now),
            last_heard: now,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: now,
            last_hello_sent: Some(now),
            since: now,
            outbound: false,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        };
        left.peers.sessions.insert(r_addr, l_peer);
        right.peers.sessions.insert(l_addr, r_peer);
        left.peers.endpoint.mark_peer_authenticated(r_addr);
        right.peers.endpoint.mark_peer_authenticated(l_addr);
        left.peers
            .endpoint
            .set_peer_session_keys(r_addr, sid.0, true);
        right
            .peers
            .endpoint
            .set_peer_session_keys(l_addr, sid.0, false);
        assert!(right.peers.dht.upsert_peer(PeerDescriptor::new(
            left.identity.local_address,
            [seed.wrapping_add(3); 32],
            l_addr,
        )));
        right.peers.hole_punch_relay.register_peer(
            PeerDescriptor::new(
                left.identity.local_address,
                [seed.wrapping_add(3); 32],
                l_addr,
            ),
            xcr_p2p::NatTopology::EndpointIndependentCone {
                local_bind: l_addr,
                external_mapped: l_addr,
            },
        );
    };
    wire_pair(&mut node_a, &mut node_r, 0x20);
    wire_pair(&mut node_b, &mut node_r, 0x30);
    assert!(
        node_r
            .peers
            .dht
            .get_peer(&node_b.identity.local_address)
            .is_some()
    );

    // 1. Initiator A invokes production `request_nat_hole_punch` -> sends `RequestHolePunch` (tag 3)
    //    AND `HolePunchRelay` (tag 88) to relay R.
    assert!(node_a.request_nat_hole_punch(
        node_b.identity.local_address,
        &[node_r.identity.local_address]
    ));
    let mut rx_r = Vec::new();
    let deadline_r = Instant::now() + Duration::from_secs(15);
    while rx_r.len() < 2 && Instant::now() < deadline_r {
        if let Ok((src, pkt)) = node_r.peers.endpoint.recv_packet() {
            rx_r.push((src, pkt.frame));
        } else {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert!(
        rx_r.len() >= 2,
        "relay R must receive both RequestHolePunch and HolePunchRelay frames"
    );
    for (src, frame) in rx_r {
        assert_eq!(src, addr_a);
        assert_eq!(frame.channel, ChannelTag::P2pEncryptedMesh);
        node_r.on_mesh_frame(src, frame).expect("R handles frame");
    }
    assert!(
        node_r
            .peers
            .sessions
            .get(&addr_a)
            .unwrap()
            .session
            .highest_rx_nonce()
            >= 2,
        "relay R must decrypt both RequestHolePunch and HolePunchRelay frames"
    );
    assert!(
        node_r
            .peers
            .sessions
            .get(&addr_a)
            .unwrap()
            .session
            .packets_since_rekey()
            >= 2,
        "relay R must emit both HolePunchRendezvous and HolePunchRelay back to node_a"
    );
    assert!(
        node_r
            .peers
            .sessions
            .get(&addr_b)
            .unwrap()
            .session
            .packets_since_rekey()
            >= 2,
        "relay R must emit both HolePunchRendezvous and HolePunchRelay to node_b"
    );

    // 2. Both A and B receive the relayed coordination messages from R and install verified
    //    `pending_hole_punch_plans` pointing at each other!
    for (label, peer_node, expected_target) in [
        ("node_a", &mut node_a, addr_b),
        ("node_b", &mut node_b, addr_a),
    ] {
        let mut handled = 0usize;
        let deadline_peer = Instant::now() + Duration::from_secs(15);
        while handled < 2 && Instant::now() < deadline_peer {
            if let Ok((src, pkt)) = peer_node.peers.endpoint.recv_packet() {
                if src == addr_r && pkt.frame.channel == ChannelTag::P2pEncryptedMesh {
                    peer_node
                        .on_mesh_frame(src, pkt.frame)
                        .expect("peer handles relayed coordination");
                    handled += 1;
                }
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert!(
            handled >= 2,
            "{label} must receive relayed HolePunchRendezvous + HolePunchRelay messages (got {handled}, rx_nonce={}, queue_stats={:?}, has_plan={})",
            peer_node
                .peers
                .sessions
                .get(&addr_r)
                .map_or(0, |p| p.session.highest_rx_nonce()),
            peer_node.peers.endpoint.receive_queue_stats(),
            peer_node
                .peers
                .pending_hole_punch_plans
                .contains_key(&expected_target),
        );
        assert!(
            peer_node
                .peers
                .pending_hole_punch_plans
                .contains_key(&expected_target),
            "{label} must install verified HolePunchPlan targeting {expected_target}"
        );
    }
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_r);
    let _ = fs::remove_dir_all(&dir_b);
}

/// Proves Task 7C (`IFR-06`): a 0-XCR user registers both an account (`SponsoredRegisterAccount`,
/// tag 221) and a handle (`SponsoredRegisterOrTransferHandle`, tag 222) through live
/// `NodeState::on_client_rpc` -> `choose_seal_ops_at` -> `run_sealed_contract_ops`, paid 100% by
/// a sponsor's signed `SponsoredFeeVoucherWire`.
#[test]
fn fc1_ifr06_zero_xcr_user_sponsored_account_and_handle_via_node_rpc() {
    use xcr_contracts::account_registration::sign_account_registration;
    use xcr_contracts::handles::handle_register_digest;
    use xcr_contracts::keys::{account_keypair, sign_self_contained};
    use xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire;

    let dir = fresh_uncreated_dir("fc1_ifr06_node");
    let mut node =
        build_mesh_node_state_with_options(fc1_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    let chain = node.config.chain;
    let now_unix = current_unix_secs();

    // Fund sponsor account only; new_user starts with 0 XCR and does not even exist yet!
    let mut sponsor = account_keypair(&[0x91; 32]);
    let user_seed = [0x92; 32];
    let mut new_user = account_keypair(&user_seed);
    let sponsor_start = Amount::from_credits(100).unwrap();
    node.durability
        .ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(node.durability.ledger.latest_epoch.0 + 1),
            minted_emission: sponsor_start,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .expect("mint");
    node.durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: sponsor.address(),
            public_key: sponsor.public_key(),
            state: xcr_primitives::AccountState::new(sponsor_start, sponsor_start),
        })
        .expect("seed sponsor");

    let client: SocketAddr = "127.0.0.1:41939".parse().expect("client");
    let limit = xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;
    let (user_addr, user_pk, reg_sig) =
        sign_account_registration(&chain, &user_seed, limit, Amount::ZERO);
    let voucher_acct = SponsoredFeeVoucherWire::sign(
        &chain,
        &mut sponsor,
        user_addr,
        Amount::from_credits(5).unwrap().bits(),
        now_unix + 3_600,
        [0x11; 16],
    )
    .expect("sign account sponsor voucher");

    // 1. Tag 221: `SponsoredRegisterAccount` for 0-XCR `new_user`.
    let acct_req = NodeRpcRequest::SponsoredRegisterAccount {
        address: user_addr,
        public_key: user_pk,
        daily_limit: limit,
        grant_from_miner: Amount::ZERO,
        signature: reg_sig,
        sponsor_voucher_bytes: voucher_acct.try_encode().expect("encode account voucher"),
    };
    let acct_raw = acct_req.try_encode().expect("encode tag 221");
    let acct_op_id = xcr_p2p::contract_op_id(&acct_raw);
    node.on_client_rpc(
        client,
        WireFrame {
            channel: ChannelTag::ClientRpcRequest,
            payload: acct_raw,
        },
    )
    .expect("rpc tag 221");
    assert!(node.settlement.contract_ops.contains_held(&acct_op_id));

    let (ops1, res1) = node.choose_seal_ops_at(now_unix);
    assert!(ops1.contains(&acct_op_id));
    node.run_sealed_contract_ops(node.consensus.active_epoch, now_unix, &ops1, &res1)
        .expect("seal tag 221");
    assert_eq!(
        node.durability.ledger.accounts[&user_addr].state.balance,
        Amount::ZERO,
        "0-XCR user account must be created with 0 balance"
    );
    assert!(
        node.durability.ledger.accounts[&sponsor.address()]
            .state
            .balance
            < sponsor_start
    );

    // 2. Tag 222: `SponsoredRegisterOrTransferHandle` for that same 0-XCR `new_user`!
    let handle = "zero_xcr_alice".to_owned();
    let handle_fee = Amount::from_credits(2).unwrap();
    let handle_salt = [0x94; 16];
    let handle_tx_id =
        handle_register_digest(&chain, &handle, &user_addr, "", handle_fee, &handle_salt);
    let handle_sig = sign_self_contained(&mut new_user, handle_tx_id.as_bytes());
    let voucher_handle = SponsoredFeeVoucherWire::sign(
        &chain,
        &mut sponsor,
        user_addr,
        handle_fee.bits(),
        now_unix + 3_600,
        [0x33; 16],
    )
    .expect("sign handle sponsor voucher");
    let handle_req = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
        is_transfer: false,
        tx_id: handle_tx_id,
        normalized_name: handle.clone(),
        actor: user_addr,
        actor_pubkey: user_pk,
        target_owner: user_addr,
        stealth_uri: String::new(),
        fee: handle_fee,
        salt: handle_salt,
        signature_bytes: handle_sig,
        sponsor_voucher_bytes: voucher_handle.try_encode().expect("encode handle voucher"),
    };
    let handle_raw = handle_req.try_encode().expect("encode tag 222");
    let handle_op_id = xcr_p2p::contract_op_id(&handle_raw);
    let sponsor_mid = node.durability.ledger.accounts[&sponsor.address()]
        .state
        .balance;
    node.on_client_rpc(
        client,
        WireFrame {
            channel: ChannelTag::ClientRpcRequest,
            payload: handle_raw,
        },
    )
    .expect("rpc tag 222");
    assert!(node.settlement.contract_ops.contains_held(&handle_op_id));

    let (ops2, res2) = node.choose_seal_ops_at(now_unix + 10);
    assert!(ops2.contains(&handle_op_id));
    node.run_sealed_contract_ops(node.consensus.active_epoch, now_unix + 10, &ops2, &res2)
        .expect("seal tag 222");

    let handle_receipt = node
        .settlement
        .contract_ops
        .receipt(&handle_op_id)
        .expect("handle receipt");
    assert!(
        matches!(
            handle_receipt,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "expected accepted sponsored handle receipt, got {handle_receipt:?}"
    );
    assert_eq!(
        node.durability.ledger.handles.get(&handle).map(|h| h.owner),
        Some(user_addr)
    );
    assert_eq!(
        node.durability.ledger.accounts[&user_addr].state.balance,
        Amount::ZERO
    );
    assert!(
        node.durability.ledger.accounts[&sponsor.address()]
            .state
            .balance
            < sponsor_mid
    );
    let _ = fs::remove_dir_all(&dir);
}
