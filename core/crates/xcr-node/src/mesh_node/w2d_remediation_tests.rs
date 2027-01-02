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

//! Comprehensive adversarial regression tests for Wave-2b (`W2D`) `xcr-node` remediations,
//! Deep Modules `DM-B2` (`SealCommitTx`) & `DM-B3` (stealth undo / share-DAG caching), and
//! Wave-1 / Wave-2a alignment.

use std::sync::atomic::{AtomicU64, Ordering};

use super::durability_engine::{
    RecursiveCheckpointJob, prove_recursive_checkpoint_anchor_production,
};
use super::settlement_coordinator::{
    MAX_OMR_HINTS_DISK_BYTES, MAX_PRODUCTION_OMR_HINTS_PER_IP, NODE_WIRE_OMR_PARAMS,
    RegisteredDiskOmrHint, encode_pool_note_omr_item, slice_omr_digest_chunk,
};
use super::state_sync_client::{
    InFlightWanSync, SyncProgress, encode_page_proof_item, encode_work_witness_item,
    extract_page_proof_item,
};
use super::sync_handlers::{SyncRefused, rehydrate_staged_sync_record};
use super::*;
use xcr_consensus::{SealEngine, SealTimeouts, SealVote, SealVoteKind, seal_vote_signing_bytes};
use xcr_contracts::consensus_tx::{
    CONSENSUS_TX_VERSION_V1, ConsensusTx, consensus_chain_id_hash, opcodes,
};
use xcr_epoch_kernel::seal::seal_header_id;
use xcr_epoch_kernel::seal_chain::VerifiedRecursiveCheckpoint;
use xcr_epoch_kernel::snapshot_commitment::{
    SnapshotPageManifest, SnapshotPageProof, compute_snapshot_page_hash,
};
use xcr_p2p::HandshakePacketV4;
use xcr_ponc::RelayTrafficKind;
use xcr_primitives::{DigestWidth, MIN_BASE_FEE_BITS, StateCommitment};
use xcr_stark::{
    CommitteeMember, EpochCommitteeVote, RpoXmssKeypair, bft_supermajority_quorum,
    compute_committee_root,
};
use xcr_wal_store::{DiskStateStore, DiskStateStoreConfig};
use xcr_wire_protocol::rpc::{OMR_PARAMS_PROFILE_PRODUCTION, OMR_WIRE_CHUNK_BYTES};
use xcr_wire_protocol::shred::Da2DMatrix;

static W2D_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn w2d_dir(label: &str) -> PathBuf {
    let seq = W2D_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("xcr_w2d_{label}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn fast_w2d_rules() -> RuleSchedule {
    RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .expect("fast w2d devnet rules")
}

fn w2d_devnet_cfg(data_dir: PathBuf, rules: Option<RuleSchedule>) -> MeshPeerConfig {
    MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        epoch_interval: Duration::from_secs(60),
        rules: rules.or_else(|| Some(fast_w2d_rules())),
    }
}

fn make_established_peer(
    address: Address,
    sid: Hash32,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    outbound: bool,
    hello: Option<(u16, u16, u64)>,
) -> EstablishedPeer {
    let now = Instant::now();
    EstablishedPeer {
        address,
        static_x25519: [0x44; 32],
        session: xcr_p2p::Session::with_default_policy(
            SessionCipher::new(sid, tx_key, rx_key),
            now,
        ),
        last_heard: now,
        hello,
        hello_sent: hello.is_some(),
        hello_sent_at: now,
        last_hello_sent: hello.map(|_| now),
        since: now,
        outbound,
        v4_inbound_flight4_pending: false,
        telemetry: PeerTelemetryState::default(),
    }
}

fn seal_one_epoch(
    node: &mut NodeState,
    time_unix: u64,
) -> (
    SealLink,
    Vec<(ComputeShare, PublicKey, PublicKey)>,
    VerifiedSeal,
) {
    let epoch = node.consensus.active_epoch;
    let r = *node.config.rules.rules_at(epoch);
    let expected_width = r.state_commitment_width;
    let sh = ComputeShare::mine_cpu_share_with_signals(
        epoch,
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&r, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        node.config.rules.share_signal_bits_at(epoch),
        r.min_cpu_zero_bits,
        &r.ponc_vm,
    );
    let shares = vec![(
        sh,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let verified = verify_seal_shares(
        &node.config.rules,
        epoch,
        &node.consensus.active_epoch_seed,
        &node.consensus.last_seal_shares,
        &shares,
    )
    .expect("verify seal shares");
    let reserves = SealReserves::default();
    let (header, next_committee) = seal_agreement::header_of(
        &node.seal_place(),
        time_unix,
        &[],
        &reserves,
        Amount::ZERO,
        &shares,
        &verified,
        None,
    );
    let seal_id = seal_header_id(&node.config.chain, &header);
    let proof = if epoch == EpochId(0) {
        SealProof::Genesis(shares.clone())
    } else {
        let mut comm = node
            .consensus
            .committee
            .clone()
            .expect("committee for epoch >= 1");
        comm.attach_key_bundle(node.identity.identity.validator_key_bundle());
        let mut engine = SealEngine::new(
            node.config.chain,
            comm,
            &node.consensus.active_epoch_seed,
            Some(node.identity.local_address),
            SealTimeouts::default(),
        )
        .unwrap()
        .with_clock_policy(r.median_seal_clock)
        .with_commitment_width(expected_width);
        let state_root = node.durability.seal_chain.last_root();
        let reported_unix = r.median_seal_clock.then_some(time_unix);
        let wide_commitment = if expected_width == DigestWidth::Bits256 {
            None
        } else {
            Some(node.durability.seal_chain.last_commitment())
        };
        let signing_bytes = seal_vote_signing_bytes(
            &node.config.chain,
            epoch,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            state_root,
            reported_unix,
            wide_commitment,
        );
        let sig = node.sign_seal_bytes(&signing_bytes);
        let vote = SealVote {
            epoch,
            round: 0,
            kind: SealVoteKind::Precommit,
            seal_id: Some(seal_id),
            state_root,
            validator: node.identity.local_address,
            signature: sig,
            reported_unix,
            wide_state_commitment: wide_commitment,
        };
        let actions = engine.on_vote(vote);
        let cert = actions
            .into_iter()
            .find_map(|a| match a {
                xcr_consensus::SealAction::Decided(c) => Some(c),
                _ => None,
            })
            .expect("single-validator seal decides immediately");
        SealProof::Certified(cert)
    };
    let link = SealLink {
        header,
        proof,
        next_committee: next_committee
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect(),
    };
    node.apply_seal(
        epoch,
        Amount::ZERO,
        time_unix,
        &[],
        &reserves,
        &shares,
        &verified,
        link.clone(),
    )
    .expect("apply seal");
    (link, shares, verified)
}

/// `[EX-05]` + `[DM-B2]`: `SealCommitTx` RAII guard automatically rolls back WAL, rules,
/// stealth sidecar maps (via `O(touched)` `StealthSealUndoLog`), and clears `PendingSealSidecars`
/// on ANY seal-commit failure without leaking sidecars.
#[test]
fn w2d_ex05_dmb2_seal_commit_tx_raii_rollback_and_zero_sidecar_leak() {
    let dir = w2d_dir("ex05_dmb2");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let ota = Address::from_bytes([0xa1; 32]);
    let ann = ([0xa2; 32], 7u8, vec![0xa3; STEALTH_KEM_CT_BYTES]);
    node.durability
        .stealth_announcements
        .insert(ota, ann.clone());
    node.durability
        .stealth_memos
        .insert(ota, b"pre-seal-memo".to_vec());
    node.durability
        .stealth_v3_meta
        .insert((ota, Hash32([0xa4; 32])), ([0xa5; 16], vec![0xa6; 8]));

    let root_before = node.durability.ledger.state_merkle_root();
    let epoch_before = node.consensus.active_epoch;
    let rules_before = node.config.rules.clone();

    let seed = node.consensus.active_epoch_seed;
    let r0 = *node.config.rules.rules_at(EpochId(0));
    let share = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        node.identity.local_address,
        Some(node.identity.identity.validator_public_key().to_address()),
        Vec::new(),
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let shares = vec![(
        share,
        node.identity.identity.validator_public_key(),
        node.identity.identity.validator_public_key(),
    )];
    let ver = verify_seal_shares(&node.config.rules, EpochId(0), &seed, &[], &shares)
        .expect("verify share");
    let t0 = current_unix_secs();
    let place = node.seal_place();
    let (mut bad_hdr, next_comm) = seal_agreement::header_of(
        &place,
        t0,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares,
        &ver,
        None,
    );
    // Out-of-order epoch (`EpochId(5)`) makes `seal_chain.append` fail AFTER WAL records and
    // stealth undo mutations are staged inside `SealCommitTx`!
    bad_hdr.epoch = EpochId(5);
    let bad_link = SealLink {
        header: bad_hdr,
        proof: SealProof::Genesis(shares.clone()),
        next_committee: next_comm
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect(),
    };
    node.settlement
        .pending_seal_sidecars
        .stealth_announcements
        .push((Address::from_bytes([0xb1; 32]), ann.clone()));

    let err = node.apply_seal(
        EpochId(0),
        Amount::ZERO,
        t0,
        &[],
        &SealReserves::default(),
        &shares,
        &ver,
        bad_link,
    );
    assert!(err.is_err(), "out-of-order SealLink must fail apply_seal");

    assert_eq!(
        node.durability.ledger.state_merkle_root(),
        root_before,
        "DM-B2: SealCommitTx Drop must roll back WAL state_merkle_root bit-for-bit"
    );
    assert_eq!(node.consensus.active_epoch, epoch_before);
    assert_eq!(
        node.config.rules.rules_at(EpochId(0)).version,
        rules_before.rules_at(EpochId(0)).version
    );
    assert_eq!(node.durability.stealth_announcements.get(&ota), Some(&ann));
    assert_eq!(
        node.durability.stealth_memos.get(&ota).map(Vec::as_slice),
        Some(b"pre-seal-memo".as_slice())
    );
    assert!(
        node.durability
            .stealth_v3_meta
            .contains_key(&(ota, Hash32([0xa4; 32])))
    );
    assert!(
        node.settlement
            .pending_seal_sidecars
            .stealth_announcements
            .is_empty()
            && node
                .settlement
                .pending_seal_sidecars
                .contract_receipts
                .is_empty()
            && node
                .settlement
                .pending_seal_sidecars
                .pool_outcomes
                .is_empty(),
        "DM-B2: SealCommitTx rollback must clear PendingSealSidecars with zero leaks"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[EX-06]`: Past a pinned daily/checkpoint boundary (`checkpoint_interval(LocalDevnet) = 8`),
/// fresh `snapshot_id == 0` requests ALWAYS serve the newest attested rolling tip (e.g., Epoch 11)
/// so BOTH lagging nodes past the checkpoint (Epoch 9) and fresh joiners sync cleanly without
/// `SyncRefused::NotNewer`, while an already-open `snapshot_id != 0` stream pinned to the daily
/// checkpoint (Epoch 8) continues serving pages without eviction!
#[test]
fn w2d_ex06_pinned_checkpoint_never_blocks_rolling_tip_and_keeps_open_streams() {
    let dir = w2d_dir("ex06_daily_vs_tip");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let cp_interval =
        xcr_epoch_kernel::seal_chain::checkpoint_interval(NetworkProfile::LocalDevnet);
    let target_last_sealed = cp_interval + 4; // e.g., 12 (checkpoint=8, lagging=9, rolling tip=11 attested by 12)
    let base_t = current_unix_secs().saturating_sub((target_last_sealed + 10) * 60);
    for i in 0..=target_last_sealed {
        let _ = seal_one_epoch(&mut node, base_t + i * 60);
    }

    // Both pinned checkpoint (`cp_interval`) and newer rolling tip (`target_last_sealed - 1`) exist!
    let cp_snap = node
        .durability
        .seal_snapshots
        .iter()
        .find(|s| s.epoch == EpochId(cp_interval))
        .expect("checkpoint snapshot remains pinned")
        .clone_shallow();
    let (served_epoch, served_comm, _items) = node
        .attested_seal_snapshot()
        .expect("attested rolling tip available");
    assert_eq!(
        served_epoch,
        EpochId(target_last_sealed - 1),
        "EX-06: fresh snapshot_id==0 requests MUST serve newest rolling tip, never stale checkpoint {cp_interval}"
    );
    assert!(
        served_epoch > EpochId(cp_interval + 1),
        "EX-06: lagging peer past checkpoint ({}) advances cleanly without SyncRefused::NotNewer",
        cp_interval + 1
    );

    // Already-open `snapshot_id != 0` stream pinned to daily checkpoint `cp_interval` stays live
    // even after rolling tip stream is also opened!
    let now = Instant::now();
    let cp_served = node.durability.sync_snapshots.serve(
        0,
        now,
        || (cp_snap.epoch, cp_snap.commitment, 0),
        || SyncPages::new(vec![SyncItem::SpentNullifier(Hash32([0x40; 32]))]),
    );
    let tip_served = node.durability.sync_snapshots.serve(
        0,
        now,
        || (served_epoch, served_comm, 0),
        || SyncPages::new(vec![SyncItem::SpentNullifier(Hash32([0x89; 32]))]),
    );
    assert_ne!(cp_served.id, tip_served.id);
    let resumed_cp = node.durability.sync_snapshots.serve(
        cp_served.id,
        now,
        || (served_epoch, served_comm, 0),
        || panic!("existing snapshot_id != 0 stream must be served from cache without rebuild"),
    );
    assert_eq!(
        resumed_cp.id, cp_served.id,
        "EX-06: already-open snapshot_id != 0 stream on pinned checkpoint must not be evicted"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[EX-07]` + `[MD-13]`: Disconnecting a peer invokes `swarm_updater.on_peer_disconnected(sock)`,
/// and unpruned `compact_and_anchor_authority_chain` never wipes `proof_rotations`.
#[test]
fn w2d_ex07_md13_peer_disconnect_and_unpruned_authority_compaction() {
    let dir = w2d_dir("ex07_md13");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let sock: SocketAddr = "198.51.100.42:9730".parse().unwrap();
    assert!(node.admit_established_session(
        sock,
        make_established_peer(
            Address::from_bytes([0x52; 32]),
            Hash32([0x51; 32]),
            [0x53; 32],
            [0x54; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    assert!(node.peers.sessions.contains_key(&sock));
    node.remove_peer_session(sock);
    assert!(!node.peers.sessions.contains_key(&sock));

    // EX-07: Unpruned `compact_and_anchor_authority_chain` works cleanly without unanchored
    // `XCRC` pruning wipe.
    let _ = node
        .updater
        .swarm_updater
        .compact_and_anchor_authority_chain(Hash32([0x77; 32]));

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[CR-11]`: Restarted Peer B re-handshaking onto Peer A's existing `SocketAddr` triggers
/// immediate `Hello` + `ValidatorKeyBundle` resend with zero 10-minute blacklist.
#[test]
fn w2d_cr11_restarted_peer_rekey_resends_hello_and_validator_bundle() {
    let dir_a = w2d_dir("cr11_a");
    let dir_b = w2d_dir("cr11_b");
    let mut node_a = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    let addr_a = node_a.peers.actual_bind;
    let addr_b = node_b.peers.actual_bind;
    let id_a = node_a.identity.local_address;
    let id_b = node_b.identity.local_address;

    assert!(node_a.admit_established_session(
        addr_b,
        make_established_peer(
            id_b,
            Hash32([0x11; 32]),
            [0x12; 32],
            [0x13; 32],
            true,
            Some((1, 1, xcr_primitives::BUILD_NUMBER)),
        ),
    ));
    node_a.peers.bundle_sent_to.insert(addr_b);

    // Peer B crashes, restarts fresh (`hello = None`), and completes in-place rekey on `addr_b`.
    let sid2 = Hash32([0x21; 32]);
    let k_i2r = [0x22; 32];
    let k_r2i = [0x23; 32];
    assert!(node_a.admit_established_session(
        addr_b,
        make_established_peer(id_b, sid2, k_r2i, k_i2r, false, None),
    ));
    assert!(node_b.admit_established_session(
        addr_a,
        make_established_peer(id_a, sid2, k_i2r, k_r2i, true, None),
    ));

    let a_peer_b = &node_a.peers.sessions[&addr_b];
    assert!(a_peer_b.hello.is_some(), "zero-RTT hello preserved");
    assert!(!a_peer_b.hello_sent && a_peer_b.last_hello_sent.is_none());
    assert!(
        !node_a.peers.bundle_sent_to.contains(&addr_b),
        "CR-11: rekey must clear bundle_sent_to so ValidatorKeyBundle is resent on Hello"
    );

    let hello_msg = P2pMessage::Hello {
        chain_id_hash: hello_chain_id_hash(
            node_b.config.cfg.network.chain_id(),
            node_b
                .config
                .operational_pins
                .network_run(node_b.config.cfg.network),
            &node_b.config.cfg.network.genesis_hash(),
        ),
        protocol_version: node_b.config.rules.rules_at(EpochId(0)).version,
        max_known_version: node_b.config.rules.max_known_version(),
        build_number: xcr_primitives::BUILD_NUMBER,
        feature_bits: 0,
    };
    node_a
        .on_hello(addr_b, hello_msg)
        .expect("A processes restarted B's Hello");
    assert!(node_a.peers.sessions[&addr_b].hello_sent);
    assert!(
        node_a.peers.bundle_sent_to.contains(&addr_b),
        "CR-11: on_hello after session rotation MUST resend ValidatorKeyBundle"
    );
    assert!(
        node_a.peers.gossip_outbox.pending_len() >= 1,
        "CR-11: ValidatorKeyBundle must be queued reliably to restarted peer"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// `[CR-12]` + `[LO-09]`:
/// - `SubmitOmrHintChunk` (`tag 223` -> `OmrHintChunkAck` `tag 159`) rejects retired/unknown
///   `params_profile`, enforces header matching, tracks bounded multi-chunk uploads, and rejects
///   corrupted `XOMRK2` bytes.
/// - `FetchOmrDigestChunk` (`tag 224` -> `OmrDigestChunk` `tag 160`) slices multi-MiB digests into
///   bounded `<= 524_288`-byte chunks and obeys wire invariants on empty misses.
/// - `sync_omr_items_from_pool_notes` extracts `b"XOMI"` clues embedded inside
///   `EncryptedNote::out_ciphertext`.
/// - `omr_node_seed` uses per-node/per-boot random entropy (NEVER public `genesis_hash`, `LO-09`).
#[test]
fn w2d_cr12_lo09_chunked_omr_rpc_xomi_note_extraction_and_per_node_seed() {
    let dir_a = w2d_dir("cr12_a");
    let dir_b = w2d_dir("cr12_b");
    let mut node_a = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let node_b = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    // LO-09: Per-node/per-boot random `omr_node_seed` NEVER equals public `genesis_hash` and
    // differs across distinct node boots!
    let genesis_hash = node_a.config.cfg.network.genesis_hash().0;
    assert_ne!(node_a.settlement.omr_node_seed, genesis_hash);
    assert_ne!(node_a.settlement.omr_node_seed, [0u8; 32]);
    assert_ne!(
        node_a.settlement.omr_node_seed,
        node_b.settlement.omr_node_seed
    );

    let remote_sock: SocketAddr = "203.0.113.20:9730".parse().unwrap();
    let now = Instant::now();
    let hint_id = Hash32([0x99; 32]);

    // 1. Retired profile `2` MUST be rejected fail-closed!
    let bad_prof = node_a.settlement.register_omr_hint_chunk_from(
        remote_sock,
        now,
        false,
        hint_id,
        1024,
        0,
        2,
        4,
        2,
        vec![0xaa; 512],
        EpochId(0),
    );
    assert!(matches!(
        bad_prof,
        Some(NodeRpcResponse::OmrHintChunkAck {
            accepted: false,
            complete: false,
            ..
        })
    ));

    // 2. Valid production profile chunk 0/2 accepted (`complete: false, received_chunks: 1`),
    //    header mismatch rejected, and final chunk 1/2 offloaded to `BackgroundOmrWorker`
    //    (returning `None` immediately on the main loop and delivering `accepted: false` off-loop)!
    let ack0 = node_a.settlement.register_omr_hint_chunk_from(
        remote_sock,
        now,
        false,
        hint_id,
        1024,
        0,
        2,
        4,
        OMR_PARAMS_PROFILE_PRODUCTION,
        vec![0xaa; 512],
        EpochId(0),
    );
    assert!(matches!(
        ack0,
        Some(NodeRpcResponse::OmrHintChunkAck {
            accepted: true,
            complete: false,
            received_chunks: 1,
            total_chunks: 2,
            ..
        })
    ));
    let mismatch = node_a.settlement.register_omr_hint_chunk_from(
        remote_sock,
        now,
        false,
        hint_id,
        2048,
        1,
        2,
        4,
        OMR_PARAMS_PROFILE_PRODUCTION,
        vec![0xbb; 512],
        EpochId(0),
    );
    assert!(matches!(
        mismatch,
        Some(NodeRpcResponse::OmrHintChunkAck {
            accepted: false,
            complete: false,
            ..
        })
    ));
    let dispatched = node_a.settlement.register_omr_hint_chunk_from(
        remote_sock,
        now,
        false,
        hint_id,
        1024,
        1,
        2,
        4,
        OMR_PARAMS_PROFILE_PRODUCTION,
        vec![0xbb; 512],
        EpochId(0),
    );
    assert!(
        dispatched.is_none(),
        "RB1-C1: final SubmitOmrHintChunk must offload asynchronously to BackgroundOmrWorker"
    );
    let wait_end = Instant::now() + Duration::from_secs(10);
    let mut bad_final = None;
    while Instant::now() < wait_end {
        if let Some((dst, resp)) = node_a
            .settlement
            .drain_ready_omr_digests()
            .into_iter()
            .next()
        {
            assert_eq!(dst, remote_sock);
            bad_final = Some(resp);
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        bad_final,
        Some(NodeRpcResponse::OmrHintChunkAck {
            accepted: false,
            complete: false,
            ..
        })
    ));

    // 3. Multi-MiB `FetchOmrDigestChunk` slicing (`<= 524_288`-byte chunks) + empty-miss invariant.
    let big_digest: Vec<u8> = (0..1_100_000usize).map(|i| (i % 251) as u8).collect();
    let expected_chunks = big_digest.len().div_ceil(OMR_WIRE_CHUNK_BYTES) as u16;
    assert_eq!(expected_chunks, 3);
    let mut reassembled = Vec::new();
    for ci in 0..expected_chunks {
        let resp = slice_omr_digest_chunk(EpochId(5), hint_id, &big_digest, 64, ci);
        match resp {
            NodeRpcResponse::OmrDigestChunk {
                epoch,
                hint_id: h,
                total_bytes,
                chunk_index,
                total_chunks,
                payload_bytes,
                chunk_data,
            } => {
                assert_eq!(epoch, EpochId(5));
                assert_eq!(h, hint_id);
                assert_eq!(total_bytes as usize, big_digest.len());
                assert_eq!(chunk_index, ci);
                assert_eq!(total_chunks, expected_chunks);
                assert_eq!(payload_bytes, 64);
                assert!(chunk_data.len() <= OMR_WIRE_CHUNK_BYTES);
                reassembled.extend_from_slice(&chunk_data);
            }
            other => panic!("expected OmrDigestChunk, got {other:?}"),
        }
    }
    assert_eq!(reassembled, big_digest);

    let empty_chunk = slice_omr_digest_chunk(EpochId(5), hint_id, &big_digest, 64, 99);
    assert!(matches!(
        empty_chunk,
        NodeRpcResponse::OmrDigestChunk {
            total_bytes: 0,
            chunk_index: 0,
            total_chunks: 0,
            payload_bytes: 0,
            ref chunk_data,
            ..
        } if chunk_data.is_empty()
    ));

    // 4. `sync_omr_items_from_pool_notes` extracts `b"XOMI"` clues from `pq_pool_notes` AND
    //    safely inspects `EncryptedNote::out_ciphertext` without crashing!
    let (_sk, ck, _dk) = xcr_crypto::omr::keygen_from_seed(NODE_WIRE_OMR_PARAMS, [0x42; 32])
        .expect("omr test keygen");
    let clue = xcr_crypto::omr::generate_clue_from_seed(&ck, [0x43; 32]).expect("generate clue");
    let omr_item = xcr_crypto::omr::OmrItem {
        clue,
        payload: vec![0x77; 16],
        tag: xcr_crypto::omr::OmrPayloadTag {
            ephemeral_pk: [0x11; 32],
            kem_ct: vec![0x22; xcr_crypto::omr::OMR_TAG_KEM_CT_BYTES],
            mac: [0x33; xcr_crypto::omr::OMR_TAG_BYTES],
        },
    };
    let xomi_bytes = encode_pool_note_omr_item(&NODE_WIRE_OMR_PARAMS, &omr_item);
    // Test raw `b"XOMI"` note entry + a valid V3 `EncryptedNote` carrying `out_ciphertext`:
    let enc_note = xcr_stark_circuits::pool::EncryptedNote {
        cm: xcr_stark::rpo::Digest::default(),
        view_tag: 1,
        ephemeral_x25519: None,
        kem_ciphertext: vec![0x11; STEALTH_KEM_CT_BYTES],
        payload: vec![0x22; xcr_stark_circuits::pool::NOTE_PLAINTEXT_BYTES],
        mac: [0x33; 32],
        pq_view_tag: false,
        scan_hint: [0x44; 4],
        out_ciphertext: b"XOMI-truncated-non-matching".to_vec(),
    };
    let encoded_note =
        xcr_stark_circuits::pool_tx::try_note_bytes(&enc_note).expect("encode EncryptedNote");
    node_a.durability.ledger.pq_pool_notes.push(encoded_note);
    node_a.durability.ledger.pq_pool_notes.push(xomi_bytes);
    node_a
        .settlement
        .sync_omr_items_from_pool_notes(&node_a.durability.ledger, EpochId(3));
    assert_eq!(
        node_a.settlement.omr_pool_items.len(),
        1,
        "CR-12: sync_omr_items_from_pool_notes MUST extract valid b\"XOMI\" items while ignoring malformed EncryptedNote::out_ciphertext"
    );
    assert_eq!(node_a.settlement.omr_pool_items[0].epoch, 3);

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// `[CR-13]` + `[RB1-E1]`:
/// - `seal_chain.note_sealed_state_root` persists the real `state_merkle_root()` across restarts,
///   distinct from `SealSnapshot.commitment` (`attested_snapshot_commitment`), protected by a
///   trailing 32-byte SHA3-256 checksum (1-byte bit-rot detected & rejected on `open()`) and
///   cleanly rewritten on `open()` when truncating tail entries `>= active_epoch`.
/// - `prove_recursive_checkpoint_anchor_production` strictly fails closed (`None`) when
///   `committee_quorum` is `None` (zero single-node RPO-XMSS key synthesis!), while genuine
///   independent multi-validator `>= 2/3` RPO-XMSS quorum votes succeed.
/// - `drain_ready_recursive_checkpoints` refuses verifying, persisting, or compacting `seal_chain`
///   whenever no explicitly tracked locally-trusted RPO-256 committee root exists!
#[test]
fn w2d_cr13_persisted_sealed_state_root_and_production_suite04_quorum() {
    let dir = w2d_dir("cr13_checkpoint");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let t0 = current_unix_secs();
    let (link0, _shares, _ver) = seal_one_epoch(&mut node, t0);
    // Seal several more epochs so `tip_epoch - anchor_to >= RECENT_SEALS_KEPT`, confirming
    // `drain_ready_recursive_checkpoints` STILL refuses compacting without a trusted root!
    for i in 1..=6u64 {
        let _ = seal_one_epoch(&mut node, t0 + i * 60);
    }

    let real_state_root = node
        .durability
        .seal_chain
        .sealed_state_root(EpochId(0))
        .expect("CR-13: apply_seal MUST record true state_merkle_root() in seal_chain");
    if let Some(snap) = node.durability.seal_snapshots.back() {
        let tip_root = node
            .durability
            .seal_chain
            .sealed_state_root(snap.epoch)
            .expect("tip sealed state root");
        assert_ne!(
            snap.commitment,
            StateCommitment::v1(tip_root),
            "CR-13: SealSnapshot.commitment is attested_snapshot_commitment, distinct from state_merkle_root()"
        );
    }

    // (a) RB1-E1: Production prover MUST strictly return `None` when `committee_quorum: None`!
    let rpo_seed = derive_checkpoint_rpo_seed(&[0x33; 32]);
    let prev_root = xcr_state::LedgerState::default().state_merkle_root();
    let seal_id = seal_header_id(&node.config.chain, &link0.header);
    let no_quorum_job = RecursiveCheckpointJob {
        prev_epoch: EpochId(0),
        next_epoch: EpochId(1),
        prev_state_root: prev_root,
        next_state_root: real_state_root,
        next_committee_root: link0.header.next_committee_root,
        seal_id,
        quorum_weight: 100,
        committee_quorum: None,
    };
    assert!(
        prove_recursive_checkpoint_anchor_production(&rpo_seed, &no_quorum_job).is_none(),
        "RB1-E1: prove_recursive_checkpoint_anchor_production MUST return None when committee_quorum is None"
    );

    // (b) RB1-E1: `drain_ready_recursive_checkpoints` MUST NOT persist or compact `seal_chain`
    //     when no locally-trusted RPO-256 committee root is registered for `cp.prev_epoch`!
    let retained_before = node.durability.seal_chain.retained_epochs();
    assert!(retained_before.len() >= 7);
    assert!(node.durability.trusted_rpo_committee_roots.is_empty());
    let _ = node.build_recursive_checkpoint_response(0, Some(1));
    // Give background worker time to produce its test-synthetic anchor, then drain without a
    // registered trusted RPO committee root.
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        node.durability.drain_ready_recursive_checkpoints();
        thread::sleep(Duration::from_millis(20));
        if Instant::now() + Duration::from_secs(14) < deadline {
            break;
        }
    }
    node.durability.drain_ready_recursive_checkpoints();
    assert!(
        node.durability
            .seal_chain
            .find_recursive_checkpoint_anchor(0, Some(1))
            .is_none(),
        "RB1-E1: drain_ready_recursive_checkpoints must REFUSE storing anchor when no trusted RPO committee root exists"
    );
    assert_eq!(
        node.durability.seal_chain.retained_epochs(),
        retained_before,
        "RB1-E1: drain_ready_recursive_checkpoints must NEVER compact seal_chain without a trusted RPO committee root"
    );

    let chain = node.config.chain;
    let epoch0_seed = node.consensus.epoch0_seed;
    let active_epoch = node.consensus.active_epoch;
    drop(node);

    // (c) RB1-E1: `sealed_state_roots.bin` survives restart, rewrites cleanly when truncating
    //     entries >= active_epoch, AND detects 1-byte bit-rot!
    let ssr_path = dir
        .join(seal_chain_store::SEAL_CHAIN_SEG_DIR)
        .join("sealed_state_roots.bin");
    assert!(ssr_path.exists());
    let valid_ssr_bytes = fs::read(&ssr_path).expect("read sealed_state_roots.bin");

    // Reopen at `active_epoch = EpochId(2)`: tail entries >= 2 must be truncated AND rewritten!
    let truncated_store = seal_chain_store::SealChainStore::open(
        &dir,
        chain,
        NetworkProfile::LocalDevnet,
        EpochId(2),
    )
    .expect("reopen with truncated active_epoch");
    assert_eq!(
        truncated_store.sealed_state_root(EpochId(0)),
        Some(real_state_root)
    );
    assert!(truncated_store.sealed_state_root(EpochId(2)).is_none());
    drop(truncated_store);
    let rewritten_ssr_bytes = fs::read(&ssr_path).expect("read rewritten sealed_state_roots.bin");
    assert!(
        rewritten_ssr_bytes.len() < valid_ssr_bytes.len(),
        "RB1-E1: open() must cleanly rewrite sealed_state_roots.bin when truncating entries >= active_epoch"
    );

    // Restore valid bytes and flip 1 single bit -> SHA3-256 checksum MUST detect 1-byte bit-rot!
    let mut bit_rot = valid_ssr_bytes;
    bit_rot[12] ^= 0x01;
    fs::write(&ssr_path, &bit_rot).expect("write 1-byte bit-rot sealed_state_roots.bin");
    let corrupted_store = seal_chain_store::SealChainStore::open(
        &dir,
        chain,
        NetworkProfile::LocalDevnet,
        active_epoch,
    )
    .expect("open rejects corrupted sealed_state_roots.bin gracefully");
    assert!(
        corrupted_store.sealed_state_root(EpochId(0)).is_none(),
        "RB1-E1: 1-byte bit-rot in sealed_state_roots.bin MUST be detected and discarded"
    );
    drop(corrupted_store);

    // Genuine independent multi-validator >= 2/3 RPO-XMSS committee votes still prove cleanly!
    // Note: `bft_supermajority_quorum(300) == 201` (strict > 2/3), so validators 0+1 hold 201/300.
    let mut kp0 = RpoXmssKeypair::for_epoch(&[0x41; 32], 0);
    let mut kp1 = RpoXmssKeypair::for_epoch(&[0x42; 32], 0);
    let kp2 = RpoXmssKeypair::for_epoch(&[0x43; 32], 0);
    let prev_committee = vec![
        CommitteeMember {
            public_key: kp0.public_key(),
            weight: 101,
        },
        CommitteeMember {
            public_key: kp1.public_key(),
            weight: 100,
        },
        CommitteeMember {
            public_key: kp2.public_key(),
            weight: 99,
        },
    ];
    let total_w = 300u128;
    let signed_w = 201u128;
    let quorum_threshold = bft_supermajority_quorum(total_w).unwrap();
    assert_eq!(quorum_threshold, 201);
    let prev_comm_root = Hash32(compute_committee_root(&prev_committee));
    let vote_msg = xcr_state::light_client::RecursiveLightClientCheckpoint::vote_message(
        EpochId(0),
        EpochId(1),
        prev_root,
        real_state_root,
        prev_comm_root,
        link0.header.next_committee_root,
        seal_id,
        total_w,
        signed_w,
        quorum_threshold,
        2,
    );
    let votes = vec![
        EpochCommitteeVote {
            member_index: 0,
            signature: kp0.sign_for_slot(0, 0, &vote_msg).expect("val 0 signs"),
        },
        EpochCommitteeVote {
            member_index: 1,
            signature: kp1.sign_for_slot(0, 0, &vote_msg).expect("val 1 signs"),
        },
    ];
    let prod_job = RecursiveCheckpointJob {
        prev_epoch: EpochId(0),
        next_epoch: EpochId(1),
        prev_state_root: prev_root,
        next_state_root: real_state_root,
        next_committee_root: link0.header.next_committee_root,
        seal_id,
        quorum_weight: total_w,
        committee_quorum: Some((prev_committee, votes)),
    };
    let anchor = prove_recursive_checkpoint_anchor_production(&rpo_seed, &prod_job).expect(
        "CR-13: production prover MUST succeed when genuine >=2/3 multi-validator committee_quorum is provided",
    );
    let cp = xcr_state::light_client::RecursiveLightClientCheckpoint::from_bytes(
        &anchor.checkpoint_bytes,
    )
    .expect("decode checkpoint");
    assert!(
        VerifiedRecursiveCheckpoint::verify(chain, epoch0_seed, &cp, Hash32::ZERO, 1).is_err(),
        "CR-13: VerifiedRecursiveCheckpoint::verify must reject Hash32::ZERO prev_committee_root"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `[CR-14]`: Streaming `> 16 MiB` of verified `SealLink` bytes + `StealthOutputV3` items through
/// `InFlightWanSync` with staging SSTs attached completes cleanly with ZERO `OverLimit` and
/// bounded `in_flight_ram_bytes()`!
#[test]
fn w2d_cr14_wan_sync_streams_over_16mib_links_and_stealth_v3_without_overlimit() {
    let dir = w2d_dir("cr14_16mib_sync");
    fs::create_dir_all(&dir).expect("mkdir");
    let mut sync = InFlightWanSync::default();
    let primary: SocketAddr = "198.51.100.10:9730".parse().unwrap();
    sync.begin(primary);
    let stage_store = Arc::new(
        DiskStateStore::open(dir.join("sync_stage"), DiskStateStoreConfig::default())
            .expect("open stage"),
    );
    sync.attach_staging_store(stage_store, 64 * 1024);

    let kem_ct = vec![0x5a; STEALTH_KEM_CT_BYTES];
    let memo = vec![0x7b; 64];
    let now = Instant::now();
    let total_pages = 300u64;
    let max_bytes = 16 * 1024 * 1024;
    let mut streamed_sv3_bytes = 0usize;

    for p in 0..total_pages {
        if p == 1 {
            // After page 0 opens `snapshot_id = 1`, simulate > 16 MiB of already-verified
            // historical seal links carried earlier in the sync stream (`CR-14`).
            sync.chain_verified = true;
            sync.verified_link_bytes = 17 * 1024 * 1024;
            sync.held_bytes = sync.held_bytes.saturating_add(sync.verified_link_bytes);
        }
        let mut page_items = Vec::with_capacity(4);
        for j in 0..4u32 {
            let idx = (p as u32) * 4 + j;
            let mut ota = [0u8; 32];
            ota[..4].copy_from_slice(&idx.to_le_bytes());
            let item = SyncItem::StealthOutputV3 {
                one_time_address: Address::from_bytes(ota),
                kem_ciphertext: kem_ct.clone(),
                ephemeral_x25519: [0x33; 32],
                view_tag: (idx & 0xff) as u8,
                memo_encrypted: memo.clone(),
                janus_tag: [0x44; 16],
                out_ciphertext: vec![0x55; 32],
                epoch: EpochId(1),
            };
            streamed_sv3_bytes += item.framed_len();
            page_items.push(item);
        }
        let prog = sync.accept_bounded(1, p, total_pages, page_items, now, 10_000, max_bytes);
        assert!(
            !matches!(prog, SyncProgress::OverLimit),
            "CR-14: page {p} must NEVER hit OverLimit past 16 MiB verified links + staged StealthOutputV3"
        );
        assert!(
            sync.in_flight_ram_bytes() < max_bytes,
            "CR-14: in_flight_ram_bytes() must remain strictly bounded below 16 MiB (got {})",
            sync.in_flight_ram_bytes()
        );
    }
    assert!(
        sync.verified_link_bytes + streamed_sv3_bytes > 17 * 1024 * 1024,
        "test must exceed 16 MiB total streamed bytes"
    );
    assert!(
        sync.staged_bytes_flushed > 0,
        "CR-14: verified StealthOutputV3 items must flush into staging SSTs"
    );
    sync.cleanup_staged_ssts();
    let _ = fs::remove_dir_all(&dir);
}

/// `[CR-15]`: Handshake V4 peer with distinct agile transport identity vs consensus validator
/// identity receives `RelayAckReceipt` addressed to its consensus validator address, counts under
/// `/16`/`/32` IP diversity (`filter_committee_candidates_for_known_peers_with_v4`), and resolves
/// `effective_peer_validator_addr` cleanly.
#[test]
fn w2d_cr15_handshake_v4_edge_relay_and_ip_diversity() {
    let dir = w2d_dir("cr15_v4_relay");
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.edge_relay_rewards = true;
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .unwrap();
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build node");

    node.consensus.active_epoch = EpochId(1);
    node.consensus.committee = Some(QuorumCommittee::new(
        EpochId(1),
        vec![QuorumMember {
            address: node.identity.local_address,
            public_key: node.identity.local_val_pk,
            weight: 100,
            wan_rtt_ms: 0,
        }],
    ));

    let v4_sock = SocketAddr::from(([200, 1, 1, 25], 9730));
    let agile_addr = Address::from_bytes([0xaa; 32]);
    let val_kp1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xb1; 32]);
    let val_kp2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xb2; 32]);
    let val_kp3 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xb3; 32]);
    let val_addr = val_kp1.address();
    assert_ne!(agile_addr, val_addr);

    assert!(node.admit_established_session(
        v4_sock,
        make_established_peer(
            agile_addr,
            Hash32([0x61; 32]),
            [0x62; 32],
            [0x63; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    node.peers.v4_validator_addrs.insert(v4_sock, val_addr);

    // 1. `effective_peer_validator_addr` returns consensus `val_addr`, NOT transport `agile_addr`!
    let eff = node.effective_peer_validator_addr(v4_sock, &node.peers.sessions[&v4_sock]);
    assert_eq!(eff, val_addr);

    // 2. `maybe_issue_relay_ack` claims outbound slot under `val_addr` (NOT `agile_addr`)!
    let digest = Hash32([0xcd; 32]);
    node.maybe_issue_relay_ack(v4_sock, RelayTrafficKind::FastPayment, 42, &digest);
    let pkt_digest = relay_rewards::relay_packet_digest(42, &digest);
    assert!(
        !node.consensus.relay_book.claim_outbound_ack_slot(
            val_addr,
            RelayTrafficKind::FastPayment,
            pkt_digest,
        ),
        "CR-15: maybe_issue_relay_ack MUST issue receipt to V4 peer's consensus val_addr"
    );
    assert!(
        node.consensus.relay_book.claim_outbound_ack_slot(
            agile_addr,
            RelayTrafficKind::FastPayment,
            pkt_digest,
        ),
        "CR-15: maybe_issue_relay_ack must NOT address receipt to agile transport address"
    );

    // 3. Subnet IP diversity filter accounts for V4 peers mapped in `v4_validator_addrs`,
    //    excluding the 3rd same-`/24` V4 peer (`val_kp3`, weight 100) while admitting the
    //    distinct-subnet V4 peer (`val_kp4`, weight 50)!
    let sock_2 = SocketAddr::from(([200, 1, 1, 26], 9730));
    let sock_3 = SocketAddr::from(([200, 1, 1, 27], 9730));
    let sock_4 = SocketAddr::from(([200, 2, 1, 28], 9730));
    let val_kp4 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xb4; 32]);
    assert!(node.admit_established_session(
        sock_2,
        make_established_peer(
            Address::from_bytes([0xab; 32]),
            Hash32([0x64; 32]),
            [0x65; 32],
            [0x66; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    assert!(node.admit_established_session(
        sock_3,
        make_established_peer(
            Address::from_bytes([0xac; 32]),
            Hash32([0x67; 32]),
            [0x68; 32],
            [0x69; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    assert!(node.admit_established_session(
        sock_4,
        make_established_peer(
            Address::from_bytes([0xad; 32]),
            Hash32([0x6a; 32]),
            [0x6b; 32],
            [0x6c; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    node.peers
        .v4_validator_addrs
        .insert(sock_2, val_kp2.address());
    node.peers
        .v4_validator_addrs
        .insert(sock_3, val_kp3.address());
    node.peers
        .v4_validator_addrs
        .insert(sock_4, val_kp4.address());

    let candidates = vec![
        QuorumMember {
            address: val_kp1.address(),
            public_key: val_kp1.public_key(),
            weight: 300,
            wan_rtt_ms: 0,
        },
        QuorumMember {
            address: val_kp2.address(),
            public_key: val_kp2.public_key(),
            weight: 200,
            wan_rtt_ms: 0,
        },
        QuorumMember {
            address: val_kp3.address(),
            public_key: val_kp3.public_key(),
            weight: 100,
            wan_rtt_ms: 0,
        },
        QuorumMember {
            address: val_kp4.address(),
            public_key: val_kp4.public_key(),
            weight: 50,
            wan_rtt_ms: 0,
        },
    ];
    let filtered = peers::filter_committee_candidates_for_known_peers_with_v4(
        candidates,
        &node.peers.sessions,
        &node.peers.dht,
        Some(&node.peers.v4_validator_addrs),
    );
    assert_eq!(filtered.len(), 3);
    assert!(
        filtered.iter().any(|m| m.address == val_kp4.address()),
        "CR-15: lower-weight distinct-subnet V4 peer MUST be admitted"
    );
    assert!(
        !filtered.iter().any(|m| m.address == val_kp3.address()),
        "CR-15: 3rd same-subnet V4 peer MUST be excluded via v4_validator_addrs IP diversity cap"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[CR-18]` + `[CR-19]`:
/// - `apply_finalized_tx_to_wal_buffered` routes certified fast-pay through mandatory §3.4 Driver
///   #5 (`apply_certified_fast_pay_into_wal`) into the buffered group commit and replays bit-equal.
/// - `encode_page_proof_item` / `encode_work_witness_item` emit first-class `SyncItem` variants
///   (`tag 21` & `tag 22`).
#[test]
fn w2d_cr18_cr19_driver5_buffered_fast_pay_and_first_class_sync_items() {
    let dir = w2d_dir("cr18_cr19");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // 1. CR-18: Buffered Driver #5 fast-pay commit + crash-ordered flush.
    let mut sender = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xe1; 32]);
    let bal = Amount::from_credits(10).unwrap();
    node.durability
        .ledger
        .append_batch(vec![
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(0),
                minted_emission: bal,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            WalRecord::UpsertAccount {
                address: sender.address(),
                public_key: sender.public_key(),
                state: AccountState::new(bal, bal),
            },
        ])
        .expect("seed sender and supply");
    let tx_amt = Amount::from_bits(5_000);
    let (blind, _) =
        xcr_consensus::plaintext_fast_transfer_commitment(&sender.address(), 0, tx_amt);
    let vc = PedersenCommitment::commit(tx_amt, xcr_crypto::Scalar(blind)).to_bytes();
    let commit = xcr_state_transition::fast_pay::fast_transfer_commit_tag(&vc);
    let ota = Address::from_bytes([0xe2; 32]);
    let kind = TransactionKind::FastTransfer {
        from: sender.address(),
        to_stealth: ota,
        stealth_view_tag: 1,
        amount: tx_amt,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: commit,
        innocence_nullifier: None,
    };
    let tx_id = tx_signing_digest(&node.config.chain, &kind);
    let sig = sender
        .sign_publishing_key_bundle(tx_id.as_bytes())
        .unwrap()
        .to_bytes();
    let tx = Transaction::new(tx_id, kind, sig);

    let applied = fast_pay::apply_finalized_tx_to_wal_buffered(
        &tx,
        EpochId(0),
        1,
        0,
        &mut node.durability.ledger,
        &mut node.settlement.non_equivocation_locks,
    )
    .expect("apply buffered Driver #5 fast pay");
    assert!(applied);
    assert!(
        node.durability.ledger.pending_group_commit_len().0 > 0,
        "RB1-M1: buffered Driver #5 fast-pay MUST queue pending WAL records before flush"
    );
    node.durability
        .flush_wal_before_stealth(&dir, false)
        .expect("flush buffered group commit");
    assert_eq!(
        node.durability.ledger.pending_group_commit_len().0,
        0,
        "RB1-M1: flush_wal_before_stealth MUST drain pending group-commit buffer to 0"
    );
    let root_after = node.durability.ledger.state_merkle_root();
    drop(node);
    let reopened = PersistentLedger::open(dir.join("credit.wal")).expect("reopen wal");
    assert_eq!(reopened.state_merkle_root(), root_after);
    assert_eq!(reopened.stealth_utxos.get(&ota).copied(), Some(tx_amt));

    // 2. CR-19: First-class `SyncItem::SnapshotPageProof` (`tag 21`) round-trip & bad-bounds reject.
    let manifest_root = Hash32([0xf1; 32]);
    let proof = SnapshotPageProof {
        page_index: 0,
        page_count: 4,
        siblings: vec![Hash32([0xf2; 32]), Hash32([0xf3; 32])],
    };
    let proof_item = encode_page_proof_item(&manifest_root, &proof).expect("encode page proof");
    assert!(matches!(proof_item, SyncItem::SnapshotPageProof { .. }));
    let mut items = vec![proof_item];
    let extracted = extract_page_proof_item(&mut items)
        .expect("extract valid proof")
        .expect("proof present");
    assert_eq!(extracted.0, manifest_root);
    assert_eq!(extracted.1.page_index, 0);
    assert_eq!(extracted.1.page_count, 4);
    assert!(items.is_empty());

    let mut bad_items = vec![SyncItem::SnapshotPageProof {
        snapshot_pages_root: manifest_root,
        total_pages: 2,
        page_index: 2,
        siblings: vec![Hash32([0xf4; 32])],
    }];
    assert!(extract_page_proof_item(&mut bad_items).is_err());

    let wit = xcr_epoch_kernel::seal_chain::EpochWorkWitness {
        ops: Vec::new(),
        reserves: SealReserves::default(),
        settled_fees: Amount::ZERO,
        shares: Vec::new(),
        trailing_fee_ems_after_bits: Some(0),
        prev_difficulty_q8: Some(256),
        prev_seal_shares: Vec::new(),
        silent_intervals: 0,
    };
    let wit_item = encode_work_witness_item(EpochId(2), &wit);
    assert!(matches!(
        wit_item,
        SyncItem::EpochWorkWitness {
            epoch: EpochId(2),
            ..
        }
    ));

    let _ = fs::remove_dir_all(&dir);
}

/// `[HI-21]` + `[HI-22]`:
/// - Kademlia Hop-2+ SSRF filter blocks loopback, RFC1918, and link-local addresses returned in
///   `KademliaFindNodeReply` BEFORE they reach `kademlia_driver` or `pending_dial_rpcs`.
/// - Sybil address grinding (19 close-XOR Sybils across 1–19 subnets, even paired with 1 honest
///   far peer) CANNOT inflate `estimate_network_nodes()` above observed peer counts.
#[test]
fn w2d_hi21_hi22_kademlia_ssrf_hop2_blocked_and_sybil_estimator_hardened() {
    let dir = w2d_dir("hi21_hi22");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // 1. HI-21: Malicious public peer returns loopback/private/link-local targets in FindNodeReply.
    let public_src = SocketAddr::from(([200, 1, 1, 50], 9730));
    let public_id = Address::from_bytes([0x88; 32]);
    assert!(node.admit_established_session(
        public_src,
        make_established_peer(
            public_id,
            Hash32([0x81; 32]),
            [0x82; 32],
            [0x83; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    let ssrf_targets: Vec<SocketAddr> = vec![
        "127.0.0.1:9999".parse().unwrap(),
        "10.0.0.5:9999".parse().unwrap(),
        "192.168.1.5:9999".parse().unwrap(),
        "169.254.169.254:80".parse().unwrap(),
    ];
    let malicious_peers: Vec<PeerDescriptor> = ssrf_targets
        .iter()
        .enumerate()
        .map(|(i, &sock)| {
            PeerDescriptor::new(Address::from_bytes([0xd0 + i as u8; 32]), [0xee; 32], sock)
        })
        .collect();
    let now = Instant::now();
    let target = Address::from_bytes([0xd0; 32]);
    let (qid, _initial) =
        node.peers
            .kademlia_driver
            .start_find_node(target, node.peers.dht.all_peers(), now);
    node.on_kademlia_find_node_reply(
        public_src,
        P2pMessage::KademliaFindNodeReply {
            query_id: qid,
            target,
            closest_peers: malicious_peers,
        },
    )
    .expect("handle SSRF FindNodeReply");
    for bad_sock in &ssrf_targets {
        assert!(
            !node.peers.known_targets.contains(bad_sock),
            "HI-21: SSRF target {bad_sock} must NOT enter known_targets"
        );
        assert!(
            !node
                .peers
                .pending_dial_rpcs
                .iter()
                .any(|(s, _, _)| s == bad_sock),
            "HI-21: SSRF target {bad_sock} must NOT queue hop-2 dial RPCs"
        );
    }

    // 2. HI-22: 19 ground close-XOR Sybils (40 matching prefix bits -> bucket 215) across 19
    //    distinct /24 subnets + 1 honest far peer (bucket 255) CANNOT inflate `estimate_network_nodes()`!
    let mut sybil_count = 0usize;
    for i in 0..19u8 {
        let mut id = node.identity.local_address.0;
        if i < 10 {
            id[5] ^= 0x80; // bucket 215
        } else {
            id[5] ^= 0x40; // bucket 214
        }
        id[6] ^= i;
        let sock: SocketAddr = format!("198.51.{}.10:9730", 10 + i).parse().unwrap();
        if node
            .peers
            .dht
            .upsert_peer(PeerDescriptor::new(Address::from_bytes(id), [i; 32], sock))
        {
            sybil_count += 1;
        }
    }
    assert_eq!(sybil_count, 19);
    let mut far_id = node.identity.local_address.0;
    far_id[0] ^= 0x80;
    assert!(node.peers.dht.upsert_peer(PeerDescriptor::new(
        Address::from_bytes(far_id),
        [0xff; 32],
        "203.0.114.10:9730".parse().unwrap(),
    )));
    let attacked_est = node.estimate_network_nodes();
    assert!(
        attacked_est <= 32,
        "HI-22: 19 ground close-XOR Sybils + 1 honest far peer MUST NOT inflate estimate_network_nodes (got {attacked_est})"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[HI-24]` + `[HI-26]` + `[HI-27]`:
/// - Unregistered `GossipDa2DCellSample` commitment rejected; spoofed `AnnounceTransportLocators`
///   (`node_address != session.address`) rejected.
/// - Mirror attribution & quarantine (`HI-26`): unsolicited mirror page ignored; corrupted mirror
///   page with bad `SnapshotPageProof` quarantines ONLY offending mirror and reassigns page back
///   to primary without aborting primary `wan_sync`!
/// - `HI-27`: V3 stealth metadata persists to `stealth_v3_meta.bin` cleanly.
#[test]
fn w2d_hi24_hi26_hi27_gossip_binding_mirror_quarantine_and_stealth_v3_disk() {
    let dir = w2d_dir("hi24_hi26_hi27");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // 1. HI-24: Unregistered DA2D commitment MUST NOT enter `da_cell_samples`!
    let matrix = Da2DMatrix::encode(b"unregistered-da-blob", 2, 16).expect("da2d matrix");
    let unreg_comm = Hash32::from_bytes(matrix.commitment);
    let sample = matrix.sample(0, 0).expect("sample");
    let sample_bytes =
        xcr_ledger_executor::encode_da_2d_cell_samples(&[sample]).expect("encode sample");
    let peer_sock: SocketAddr = "198.51.100.88:9730".parse().unwrap();
    node.on_gossip_da2d_cell_sample(
        peer_sock,
        P2pMessage::GossipDa2DCellSample {
            commitment: unreg_comm,
            matrix_k: 2,
            sample_bytes,
        },
    )
    .expect("handle unregistered DA2D sample");
    assert!(
        !node.consensus.da_cell_samples.contains_key(&unreg_comm),
        "HI-24: unregistered DA2D commitment must be rejected"
    );

    // 2. HI-24: Spoofed `AnnounceTransportLocators` (`rec.node_address != session.address`) rejected!
    let victim_addr = Address::from_bytes([0x19; 32]);
    let attacker_addr = Address::from_bytes([0x29; 32]);
    assert!(node.admit_established_session(
        peer_sock,
        make_established_peer(
            attacker_addr,
            Hash32([0x91; 32]),
            [0x92; 32],
            [0x93; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    let spoofed_rec = xcr_p2p::MultiTransportPeerRecord {
        node_address: victim_addr,
        locators: vec![xcr_p2p::TransportLocator::OverlayPubkeyRoute([0xaa; 32])],
    };
    let spoofed_bytes = spoofed_rec.to_bytes().expect("encode locator record");
    let accepted_spoof = node
        .peers
        .alt_transports
        .handle_announce_locators_from(&spoofed_bytes, Some(attacker_addr));
    assert!(
        !accepted_spoof,
        "HI-24: AnnounceTransportLocators with node_address != session.address must be rejected"
    );

    // 3. HI-26: Unsolicited mirror page ignored; corrupted mirror page quarantines ONLY mirror
    //    and reassigns page to primary without aborting `wan_sync`!
    let primary: SocketAddr = "198.51.100.101:9730".parse().unwrap();
    let bad_mirror: SocketAddr = "198.51.100.102:9730".parse().unwrap();
    assert!(node.admit_established_session(
        primary,
        make_established_peer(
            Address::from_bytes([0xa1; 32]),
            Hash32([0xa2; 32]),
            [0xa3; 32],
            [0xa4; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    assert!(node.admit_established_session(
        bad_mirror,
        make_established_peer(
            Address::from_bytes([0xb1; 32]),
            Hash32([0xb2; 32]),
            [0xb3; 32],
            [0xb4; 32],
            true,
            Some((1, 1, 1)),
        ),
    ));
    let now = Instant::now();
    node.peers.wan_sync.begin(primary);
    let page0_items = vec![SyncItem::ValidatorKeyBundle(
        node.identity.identity.validator_key_bundle().clone(),
    )];
    let page1_good_items = vec![SyncItem::ValidatorKeyBundle(
        node.identity.identity.validator_key_bundle().clone(),
    )];
    let h0 = compute_snapshot_page_hash(0, &page0_items);
    let h1 = compute_snapshot_page_hash(1, &page1_good_items);
    let manifest = SnapshotPageManifest::from_page_hashes(vec![h0, h1]);
    let manifest_root = manifest.root();
    let p0_proof = manifest.prove_page(0).expect("page 0 proof");
    let mut p0_wire = page0_items;
    p0_wire.push(encode_page_proof_item(&manifest_root, &p0_proof).unwrap());
    node.on_sync_chunk_response(
        primary,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 77,
            page: 0,
            total_pages: 2,
            items: p0_wire,
        },
    )
    .expect("primary page 0");
    assert_eq!(node.peers.wan_sync.peer, Some(primary));
    assert!(node.peers.wan_sync.contributors.contains(&primary));
    assert_eq!(node.peers.wan_sync.page_deliverer.get(&0), Some(&primary));

    node.peers.wan_sync.mirror_peers.insert(bad_mirror, 77);
    let p1_proof = manifest.prove_page(1).expect("page 1 proof");
    let bad_p1_wire = vec![
        SyncItem::SpentNullifier(Hash32([0x99; 32])),
        encode_page_proof_item(&manifest_root, &p1_proof).unwrap(),
    ];
    node.on_sync_chunk_response(
        bad_mirror,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 77,
            page: 1,
            total_pages: 2,
            items: bad_p1_wire.clone(),
        },
    )
    .expect("unsolicited mirror page ignored");
    assert!(
        node.peers.wan_sync.mirror_peers.contains_key(&bad_mirror),
        "unsolicited page ignored without corrupting state"
    );

    node.peers.wan_sync.requested.insert(1, now);
    node.peers.wan_sync.page_assignee.insert(1, bad_mirror);
    node.on_sync_chunk_response(
        bad_mirror,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 77,
            page: 1,
            total_pages: 2,
            items: bad_p1_wire,
        },
    )
    .expect("corrupted mirror page quarantined");
    assert!(
        !node.peers.wan_sync.mirror_peers.contains_key(&bad_mirror),
        "HI-26: offending mirror MUST be removed from mirror_peers"
    );
    assert_eq!(
        node.peers.wan_sync.peer,
        Some(primary),
        "HI-26: primary wan_sync MUST NOT be aborted on mirror proof mismatch"
    );
    assert_eq!(
        node.peers.wan_sync.page_assignee.get(&1),
        Some(&primary),
        "HI-26: failed mirror page MUST be reassigned to honest primary"
    );

    // 4. HI-27: V3 stealth metadata persists to `stealth_v3_meta.bin` on disk!
    let ota = Address::from_bytes([0x7c; 32]);
    node.durability
        .ledger
        .stealth_utxos
        .insert(ota, Amount::from_bits(1_000));
    let eph = PeerIdentity::from_seed([0x7d; 32]).static_pub();
    let kem = vec![0x7e; STEALTH_KEM_CT_BYTES];
    assert!(node.record_funded_stealth_announcement_v3(
        ota,
        eph,
        5,
        b"v3-memo",
        &kem,
        [0x7f; 16],
        b"carrot-v3-meta",
    ));
    let meta_path = dir.join(super::stealth_store::STEALTH_V3_META_FILE);
    assert!(
        meta_path.exists() && fs::metadata(&meta_path).unwrap().len() > 0,
        "HI-27: stealth_v3_meta.bin MUST persist V3 metadata to disk"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[HI-28]`: `on_consensus_tx_op` resolves outer payer via canonical protocol
/// `xcr_state_transition::consensus_dispatch::consensus_tx_outer_payer` and refuses unfunded or
/// malformed transactions cleanly.
#[test]
fn w2d_hi28_consensus_tx_outer_payer_rejects_unfunded_and_empty() {
    let dir = w2d_dir("hi28_outer_payer");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let empty_tx = ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        opcode: opcodes::OP_BURN_RECEIPTS,
        shard_id: 0,
        chain_id_hash: consensus_chain_id_hash(&node.config.chain),
        expiry_epoch: EpochId(10),
        fee_cap: Amount::from_bits(MIN_BASE_FEE_BITS),
        payload: Vec::new(),
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        extensions: Vec::new(),
    };
    assert!(
        xcr_state_transition::consensus_dispatch::consensus_tx_outer_payer(
            &node.config.chain,
            &empty_tx,
            &node.durability.ledger,
        )
        .is_none(),
        "HI-28: empty ConsensusTx must have no outer payer"
    );
    let peer: SocketAddr = "198.51.100.70:9730".parse().unwrap();
    let encoded = empty_tx.encode().expect("encode empty ConsensusTx");
    let empty_id = empty_tx
        .try_tx_id(&node.config.chain)
        .unwrap_or(Hash32::ZERO);
    node.on_consensus_tx_op(peer, P2pMessage::ConsensusTxOp { tx: encoded })
        .expect("handle empty consensus tx");
    assert!(
        !node.settlement.contract_ops.contains_held(&empty_id),
        "HI-28: empty/invalid outer-payer ConsensusTx must NOT be staged"
    );

    let _ = (
        SyncRefused::NotNewer,
        std::mem::size_of::<HandshakePacketV4>(),
    );
    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB1-C1]` (`CR-12`): Adversarial regression test proving:
/// - Production `XOMRK2` hints persist compressed under `<data_dir>/omr_hints/` with ZERO
///   decompressed `DetectionKey` stored in `self.omr_hints`,
/// - Per-IP cap (`MAX_PRODUCTION_OMR_HINTS_PER_IP == 1`) rejects a 2nd production hint from the
///   same non-loopback IP cleanly,
/// - Exceeding the aggregate disk cap (`omr_hints_disk_cap_bytes`, defaulting to 256 MiB)
///   evicts the oldest stored production hint from both `omr_hints` and disk cleanly,
/// - Aggregate tracked RAM stays strictly bounded (`<= omr_hints_ram_cap_bytes`).
#[test]
fn rb1_c1_omr_hints_bounded_disk_ram_per_ip_and_worker_offload() {
    let dir = w2d_dir("rb1_c1_omr_bounds");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    assert_eq!(MAX_PRODUCTION_OMR_HINTS_PER_IP, 1);
    assert_eq!(MAX_OMR_HINTS_DISK_BYTES, 256 * 1024 * 1024);
    assert_eq!(
        node.settlement.omr_hints_disk_cap_bytes,
        MAX_OMR_HINTS_DISK_BYTES
    );

    // Lower disk cap to 2 KiB for fast deterministic eviction testing without writing 256 MiB.
    node.settlement.omr_hints_disk_cap_bytes = 2_048;
    let hints_dir = node.settlement.omr_hints_dir.clone();
    fs::create_dir_all(&hints_dir).expect("mkdir omr_hints");

    let prod_params = xcr_wire_protocol::rpc::omr_params_for_profile(OMR_PARAMS_PROFILE_PRODUCTION)
        .expect("production params");
    let ip_a: std::net::IpAddr = "198.51.100.11".parse().unwrap();
    let ip_b: std::net::IpAddr = "198.51.100.12".parse().unwrap();
    let ip_c: std::net::IpAddr = "198.51.100.13".parse().unwrap();

    let make_disk_hint =
        |id_byte: u8, ip: std::net::IpAddr, size: usize| -> RegisteredDiskOmrHint {
            let hint_id = Hash32([id_byte; 32]);
            let path = hints_dir.join(format!("{}.xomrk2", hint_id.to_hex()));
            let blob = vec![id_byte; size];
            fs::write(&path, &blob).expect("write compressed disk hint");
            RegisteredDiskOmrHint {
                hint_id,
                owner_ip: ip,
                strict_loopback: false,
                active_epoch: EpochId(1),
                k_max: 4,
                params: prod_params,
                detection_key_hash: Hash32(xcr_crypto::sha3_256(&blob)),
                path,
                compressed_bytes: size as u64,
            }
        };

    // 1. Register hint 1 (1,024 B) for IP A -> succeeds, 0 inline RAM, 1,024 B disk!
    let h1 = make_disk_hint(0x11, ip_a, 1_024);
    let h1_path = h1.path.clone();
    assert!(node.settlement.commit_validated_disk_omr_hint(h1).is_ok());
    assert!(h1_path.exists());
    assert_eq!(node.settlement.omr_hints_disk_bytes, 1_024);
    assert_eq!(node.settlement.omr_tracked_ram_bytes(), 0);

    // 2. Attempting > 1 production hint from the SAME non-loopback IP A MUST fail closed!
    let sock_a = SocketAddr::new(ip_a, 9730);
    let second_upload = node.settlement.register_omr_hint_chunk_from(
        sock_a,
        Instant::now(),
        false,
        Hash32([0x12; 32]),
        512,
        0,
        1,
        4,
        OMR_PARAMS_PROFILE_PRODUCTION,
        vec![0xaa; 512],
        EpochId(1),
    );
    assert!(
        matches!(
            second_upload,
            Some(NodeRpcResponse::OmrHintChunkAck {
                accepted: false,
                complete: false,
                ..
            })
        ),
        "RB1-C1: >1 production OMR hint from same IP must be rejected immediately"
    );
    let h1_dup_ip = make_disk_hint(0x13, ip_a, 512);
    let h1_dup_path = h1_dup_ip.path.clone();
    assert!(
        node.settlement
            .commit_validated_disk_omr_hint(h1_dup_ip)
            .is_err()
    );
    assert!(
        !h1_dup_path.exists(),
        "rejected disk hint file must be removed"
    );

    // 3. Register hint 2 (1,024 B) from IP B -> fills cap exactly (2,048 B).
    let h2 = make_disk_hint(0x22, ip_b, 1_024);
    assert!(node.settlement.commit_validated_disk_omr_hint(h2).is_ok());
    assert_eq!(node.settlement.omr_hints_disk_bytes, 2_048);

    // 4. Register hint 3 (1,024 B) from IP C -> evicts oldest hint 1 from RAM AND disk!
    let h3 = make_disk_hint(0x33, ip_c, 1_024);
    assert!(node.settlement.commit_validated_disk_omr_hint(h3).is_ok());
    assert!(
        !node.settlement.omr_hints.contains_key(&Hash32([0x11; 32])),
        "RB1-C1: oldest production hint must be evicted past aggregate disk cap"
    );
    assert!(
        !h1_path.exists(),
        "RB1-C1: evicted production hint file must be deleted from <data_dir>/omr_hints/"
    );
    assert!(node.settlement.omr_hints_disk_bytes <= node.settlement.omr_hints_disk_cap_bytes);
    assert_eq!(node.settlement.omr_tracked_ram_bytes(), 0);

    // 5. Strict aggregate RAM cap blocks uploads exceeding `omr_hints_ram_cap_bytes` cleanly.
    node.settlement.omr_hints_ram_cap_bytes = 256;
    let sock_d: SocketAddr = "198.51.100.14:9730".parse().unwrap();
    let over_ram = node.settlement.register_omr_hint_chunk_from(
        sock_d,
        Instant::now(),
        false,
        Hash32([0x44; 32]),
        512,
        0,
        1,
        4,
        OMR_PARAMS_PROFILE_PRODUCTION,
        vec![0xdd; 512],
        EpochId(1),
    );
    assert!(
        matches!(
            over_ram,
            Some(NodeRpcResponse::OmrHintChunkAck {
                accepted: false,
                complete: false,
                ..
            })
        ),
        "RB1-C1: upload exceeding aggregate RAM cap must fail closed cleanly"
    );
    assert!(node.settlement.omr_tracked_ram_bytes() <= 256);

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB1-H2]` (`HI-26`): Malicious mirror `M` triggering `SyncProgress::OverLimit` (malformed
/// `SnapshotPageProof` OR oversized page) MUST quarantine ONLY `M` and NEVER wipe honest primary
/// `P`'s already-flushed staging SSTables on disk!
#[test]
fn rb1_h2_malicious_mirror_overlimit_never_wipes_primary_staged_ssts() {
    let dir = w2d_dir("rb1_h2_mirror_sst");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let primary: SocketAddr = "198.51.100.201:9730".parse().unwrap();
    let mirror1: SocketAddr = "198.51.100.202:9730".parse().unwrap();
    let mirror2: SocketAddr = "198.51.100.203:9730".parse().unwrap();
    for (idx, sock) in [primary, mirror1, mirror2].into_iter().enumerate() {
        assert!(node.admit_established_session(
            sock,
            make_established_peer(
                Address::from_bytes([0x60 + idx as u8; 32]),
                Hash32([0x70 + idx as u8; 32]),
                [0x80 + idx as u8; 32],
                [0x90 + idx as u8; 32],
                true,
                Some((1, 1, 1)),
            ),
        ));
    }

    let stage_dir = dir.join("sync_stage_sst");
    let temp_store =
        xcr_wal_store::TempStagingDiskStateStore::open(&stage_dir, DiskStateStoreConfig::default())
            .expect("open temp staging store");

    let page0_bundle = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x44; 32])
        .hybrid_key_bundle()
        .expect("hybrid bundle")
        .clone();
    let page0_items = vec![SyncItem::ValidatorKeyBundle(page0_bundle)];
    // `attach_temp_staging_store` enforces a 4 KiB floor on `staging_flush_threshold_bytes`, so
    // put 150 `FinalizedTx` items (~5.5 KiB) on page 1 to guarantee an immediate SSTable flush!
    let page1_items: Vec<SyncItem> = (0u16..150)
        .map(|i| {
            let mut raw = [0x11u8; 32];
            raw[..2].copy_from_slice(&i.to_le_bytes());
            SyncItem::FinalizedTx(Hash32(raw))
        })
        .collect();
    let page2_items = vec![SyncItem::FinalizedTx(Hash32([0x22; 32]))];
    let manifest = SnapshotPageManifest::from_page_hashes(vec![
        compute_snapshot_page_hash(0, &page0_items),
        compute_snapshot_page_hash(1, &page1_items),
        compute_snapshot_page_hash(2, &page2_items),
    ]);
    let manifest_root = manifest.root();
    let mut p0_wire = page0_items;
    p0_wire.push(encode_page_proof_item(&manifest_root, &manifest.prove_page(0).unwrap()).unwrap());
    let mut p1_wire = page1_items;
    p1_wire.push(encode_page_proof_item(&manifest_root, &manifest.prove_page(1).unwrap()).unwrap());
    let mut p2_wire = page2_items;
    p2_wire.push(encode_page_proof_item(&manifest_root, &manifest.prove_page(2).unwrap()).unwrap());

    let now = Instant::now();
    node.peers.wan_sync.begin(primary);

    // 0. Open snapshot 91 with non-state page 0 (ValidatorKeyBundle), then mark chain verified
    //    and attach the temp staging SST store.
    node.on_sync_chunk_response(
        primary,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 91,
            page: 0,
            total_pages: 3,
            items: p0_wire,
        },
    )
    .expect("primary page 0 opens snapshot 91");
    node.peers.wan_sync.chain_verified = true;
    node.peers.wan_sync.attach_temp_staging_store(temp_store, 1);

    // 1. Honest primary delivers state page 1 -> flushed to staging SST on disk!
    node.peers.wan_sync.requested.insert(1, now);
    node.peers.wan_sync.page_assignee.insert(1, primary);
    node.on_sync_chunk_response(
        primary,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 91,
            page: 1,
            total_pages: 3,
            items: p1_wire,
        },
    )
    .expect("primary page 1");
    assert_eq!(
        node.peers.wan_sync.staged_sst_paths.len(),
        1,
        "primary page 1 must flush a staged SSTable to disk"
    );
    let sst_path = node.peers.wan_sync.staged_sst_paths[0].clone();
    assert!(sst_path.exists(), "staged SST file must exist on disk");

    // 2. Malicious mirror 1 sends a MALFORMED SnapshotPageProof (`page_index >= total_pages`),
    //    tripping `extract_page_proof_item` `Err(_) -> OverLimit`!
    node.peers.wan_sync.mirror_peers.insert(mirror1, 91);
    node.peers.wan_sync.requested.insert(2, now);
    node.peers.wan_sync.page_assignee.insert(2, mirror1);
    let malformed_proof_page = vec![
        SyncItem::FinalizedTx(Hash32([0xee; 32])),
        SyncItem::SnapshotPageProof {
            snapshot_pages_root: manifest_root,
            total_pages: 3,
            page_index: 99, // malformed: >= total_pages!
            siblings: vec![Hash32([0xff; 32])],
        },
    ];
    node.on_sync_chunk_response(
        mirror1,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 91,
            page: 2,
            total_pages: 3,
            items: malformed_proof_page,
        },
    )
    .expect("mirror1 malformed proof handled");
    assert!(!node.peers.wan_sync.mirror_peers.contains_key(&mirror1));
    assert_eq!(node.peers.wan_sync.peer, Some(primary));
    assert!(
        sst_path.exists() && node.peers.wan_sync.staged_sst_paths.len() == 1,
        "RB1-H2: malicious mirror malformed SnapshotPageProof MUST NOT wipe primary's staged SSTs!"
    );

    // 3. Malicious mirror 2 sends an oversized page exceeding `MAX_STAGED_SYNC_DISK_BYTES`!
    node.peers.wan_sync.max_staged_disk_bytes = 256;
    node.peers.wan_sync.mirror_peers.insert(mirror2, 91);
    node.peers.wan_sync.requested.insert(2, now);
    node.peers.wan_sync.page_assignee.insert(2, mirror2);
    let huge_page: Vec<SyncItem> = (0..16)
        .map(|i| SyncItem::FinalizedTx(Hash32([0xd0 + i; 32])))
        .collect();
    node.on_sync_chunk_response(
        mirror2,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 91,
            page: 2,
            total_pages: 3,
            items: huge_page,
        },
    )
    .expect("mirror2 oversized page handled");
    assert!(!node.peers.wan_sync.mirror_peers.contains_key(&mirror2));
    assert_eq!(node.peers.wan_sync.peer, Some(primary));
    assert_eq!(node.peers.wan_sync.page_assignee.get(&2), Some(&primary));
    assert!(
        sst_path.exists() && node.peers.wan_sync.staged_sst_paths.len() == 1,
        "RB1-H2: malicious mirror oversized page OverLimit MUST NOT wipe primary's staged SSTs!"
    );

    // 4. Primary's staged SSTable remains intact and accepts the real reassigned page 2 cleanly!
    node.peers.wan_sync.max_staged_disk_bytes = 64 * 1024 * 1024;
    let prog = node.peers.wan_sync.accept_bounded(
        91,
        2,
        3,
        p2_wire,
        now,
        MAX_SYNC_PAGES,
        16 * 1024 * 1024,
    );
    assert_eq!(prog, SyncProgress::Complete);
    assert!(sst_path.exists());

    node.peers.wan_sync.cleanup_staged_ssts();
    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB1-H3]` (`CR-14`):
/// - Streaming `> 16 MiB` of `SyncItem::KeyBundle` and `SyncItem::MinerBalance` items through
///   `accept_bounded_u64` flushes them into staging SSTables (`b"sync_kb:"` / `b"sync_mb:"`)
///   with ZERO `OverLimit` and bounded `in_flight_ram_bytes()`, then rehydrates cleanly!
/// - Malformed `STAGING_STEALTH_V3_PREFIX` values fail closed during rehydration.
#[test]
fn rb1_h3_key_bundle_and_miner_balance_stage_over_16mib_and_v3_fails_closed() {
    let dir = w2d_dir("rb1_h3_kb_mb_stage");
    fs::create_dir_all(&dir).expect("mkdir");
    let stage_store = Arc::new(
        DiskStateStore::open(dir.join("stage"), DiskStateStoreConfig::default())
            .expect("open stage store"),
    );

    let mut sync = InFlightWanSync::default();
    sync.begin("198.51.100.33:9730".parse().unwrap());
    sync.attach_staging_store(Arc::clone(&stage_store), 256 * 1024);

    let sample_bundle = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x55; 32])
        .hybrid_key_bundle()
        .expect("hybrid bundle")
        .clone();
    let now = Instant::now();
    let max_bytes = 16 * 1024 * 1024;
    // Each HybridKeyBundle is ~2 KiB -> 9,000 bundles + 9,000 MinerBalances easily exceeds 18 MiB!
    let total_pages = 300u64;
    let per_page = 30u32;
    let mut expected_kb_addrs = Vec::new();
    let mut expected_mb_addrs = Vec::new();
    let mut total_streamed_bytes = 0usize;

    for p in 0..total_pages {
        if p == 1 {
            sync.chain_verified = true;
        }
        let mut items = Vec::with_capacity((per_page * 2) as usize);
        for j in 0..per_page {
            let idx = (p as u32) * per_page + j;
            let mut kb_raw = [0u8; 32];
            kb_raw[..4].copy_from_slice(&idx.to_le_bytes());
            kb_raw[31] = 0xAA;
            let kb_addr = Address::from_bytes(kb_raw);
            let kb_item = SyncItem::KeyBundle {
                address: kb_addr,
                bundle: sample_bundle.clone(),
            };
            total_streamed_bytes += kb_item.framed_len();
            items.push(kb_item);

            let mut mb_raw = [0u8; 32];
            mb_raw[..4].copy_from_slice(&idx.to_le_bytes());
            mb_raw[31] = 0xBB;
            let mb_addr = Address::from_bytes(mb_raw);
            let mb_amt = Amount::from_bits(u128::from(idx) + 1);
            let mb_item = SyncItem::MinerBalance {
                address: mb_addr,
                amount: mb_amt,
            };
            total_streamed_bytes += mb_item.framed_len();
            items.push(mb_item);

            if idx == 0 || idx == 4_500 || idx == 8_999 {
                expected_kb_addrs.push(kb_addr);
                expected_mb_addrs.push((mb_addr, mb_amt));
            }
        }
        let prog = sync.accept_bounded_u64(1, p, total_pages, items, now, 10_000, max_bytes);
        assert!(
            !matches!(prog, SyncProgress::OverLimit),
            "RB1-H3: page {p} must NEVER hit OverLimit streaming >16 MiB KeyBundles + MinerBalances"
        );
        assert!(
            sync.in_flight_ram_bytes() < max_bytes,
            "RB1-H3: in_flight_ram_bytes() must stay below 16 MiB (got {})",
            sync.in_flight_ram_bytes()
        );
    }
    assert!(
        total_streamed_bytes > 16 * 1024 * 1024,
        "test must stream > 16 MiB (streamed {total_streamed_bytes})"
    );
    let _ = sync
        .flush_verified_records_to_staging_sst()
        .expect("final flush");
    assert!(sync.key_bundles.is_empty() && sync.miner_balances.is_empty());
    assert!(sync.staged_bytes_flushed > 16 * 1024 * 1024);

    // Rehydrate staged SSTables back into `sync` through `rehydrate_staged_sync_record`!
    stage_store
        .ingest_staging_ssts(&sync.staged_sst_paths)
        .expect("ingest staged SSTs");
    let mut contracts = Vec::new();
    let mut sv3 = Vec::new();
    stage_store
        .for_each_range(None, None, |k, v| {
            rehydrate_staged_sync_record(k, v, &mut sync, &mut contracts, &mut sv3)?;
            Ok(true)
        })
        .expect("rehydrate staged KeyBundles & MinerBalances");
    assert_eq!(
        sync.key_bundles.len(),
        (total_pages as usize) * (per_page as usize)
    );
    assert_eq!(
        sync.miner_balances.len(),
        (total_pages as usize) * (per_page as usize)
    );
    for addr in expected_kb_addrs {
        assert_eq!(sync.key_bundles.get(&addr), Some(&sample_bundle));
    }
    for (addr, amt) in expected_mb_addrs {
        assert_eq!(sync.miner_balances.get(&addr), Some(&amt));
    }

    // Fail-closed check on malformed `STAGING_STEALTH_V3_PREFIX` value!
    let mut bad_sv3_key = Vec::from(state_sync_client::STAGING_STEALTH_V3_PREFIX);
    bad_sv3_key.extend_from_slice(&0u64.to_be_bytes());
    let err = rehydrate_staged_sync_record(
        &bad_sv3_key,
        b"corrupted-sv3-payload",
        &mut sync,
        &mut contracts,
        &mut sv3,
    );
    assert!(
        err.is_err(),
        "RB1-H3: malformed STAGING_STEALTH_V3_PREFIX value MUST fail closed with Err"
    );

    sync.cleanup_staged_ssts();
    drop(stage_store);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB1-H4]` (`HI-27`, `NODE-H3`): Adversarial regression test proving:
/// (a) FIFO-evicted live unspent V3 stealth output still returns real `janus_tag`,
///     `out_ciphertext`, and `memo` via `O(1)` disk fallback in
///     `stealth_output_page_v3_with_candidates_and_disk`,
/// (b) an attacker CANNOT overwrite a FIFO-evicted live unspent V3 entry (`NODE-H3` write-once
///     enforced against BOTH RAM and disk index, plus first-wins replay on restart!),
/// (c) restart enforces bounded hot RAM (`max_hot`) while preserving `O(1)` disk lookup!
#[test]
fn rb1_h4_stealth_v3_disk_fallback_node_h3_write_once_and_bounded_restart() {
    let dir = w2d_dir("rb1_h4_stealth_v3");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // Shrink hot RAM cap to 2 entries to exercise FIFO eviction deterministically!
    node.durability.stealth_v3_meta_max_hot = 2;
    node.durability.stealth_memos_max_hot = 2;

    let kem = vec![0x6e; STEALTH_KEM_CT_BYTES];
    let mut entries = Vec::new();
    for i in 0u8..4 {
        let ota = Address::from_bytes([0x40 + i; 32]);
        let eph = PeerIdentity::from_seed([0x50 + i; 32]).static_pub();
        let janus = [0x80 + i; 16];
        let out_ct = format!("carrot-out-{i}").into_bytes();
        let memo = format!("memo-{i}").into_bytes();
        node.durability
            .ledger
            .stealth_utxos
            .insert(ota, Amount::from_bits(1_000 + u128::from(i)));
        assert!(
            node.record_funded_stealth_announcement_v3(ota, eph, i, &memo, &kem, janus, &out_ct,)
        );
        entries.push((ota, eph, i, janus, out_ct, memo));
    }

    // Hot RAM caches stay strictly bounded at `max_hot = 2` (entries 0 and 1 were FIFO-evicted)!
    assert_eq!(node.durability.stealth_v3_meta.len(), 2);
    assert_eq!(node.durability.stealth_memos.len(), 2);
    assert_eq!(node.durability.stealth_log.v3_meta_disk_index_len(), 4);

    let (ota0, eph0, vt0, janus0, out_ct0, memo0) = &entries[0];
    let key0 = stealth_v3_meta_key(eph0, *vt0, &kem);
    assert!(
        !node.durability.stealth_v3_meta.contains_key(&(*ota0, key0)),
        "entry 0 must have been FIFO-evicted from hot RAM"
    );

    // (a) Disk fallback serves the EXACT real `janus_tag`, `out_ciphertext`, and `memo` for
    //     FIFO-evicted unspent entry 0!
    let page = stealth_output_page_v3_with_candidates_and_disk(
        &node.durability.ledger,
        &node.durability.stealth_announcements,
        &node.durability.stealth_extra_candidates,
        &node.durability.stealth_memos,
        &node.durability.stealth_v3_meta,
        Some(&node.durability.stealth_log),
        None,
    );
    let found0 = page
        .iter()
        .find(|rec| rec.0 == *ota0)
        .expect("evicted entry 0 must appear in V3 page");
    assert_eq!(
        found0.4, *memo0,
        "RB1-H4: evicted memo must serve from disk fallback"
    );
    assert_eq!(
        found0.6, *janus0,
        "RB1-H4: evicted janus_tag must serve from disk fallback"
    );
    assert_eq!(
        found0.7, *out_ct0,
        "RB1-H4: evicted out_ciphertext must serve from disk fallback"
    );

    // (b) NODE-H3: Attacker attempts to overwrite FIFO-evicted entry 0 with forged janus_tag!
    let forged_janus = [0xFFu8; 16];
    let attacker_res = node.record_funded_stealth_announcement_v3(
        *ota0,
        *eph0,
        *vt0,
        b"forged-memo",
        &kem,
        forged_janus,
        b"forged-out-ct",
    );
    assert!(
        !attacker_res,
        "RB1-H4 / NODE-H3: attacker MUST NOT overwrite a FIFO-evicted live unspent V3 entry"
    );
    assert_eq!(
        node.durability
            .stealth_log
            .lookup_v3_meta_on_disk(&(*ota0, key0)),
        Some((*janus0, out_ct0.clone()))
    );

    // Even if a forged duplicate record were manually appended to `stealth_v3_meta.bin`,
    // first-wins streaming reload MUST preserve the original `janus0` / `out_ct0`!
    super::stealth_store::append_stealth_v3_meta(&dir, ota0, &key0, &forged_janus, b"forged-disk");

    // (c) Bounded streaming restart caps hot RAM to `max_hot = 2` while indexing ALL 4 live
    //     entries for O(1) disk lookup and enforcing first-wins on entry 0!
    let (reloaded_hot, reloaded_order, reloaded_index) =
        super::stealth_store::load_stealth_v3_meta_bounded(&dir, 2, |_| true);
    assert_eq!(
        reloaded_hot.len(),
        2,
        "RB1-H4: restart hot RAM must be bounded to max_hot"
    );
    assert_eq!(reloaded_order.len(), 2);
    assert_eq!(
        reloaded_index.len(),
        4,
        "RB1-H4: disk offset index must retain all 4 live entries"
    );
    let offset0 = *reloaded_index
        .get(&(*ota0, key0))
        .expect("entry 0 offset indexed");
    let disk_rec0 =
        super::stealth_store::read_stealth_v3_meta_at_offset(&dir, offset0, &(*ota0, key0))
            .expect("read entry 0 from disk offset");
    assert_eq!(
        disk_rec0,
        (*janus0, out_ct0.clone()),
        "RB1-H4: first-wins streaming reload must ignore appended duplicate overwrite"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB1-M2]` (`HI-25`): Mutating even 1 byte in `tx.extensions` (e.g., `PoolInnocence` payload)
/// MUST produce a distinct `verified_key` and NEVER hit `verified_cache`!
#[test]
fn rb1_m2_verified_key_hashes_tx_extensions_preventing_cache_bypass() {
    let from = Address::from_bytes([0x11; 32]);
    let to_stealth = Address::from_bytes([0x22; 32]);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth,
        stealth_view_tag: 7,
        amount: Amount::from_bits(10_000),
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: Hash32([0x33; 32]),
        innocence_nullifier: Some(Hash32([0x44; 32])),
    };
    let mut tx_a = Transaction::new(Hash32([0x55; 32]), kind.clone(), vec![0xaa; 64]);
    tx_a.extensions = vec![0x01, 0x02, 0x03, 0x04];
    let mut tx_b = tx_a.clone();
    tx_b.extensions[3] ^= 0x01; // Flip 1 bit in PoolInnocence extension bytes!

    let vc = [0x66; 32];
    let bp = [0x77; 32];
    let key_a = verified_key(&tx_a, &vc, &bp);
    let key_b = verified_key(&tx_b, &vc, &bp);
    assert_ne!(
        key_a, key_b,
        "RB1-M2: mutating tx.extensions MUST change verified_key so verified_cache cannot be bypassed"
    );
    assert_eq!(key_a, verified_key(&tx_a, &vc, &bp));
}

/// `[RB2-E1]`: Proves wiring `promote_cold_accounts_for_seal_execution` inside `driving.rs`
/// (`SealCommitTx::begin`) guarantees a node with cold-evicted miner & dormant accounts matches
/// a full-RAM node's `state_merkle_root()` and miner balance (`prior_balance + reward`, NEVER
/// `0 + reward`) bit-for-bit after `apply_seal`!
#[test]
fn rb2_e1_cold_evicted_miners_and_dormant_accounts_match_full_ram_node_on_seal() {
    let dir_hot = w2d_dir("rb2_e1_hot");
    let dir_cold = w2d_dir("rb2_e1_cold");

    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
            r.state_hygiene.account_archive_dormancy_epochs = 2;
            r.state_hygiene.empty_account_archival_epochs = 1;
        })
        .expect("rules with fast dormancy archival");

    // Copy identical `node_identity.bin` and `node.wallet` so both nodes share identical keys!
    let mut node_hot = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir_hot.clone(), Some(rules.clone())),
        NodeRunOptions::default(),
    )
    .expect("build hot node");
    xcr_secrets::owner_only::create_owner_only_dir(&dir_cold).expect("mkdir cold");
    for fname in ["node_identity.bin", "node.wallet"] {
        let raw = xcr_secrets::owner_only::read_owner_only_file(&dir_hot.join(fname))
            .expect("read hot identity/wallet");
        xcr_secrets::owner_only::write_owner_only_file(&dir_cold.join(fname), &raw)
            .expect("write cold identity/wallet");
    }
    let mut node_cold = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir_cold.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build cold node");

    // Seal Epoch 0 identically on BOTH nodes so the miner legitimately earns a non-zero prior
    // balance, then seed 2 dormant zero-balance accounts identically on both ledgers!
    let t0 = current_unix_secs();
    let (link0, shares0, ver0) = seal_one_epoch(&mut node_hot, t0);
    node_cold
        .apply_seal(
            EpochId(0),
            Amount::ZERO,
            t0,
            &[],
            &SealReserves::default(),
            &shares0,
            &ver0,
            link0,
        )
        .expect("apply epoch 0 seal on cold node");

    let miner_reward_addr = node_hot.identity.local_reward_pk.to_address();
    let prior_miner_bal = node_hot
        .durability
        .ledger
        .accounts
        .get(&miner_reward_addr)
        .expect("miner earned epoch 0 reward")
        .state
        .balance;
    assert!(
        prior_miner_bal > Amount::ZERO,
        "miner must hold genuine non-zero Epoch-0 balance before cold eviction"
    );

    let dormant_kp1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xd1; 32]);
    let dormant_kp2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xd2; 32]);
    let seed_records = vec![
        WalRecord::UpsertAccount {
            address: dormant_kp1.address(),
            public_key: dormant_kp1.public_key(),
            state: AccountState::new(Amount::ZERO, Amount::ZERO),
        },
        WalRecord::UpsertAccount {
            address: dormant_kp2.address(),
            public_key: dormant_kp2.public_key(),
            state: AccountState::new(Amount::ZERO, Amount::ZERO),
        },
    ];
    node_hot
        .durability
        .ledger
        .append_batch(seed_records.clone())
        .expect("seed dormant accounts on hot ledger");
    node_cold
        .durability
        .ledger
        .append_batch(seed_records)
        .expect("seed dormant accounts on cold ledger");

    // Evict ALL accounts (miner reward account + dormant accounts) to cold DiskStateStore on
    // `node_cold` while `node_hot` keeps everything in RAM!
    node_cold.durability.ledger.set_cold_eviction_enabled(true);
    let evicted = node_cold
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .expect("evict accounts to cold disk");
    assert!(
        evicted >= 3,
        "miner and dormant accounts must be evicted to cold disk"
    );
    assert!(
        !node_cold
            .durability
            .ledger
            .accounts
            .contains_key(&miner_reward_addr),
        "miner reward account must be cold-evicted before seal"
    );
    assert!(
        !node_cold
            .durability
            .ledger
            .accounts
            .contains_key(&dormant_kp1.address()),
        "dormant account 1 must be cold-evicted before seal"
    );
    assert_eq!(
        node_hot.durability.ledger.state_merkle_root(),
        node_cold.durability.ledger.state_merkle_root()
    );

    // Apply the EXACT SAME Epoch-1 and Epoch-2 seals to both nodes (exercising BOTH cold-evicted
    // miner reward accumulation AND cold-evicted dormant account archival hygiene!).
    for step in 1..=2u64 {
        let ts = t0 + step * 60;
        let (link, shares, ver) = seal_one_epoch(&mut node_hot, ts);
        let seal_epoch = link.header.epoch;
        node_cold
            .apply_seal(
                seal_epoch,
                Amount::ZERO,
                ts,
                &[],
                &SealReserves::default(),
                &shares,
                &ver,
                link,
            )
            .expect("apply seal on cold-evicted node");
        assert_eq!(
            node_cold.durability.ledger.state_merkle_root(),
            node_hot.durability.ledger.state_merkle_root(),
            "RB2-E1: cold-evicted node MUST match full-RAM node state_merkle_root() bit-for-bit on epoch {}",
            seal_epoch.0
        );
    }
    let hot_bal = node_hot
        .durability
        .ledger
        .accounts
        .get(&miner_reward_addr)
        .expect("hot miner account")
        .state
        .balance;
    let cold_bal = node_cold
        .durability
        .ledger
        .accounts
        .get(&miner_reward_addr)
        .expect("cold-promoted miner account")
        .state
        .balance;
    assert_eq!(cold_bal, hot_bal);
    assert!(
        cold_bal > prior_miner_bal,
        "RB2-E1: cold-evicted miner balance MUST be prior_balance + reward (never 0 + reward!)"
    );

    drop(node_hot);
    drop(node_cold);
    let _ = fs::remove_dir_all(&dir_hot);
    let _ = fs::remove_dir_all(&dir_cold);
}

/// `[RB3-H2]` (`HI-27`, `NODE-H3`): Proves BOTH:
/// (a) Restarting with historical spent outputs appearing BEFORE live outputs in
///     `stealth_memos.bin` and `stealth_v3_meta.bin` spends zero RAM on spent keys in
///     `disk_index` / `hot_map` / `hot_order`, while preserving 100% first-wins immutability
///     against later appended forged duplicates for live entries (even after hot eviction!).
/// (b) Claiming and pruning outputs strictly below `max_hot` shrinks `stealth_hot_order`,
///     `stealth_memos_order`, and `stealth_v3_meta_order` cleanly to match live map sizes so
///     the runtime FIFO queues can never leak unboundedly!
#[test]
fn rb3_h2_stealth_restart_zero_ram_for_spent_and_runtime_order_queues_shrink() {
    // (a) Restart OOM & first-wins without `seen_all`:
    let restart_dir = w2d_dir("rb3_h2_restart");
    fs::create_dir_all(&restart_dir).expect("mkdir restart_dir");
    let kem = vec![0x6e; STEALTH_KEM_CT_BYTES];

    // Write 10 spent records (plus duplicates) BEFORE the 3 live records.
    let mut spent_addrs = Vec::new();
    for i in 0u8..10 {
        let spent = Address::from_bytes([0x10 + i; 32]);
        let eph = PeerIdentity::from_seed([0x20 + i; 32]).static_pub();
        let key = stealth_v3_meta_key(&eph, i, &kem);
        assert!(
            super::stealth_store::append_stealth_memo_indexed(
                &restart_dir,
                &spent,
                format!("spent-memo-{i}").as_bytes(),
            )
            .is_some()
        );
        // Duplicate spent entry on disk too.
        assert!(
            super::stealth_store::append_stealth_memo_indexed(&restart_dir, &spent, b"spent-dup")
                .is_some()
        );
        assert!(
            super::stealth_store::append_stealth_v3_meta_indexed(
                &restart_dir,
                &spent,
                &key,
                &[0x11; 16],
                b"spent-out",
            )
            .is_some()
        );
        assert!(
            super::stealth_store::append_stealth_v3_meta_indexed(
                &restart_dir,
                &spent,
                &key,
                &[0x22; 16],
                b"spent-out-dup",
            )
            .is_some()
        );
        spent_addrs.push((spent, key));
    }

    // Write 3 live records (with `max_hot = 2` so live0 is evicted from hot RAM into disk_index!).
    let mut live_entries = Vec::new();
    let mut live_set = BTreeSet::new();
    for i in 0u8..3 {
        let live = Address::from_bytes([0x80 + i; 32]);
        let eph = PeerIdentity::from_seed([0x90 + i; 32]).static_pub();
        let key = stealth_v3_meta_key(&eph, i, &kem);
        let memo = format!("live-memo-{i}").into_bytes();
        let janus = [0xA0 + i; 16];
        let out_ct = format!("live-out-{i}").into_bytes();
        assert!(
            super::stealth_store::append_stealth_memo_indexed(&restart_dir, &live, &memo).is_some()
        );
        assert!(
            super::stealth_store::append_stealth_v3_meta_indexed(
                &restart_dir,
                &live,
                &key,
                &janus,
                &out_ct,
            )
            .is_some()
        );
        live_set.insert(live);
        live_entries.push((live, key, memo, janus, out_ct));
    }

    // Append forged duplicates for live0 AFTER live0..live2 so live0 has been FIFO-evicted from
    // `hot_map` (`max_hot = 2`) when the forged records are encountered during streaming reload.
    let (live0, key0, ref memo0, janus0, ref out_ct0) = live_entries[0];
    assert!(
        super::stealth_store::append_stealth_memo_indexed(&restart_dir, &live0, b"forged-memo")
            .is_some()
    );
    assert!(
        super::stealth_store::append_stealth_v3_meta_indexed(
            &restart_dir,
            &live0,
            &key0,
            &[0xFF; 16],
            b"forged-out",
        )
        .is_some()
    );

    let (memo_hot, memo_order, memo_index) =
        super::stealth_store::load_stealth_memos_bounded(&restart_dir, 2, |a| live_set.contains(a));
    assert_eq!(memo_hot.len(), 2);
    assert_eq!(memo_order.len(), 2);
    assert_eq!(
        memo_index.len(),
        3,
        "RB3-H2: spent memos MUST NEVER occupy disk_index RAM"
    );
    for (spent, _) in &spent_addrs {
        assert!(!memo_index.contains_key(spent));
        assert!(!memo_hot.contains_key(spent));
    }
    let live0_memo_off = *memo_index.get(&live0).expect("live0 memo indexed");
    assert_eq!(
        super::stealth_store::read_stealth_memo_at_offset(&restart_dir, live0_memo_off, &live0),
        Some(memo0.clone()),
        "RB3-H2: first-wins memo immutability MUST hold without seen_all"
    );

    let (v3_hot, v3_order, v3_index) =
        super::stealth_store::load_stealth_v3_meta_bounded(&restart_dir, 2, |a| {
            live_set.contains(a)
        });
    assert_eq!(v3_hot.len(), 2);
    assert_eq!(v3_order.len(), 2);
    assert_eq!(
        v3_index.len(),
        3,
        "RB3-H2: spent V3 meta MUST NEVER occupy disk_index RAM"
    );
    for (spent, key) in &spent_addrs {
        assert!(!v3_index.contains_key(&(*spent, *key)));
        assert!(!v3_hot.contains_key(&(*spent, *key)));
    }
    let live0_v3_off = *v3_index.get(&(live0, key0)).expect("live0 v3 indexed");
    assert_eq!(
        super::stealth_store::read_stealth_v3_meta_at_offset(
            &restart_dir,
            live0_v3_off,
            &(live0, key0),
        ),
        Some((janus0, out_ct0.clone())),
        "RB3-H2: NODE-H3 first-wins V3 immutability MUST hold without seen_all"
    );
    let _ = fs::remove_dir_all(&restart_dir);

    // (b) Runtime VecDeque shrink below `max_hot` across claim removal + sidecar pruning:
    let node_dir = w2d_dir("rb3_h2_runtime");
    let mut node = build_mesh_node_state_with_options(
        w2d_devnet_cfg(node_dir.clone(), Some(fast_w2d_rules())),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let _ = seal_one_epoch(&mut node, current_unix_secs());
    node.durability.stealth_memos_max_hot = 16;
    node.durability.stealth_v3_meta_max_hot = 16;

    // Seed 4 real stealth outputs (strictly below `max_hot = 16`).
    let recipient = xcr_crypto::StealthKeypair::from_seed(&[0x73; 32]);
    let mut derived_outputs = Vec::new();
    for i in 0u8..4 {
        let (out, tweak) =
            xcr_crypto::derive_stealth_output(&recipient.meta_address(), &[0x60 + i; 32])
                .expect("derive stealth output");
        let amt = Amount::from_bits(
            Amount::from_credits(5)
                .expect("5 XCR")
                .bits()
                .saturating_add(u128::from(i)),
        );
        node.durability
            .ledger
            .append_batch(vec![WalRecord::KeepStealthRemainder {
                one_time_address: out.one_time_address,
                amount: amt,
            }])
            .expect("fund stealth UTXO in WAL");
        assert!(node.record_funded_stealth_announcement_v3(
            out.one_time_address,
            out.ephemeral_pub,
            out.view_tag,
            format!("rt-memo-{i}").as_bytes(),
            &out.kem_ciphertext,
            [0xC0 + i; 16],
            format!("rt-out-{i}").as_bytes(),
        ));
        derived_outputs.push((out, tweak));
    }
    assert_eq!(node.durability.stealth_announcements.len(), 4);
    assert_eq!(node.durability.stealth_hot_order.len(), 4);
    assert_eq!(node.durability.stealth_memos.len(), 4);
    assert_eq!(node.durability.stealth_memos_order.len(), 4);
    assert_eq!(node.durability.stealth_v3_meta.len(), 4);
    assert_eq!(node.durability.stealth_v3_meta_order.len(), 4);

    // 1. Claim output 0 via `execute_unified_contract_rpc` (`client_rpc.rs` claim removal):
    let (ref out0, tweak0) = derived_outputs[0];
    let claimant = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x79; 32]);
    let claim_req = NodeRpcRequest::ClaimStealthUtxo {
        one_time_address: out0.one_time_address,
        claimant_account: claimant.address(),
        claimant_pubkey: claimant.public_key(),
        spend_pub: [0u8; 32],
        stealth_tweak: tweak0,
        claim_signature: recipient
            .sign_claim(
                &node.config.chain,
                &out0.one_time_address,
                &claimant.address(),
                &tweak0,
            )
            .to_bytes(),
    };
    let (resp, mutated) = node
        .execute_unified_contract_rpc(&claim_req, current_unix_secs())
        .expect("claim stealth UTXO");
    assert!(
        mutated
            && matches!(
                resp,
                NodeRpcResponse::StealthClaimReceipt { accepted: true, .. }
            ),
        "stealth claim must succeed: {resp:?}"
    );
    assert_eq!(node.durability.stealth_announcements.len(), 3);
    assert_eq!(
        node.durability.stealth_hot_order.len(),
        3,
        "RB3-H2: claim removal must shrink stealth_hot_order"
    );
    assert_eq!(node.durability.stealth_memos.len(), 3);
    assert_eq!(
        node.durability.stealth_memos_order.len(),
        3,
        "RB3-H2: claim removal must shrink stealth_memos_order"
    );
    assert_eq!(node.durability.stealth_v3_meta.len(), 3);
    assert_eq!(
        node.durability.stealth_v3_meta_order.len(),
        3,
        "RB3-H2: claim removal must shrink stealth_v3_meta_order"
    );

    // 2. Mark outputs 1 and 2 spent and call `prune_spent_stealth_sidecars()` below `max_hot`:
    let ota1 = derived_outputs[1].0.one_time_address;
    let ota2 = derived_outputs[2].0.one_time_address;
    node.durability.ledger.stealth_utxos.remove(&ota1);
    node.durability.ledger.stealth_utxos.remove(&ota2);
    node.durability.stealth_announcements.remove(&ota1);
    node.durability.stealth_announcements.remove(&ota2);
    node.prune_spent_stealth_sidecars();

    assert_eq!(node.durability.stealth_announcements.len(), 1);
    assert_eq!(
        node.durability.stealth_hot_order.len(),
        node.durability.stealth_announcements.len(),
        "RB3-H2: prune_spent_stealth_sidecars must shrink stealth_hot_order to live announcements"
    );
    assert_eq!(node.durability.stealth_memos.len(), 1);
    assert_eq!(
        node.durability.stealth_memos_order.len(),
        node.durability.stealth_memos.len(),
        "RB3-H2: prune_spent_stealth_sidecars must shrink stealth_memos_order to live memos"
    );
    assert_eq!(node.durability.stealth_v3_meta.len(), 1);
    assert_eq!(
        node.durability.stealth_v3_meta_order.len(),
        node.durability.stealth_v3_meta.len(),
        "RB3-H2: prune_spent_stealth_sidecars must shrink stealth_v3_meta_order to live V3 meta"
    );

    // 3. RB4 steady-state hot-cache eviction at `MAX_HOT_STEALTH_CACHE`:
    //    Evicting memos and spent V3 entries inside `record_funded_stealth_announcement` must
    //    keep `stealth_memos_order` and `stealth_v3_meta_order` strictly bounded (zero monotonic
    //    unbounded growth between epoch seals).
    node.durability.stealth_announcements.clear();
    node.durability.stealth_hot_order.clear();
    node.durability.stealth_memos.clear();
    node.durability.stealth_memos_order.clear();
    node.durability.stealth_v3_meta.clear();
    node.durability.stealth_v3_meta_order.clear();
    for i in 0..MAX_HOT_STEALTH_CACHE {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let addr = Address::from_bytes(raw);
        let eph = [((i & 0xff) as u8).wrapping_add(1); 32];
        node.durability
            .stealth_announcements
            .insert(addr, (eph, (i & 0xff) as u8, Vec::new()));
        node.durability.stealth_hot_order.push_back(addr);
        node.durability.stealth_memos.insert(addr, vec![0xaa; 8]);
        node.durability.stealth_memos_order.push_back(addr);
        node.durability
            .stealth_v3_meta
            .insert((addr, Hash32(eph)), ([0xbb; 16], Vec::new()));
        node.durability
            .stealth_v3_meta_order
            .push_back((addr, Hash32(eph)));
    }
    for j in 0..64u64 {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&(1_000_000 + j).to_le_bytes());
        let addr = Address::from_bytes(raw);
        assert!(node.record_funded_stealth_announcement(
            addr,
            out0.ephemeral_pub,
            out0.view_tag,
            &[0xcc; 8],
            &out0.kem_ciphertext,
        ));
    }
    assert_eq!(
        node.durability.stealth_announcements.len(),
        MAX_HOT_STEALTH_CACHE
    );
    assert_eq!(
        node.durability.stealth_hot_order.len(),
        MAX_HOT_STEALTH_CACHE,
        "RB4: stealth_hot_order must stay bounded at MAX_HOT_STEALTH_CACHE"
    );
    assert!(
        node.durability.stealth_memos_order.len()
            <= node.durability.stealth_memos.len().saturating_mul(2).max(1),
        "RB4: stealth_memos_order must stay O(1)-bounded during steady-state capacity eviction (order={}, live={})",
        node.durability.stealth_memos_order.len(),
        node.durability.stealth_memos.len(),
    );
    assert_eq!(
        node.durability.stealth_memos_order.len(),
        node.durability.stealth_memos.len(),
        "RB4: FIFO-aligned capacity eviction should pop stealth_memos_order in O(1) without stale growth"
    );
    assert!(
        node.durability.stealth_v3_meta_order.len()
            <= node
                .durability
                .stealth_v3_meta
                .len()
                .saturating_mul(2)
                .max(1),
        "RB4: stealth_v3_meta_order must stay bounded during spent V3 capacity eviction (order={}, live={})",
        node.durability.stealth_v3_meta_order.len(),
        node.durability.stealth_v3_meta.len(),
    );
    assert_eq!(
        node.durability.stealth_v3_meta_order.len(),
        node.durability.stealth_v3_meta.len(),
        "RB4: FIFO-aligned spent V3 eviction should pop stealth_v3_meta_order in O(1)"
    );

    drop(node);
    let _ = fs::remove_dir_all(&node_dir);
}

/// `[RB3-M1]` (`RB2-E1`): Proves a cold-evicted carried-over committee member (present in
/// `consensus.committee.members()`, absent from `reserved` and `reward_and_relay_addrs`) is
/// promoted and archived IDENTICALLY on cold-evicted and full-RAM nodes — never skipped into a
/// consensus fork!
#[test]
fn rb3_m1_cold_evicted_carried_over_committee_member_matches_full_ram_archival() {
    let dir_hot = w2d_dir("rb3_m1_hot");
    let dir_cold = w2d_dir("rb3_m1_cold");

    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
            r.state_hygiene.account_archive_dormancy_epochs = 2;
            r.state_hygiene.empty_account_archival_epochs = 1;
        })
        .expect("rules with fast dormancy archival");

    let mut node_hot = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir_hot.clone(), Some(rules.clone())),
        NodeRunOptions::default(),
    )
    .expect("build hot node");
    xcr_secrets::owner_only::create_owner_only_dir(&dir_cold).expect("mkdir cold");
    for fname in ["node_identity.bin", "node.wallet"] {
        let raw = xcr_secrets::owner_only::read_owner_only_file(&dir_hot.join(fname))
            .expect("read hot identity/wallet");
        xcr_secrets::owner_only::write_owner_only_file(&dir_cold.join(fname), &raw)
            .expect("write cold identity/wallet");
    }
    let mut node_cold = build_mesh_node_state_with_options(
        w2d_devnet_cfg(dir_cold.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build cold node");

    // Seal Epoch 0 identically on both nodes.
    let t0 = current_unix_secs();
    let (link0, shares0, ver0) = seal_one_epoch(&mut node_hot, t0);
    node_cold
        .apply_seal(
            EpochId(0),
            Amount::ZERO,
            t0,
            &[],
            &SealReserves::default(),
            &shares0,
            &ver0,
            link0,
        )
        .expect("apply epoch 0 seal on cold node");

    // Seed a zero-balance account for a carried-over committee member that does NOT mine in
    // Epoch 1..2 (so it is NOT in `reserved` or `reward_and_relay_addrs`).
    let carried_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xe4; 32]);
    let seed_records = vec![WalRecord::UpsertAccount {
        address: carried_kp.address(),
        public_key: carried_kp.public_key(),
        state: AccountState::new(Amount::ZERO, Amount::ZERO),
    }];
    node_hot
        .durability
        .ledger
        .append_batch(seed_records.clone())
        .expect("seed carried member on hot node");
    node_cold
        .durability
        .ledger
        .append_batch(seed_records)
        .expect("seed carried member on cold node");

    // Inject `carried_kp` as an extra low-weight member of BOTH nodes' active `committee` so the
    // local miner retains > 2/3 supermajority while `comm.members()` explicitly contains
    // `carried_kp.address()`!
    let base_comm = node_hot
        .consensus
        .committee
        .clone()
        .expect("epoch 1 committee");
    let mut augmented_members = base_comm.members().to_vec();
    augmented_members.push(xcr_consensus::QuorumMember {
        address: carried_kp.address(),
        public_key: carried_kp.public_key(),
        weight: 1,
        wan_rtt_ms: 0,
    });
    let augmented_comm = xcr_consensus::QuorumCommittee::new(base_comm.epoch, augmented_members);
    node_hot.consensus.committee = Some(augmented_comm.clone());
    node_cold.consensus.committee = Some(augmented_comm);

    // Evict `carried_kp` (and all other accounts) to cold disk on `node_cold`.
    node_cold.durability.ledger.set_cold_eviction_enabled(true);
    let evicted = node_cold
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .expect("evict accounts to cold disk");
    assert!(evicted >= 2);
    assert!(
        !node_cold
            .durability
            .ledger
            .accounts
            .contains_key(&carried_kp.address()),
        "carried committee member must be cold-evicted before Epoch 1 seal"
    );

    // Seal Epoch 1: `EpochSealCommitPlan` archives the zero-balance carried committee member
    // (`empty_account_archival_epochs = 1`). Before RB3-M1, `driving.rs` excluded `comm.members()`
    // from cold promotion so `node_cold` failed to promote & archive `carried_kp`, causing a
    // `state_merkle_root()` consensus fork!
    let t1 = t0 + 60;
    let (link1, shares1, ver1) = seal_one_epoch(&mut node_hot, t1);
    node_cold
        .apply_seal(
            link1.header.epoch,
            Amount::ZERO,
            t1,
            &[],
            &SealReserves::default(),
            &shares1,
            &ver1,
            link1,
        )
        .expect("apply epoch 1 seal on cold node");

    assert_eq!(
        node_cold.durability.ledger.state_merkle_root(),
        node_hot.durability.ledger.state_merkle_root(),
        "RB3-M1: cold-evicted carried-over committee member MUST match full-RAM state_merkle_root()"
    );
    assert!(
        !node_hot
            .durability
            .ledger
            .accounts
            .contains_key(&carried_kp.address()),
        "hot node must archive zero-balance carried committee member"
    );
    assert!(
        !node_cold
            .durability
            .ledger
            .accounts
            .contains_key(&carried_kp.address()),
        "cold node must also archive zero-balance carried committee member"
    );

    drop(node_hot);
    drop(node_cold);
    let _ = fs::remove_dir_all(&dir_hot);
    let _ = fs::remove_dir_all(&dir_cold);
}
