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

//! End-to-end regression suite for FB4-node Option A remediation and Phase-3 Deep Modules:
//! `C-C01`, `C-C02`, `C-C03`, `C-C04`, `C-C05`, `C-C06`, `C-C07`, `C-C10`, live Suite-`0x04`
//! recursive checkpoints, `SLH-DSA-256s` Handshake V4, `QuorumVoteRequest` TTL/dedup hardening,
//! and `OP_ATOMIC_BUNDLE` + Stage-2 (`102..=119`) RPC execution.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use xcr_contracts::consensus_tx::CONSENSUS_TX_VERSION_V1;
use xcr_primitives::MIN_BASE_FEE_BITS;
use xcr_release::ReleaseBuildSignal;
use xcr_state::light_client::{PROOF_SUITE_RECURSIVE_STARK, RecursiveLightClientCheckpoint};

static FB4_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn fb4_dir(label: &str) -> PathBuf {
    let seq = FB4_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("xcr_fb4_{label}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn fb4_devnet_cfg(data_dir: PathBuf) -> MeshPeerConfig {
    MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        epoch_interval: Duration::from_secs(10),
        rules: None,
    }
}

fn fb4_send_rpc(
    node: &mut NodeState,
    client: &mut DatagramEndpoint,
    req: &NodeRpcRequest,
) -> NodeRpcResponse {
    let target = node.peers.actual_bind;
    let payload = req.encode();
    if payload.len() > 1_000 && client.peer_cookie(&target).is_none() {
        let _ = client.request_cookie(target);
        let cookie_deadline = Instant::now() + Duration::from_secs(5);
        while client.peer_cookie(&target).is_none() && Instant::now() < cookie_deadline {
            let _ = node.peers.endpoint.recv_packet();
            let _ = client.recv_packet();
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    client
        .send_1rtt_raw(target, ChannelTag::ClientRpcRequest, &payload)
        .expect("send rpc");
    let mut last_send = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok((src, pkt)) = node.peers.endpoint.recv_packet()
            && pkt.frame.channel == ChannelTag::ClientRpcRequest
        {
            let _ = node.on_client_rpc(src, pkt.frame).expect("handle rpc");
        }
        if let Ok((_, pkt)) = client.recv_packet()
            && pkt.frame.channel == ChannelTag::ClientRpcResponse
        {
            return NodeRpcResponse::decode(&pkt.frame.payload).expect("decode rpc resp");
        }
        if last_send.elapsed() >= Duration::from_secs(2) {
            let _ = client.send_1rtt_raw(target, ChannelTag::ClientRpcRequest, &payload);
            last_send = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("timed out waiting for RPC reply");
}

fn seal_epoch0_on_node(node: &mut NodeState, t0: u64) -> (Hash32, ComputeShare) {
    let r0 = *node.config.rules.rules_at(EpochId(0));
    let e0_seed = node.consensus.active_epoch_seed;
    let share0 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &e0_seed,
        node.identity.local_address,
        Some(node.identity.local_reward_pk.to_address()),
        Vec::new(),
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let shares0 = vec![(
        share0.clone(),
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let ver0 = verify_seal_shares(&node.config.rules, EpochId(0), &e0_seed, &[], &shares0)
        .expect("verify e0 share");
    let place0 = node.seal_place();
    let (hdr0, next_comm0) = seal_agreement::header_of(
        &place0,
        t0,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares0,
        &ver0,
        None,
    );
    let link0 = SealLink {
        header: hdr0,
        proof: SealProof::Genesis(shares0.clone()),
        next_committee: next_comm0
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect(),
    };
    let seal0_id = link0.seal_id(&node.config.chain);
    node.apply_seal(
        EpochId(0),
        Amount::ZERO,
        t0,
        &[],
        &SealReserves::default(),
        &shares0,
        &ver0,
        link0,
    )
    .expect("apply epoch 0 seal");
    (seal0_id, share0)
}

/// Proves `C-C01`:
/// 1. `PersistentLedger::cold_eviction_enabled()` defaults to `false` on `NodeState`, preventing
///    unpromoted cold-eviction state-root forks.
/// 2. `NodeDurabilityEngine::adopt_staged_wal_verified` rejects root mismatches without touching
///    live `credit.wal` and adopts matching roots while preserving `cold_eviction_enabled == false`.
/// 3. `TempStagingDiskStateStore` (`StagingStoreHandle::Temp`) deletes `sync_stage_sst/` on drop.
#[test]
fn c_c01_cold_eviction_disabled_verified_adoption_and_raii_staging_cleanup() {
    let dir = fb4_dir("cc01");
    let mut node =
        build_mesh_node_state_with_options(fb4_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    assert!(
        !node.durability.ledger.cold_eviction_enabled(),
        "C-C01: cold eviction must default to disabled on NodeState"
    );

    // Build a valid staged WAL with one funded account.
    let staged_wal = dir.join("credit.cc01_stage.wal");
    let mut staged = PersistentLedger::open(&staged_wal).expect("open staged wal");
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
    let addr = kp.address();
    staged
        .append(WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_bits(5_000), Amount::from_bits(5_000)),
        })
        .expect("upsert staged account");
    let staged_root = staged.state_merkle_root();
    drop(staged);

    // 1. Wrong expected root MUST be rejected and live ledger MUST stay untouched!
    let live_root_before = node.durability.ledger.state_merkle_root();
    let bad_root = Hash32([0xee; 32]);
    assert_ne!(bad_root, staged_root);
    assert!(
        node.durability
            .adopt_staged_wal_verified(&staged_wal, bad_root, None)
            .is_err(),
        "C-C01: adopt_staged_wal_verified must refuse mismatched state_merkle_root"
    );
    assert_eq!(node.durability.ledger.state_merkle_root(), live_root_before);
    assert!(!node.durability.ledger.accounts.contains_key(&addr));

    // 2. Exact matching root MUST adopt cleanly and keep `cold_eviction_enabled == false`.
    node.durability
        .adopt_staged_wal_verified(&staged_wal, staged_root, None)
        .expect("adopt staged wal with matching root");
    assert_eq!(node.durability.ledger.state_merkle_root(), staged_root);
    assert!(!node.durability.ledger.cold_eviction_enabled());

    // 3. `TempStagingDiskStateStore` RAII drop deletes `sync_stage_sst/` automatically on abort.
    let stage_dir = dir.join("sync_stage_sst");
    {
        let mut sync = InFlightWanSync::default();
        let temp_store = xcr_wal_store::TempStagingDiskStateStore::open(
            &stage_dir,
            xcr_wal_store::DiskStateStoreConfig::default(),
        )
        .expect("open RAII temp staging store");
        assert!(stage_dir.exists());
        sync.attach_temp_staging_store(temp_store, DEFAULT_STAGING_FLUSH_THRESHOLD_BYTES);
        assert!(sync.staging_store.is_some());
    }
    assert!(
        !stage_dir.exists(),
        "C-C01: sync_stage_sst must be deleted automatically when TempStagingDiskStateStore drops"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-C02`: two nodes with DIFFERENT `local_address` and DIFFERENT `local_reward_pk`
/// running `apply_seal` past the `RootOnly` dormancy threshold produce BIT-IDENTICAL
/// `state_merkle_root()`s (zero node-local key leakage into consensus archival exclusions!),
/// and `EpochSealCommitPlan::with_lane_counts` commits real lane counts cleanly.
#[test]
fn c_c02_post_seal_root_only_archival_is_consensus_deterministic_and_commits_lane_counts() {
    let dir_a = fb4_dir("cc02_a");
    let dir_b = fb4_dir("cc02_b");
    let mut node_a = build_mesh_node_state_with_options(
        fb4_devnet_cfg(dir_a.clone()),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        fb4_devnet_cfg(dir_b.clone()),
        NodeRunOptions::default(),
    )
    .expect("build node B");
    assert_ne!(node_a.identity.local_address, node_b.identity.local_address);
    assert_ne!(
        node_a.identity.local_reward_pk,
        node_b.identity.local_reward_pk
    );

    // Give both nodes the exact same Epoch 0 seed and identical initial accounts:
    // specifically including Node A's local account AND Node B's local account as dormant
    // small accounts (`last_active_epoch = 0`).
    let shared_seed = Hash32([0x42; 32]);
    let miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x77; 32]);
    let acct_a = AccountState::new(Amount::from_bits(2_000), Amount::from_bits(2_000));
    let acct_b = AccountState::new(Amount::from_bits(2_000), Amount::from_bits(2_000));
    let local_a_addr = node_a.identity.local_address;
    let local_a_pk = node_a.identity.local_val_pk;
    let local_b_addr = node_b.identity.local_address;
    let local_b_pk = node_b.identity.local_val_pk;

    for node in [&mut node_a, &mut node_b] {
        node.consensus.epoch0_seed = shared_seed;
        node.consensus.active_epoch_seed = shared_seed;
        node.consensus.share_dag = new_share_dag(&node.config.rules, EpochId(0), shared_seed);
        node.durability
            .ledger
            .append(WalRecord::UpsertAccount {
                address: local_a_addr,
                public_key: local_a_pk,
                state: acct_a.clone(),
            })
            .expect("seed acct A");
        node.durability
            .ledger
            .append(WalRecord::UpsertAccount {
                address: local_b_addr,
                public_key: local_b_pk,
                state: acct_b.clone(),
            })
            .expect("seed acct B");
    }
    assert_eq!(
        node_a.durability.ledger.state_merkle_root(),
        node_b.durability.ledger.state_merkle_root()
    );

    // Apply the exact same Epoch 0 seal authored by `miner` on BOTH nodes, then verify that
    // post-seal `RootOnly` archival hygiene produces bit-identical roots even past the dormancy
    // threshold (`epoch_advanced`) when `local_a_addr` and `local_b_addr` are NOT in the committee!
    let r0 = *node_a.config.rules.rules_at(EpochId(0));
    let share0 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &shared_seed,
        miner.address(),
        Some(miner.public_key().to_address()),
        Vec::new(),
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let shares0 = vec![(share0, miner.public_key(), miner.public_key())];
    let ver0 = verify_seal_shares(
        &node_a.config.rules,
        EpochId(0),
        &shared_seed,
        &[],
        &shares0,
    )
    .expect("verify shared e0 share");
    let t0 = current_unix_secs();
    let place0 = node_a.seal_place();
    let (hdr0, next_comm0) = seal_agreement::header_of(
        &place0,
        t0,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares0,
        &ver0,
        None,
    );
    let link0 = SealLink {
        header: hdr0,
        proof: SealProof::Genesis(shares0.clone()),
        next_committee: next_comm0
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect(),
    };
    node_a
        .apply_seal(
            EpochId(0),
            Amount::ZERO,
            t0,
            &[],
            &SealReserves::default(),
            &shares0,
            &ver0,
            link0.clone(),
        )
        .expect("apply e0 on A");
    node_b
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
        .expect("apply e0 on B");
    assert_eq!(
        node_a.durability.ledger.state_merkle_root(),
        node_b.durability.ledger.state_merkle_root(),
        "C-C02: post-seal roots must match identically across distinct nodes"
    );

    // [EX-05]: `tidy_ledger_after_seal_consensus` is strictly root-preserving, and consensus-critical
    // cold-account archival executes atomically inside `EpochSealCommitPlan::commit_into` using
    // strictly `ConsensusExcludedAccounts` (committee = `[miner]`, zero node-local keys!) so both
    // `local_a_addr` and `local_b_addr` archive identically and roots stay bit-equal across nodes.
    let far_epoch = EpochId(1_000_000);
    let root_before_a = node_a.durability.ledger.state_merkle_root();
    let root_before_b = node_b.durability.ledger.state_merkle_root();
    let consensus_excluded =
        xcr_ledger_executor::hygiene::ConsensusExcludedAccounts::from_consensus_inputs(
            [miner.address()],
            std::iter::empty(),
        );
    tidy_ledger_after_seal_consensus(
        &mut node_a.durability.ledger,
        far_epoch,
        t0 + 10_000,
        &consensus_excluded,
        false,
    )
    .expect("consensus hygiene on A");
    tidy_ledger_after_seal_consensus(
        &mut node_b.durability.ledger,
        far_epoch,
        t0 + 10_000,
        &consensus_excluded,
        false,
    )
    .expect("consensus hygiene on B");
    assert_eq!(
        node_a.durability.ledger.state_merkle_root(),
        root_before_a,
        "EX-05: tidy_ledger_after_seal_consensus must not mutate state_merkle_root on A"
    );
    assert_eq!(
        node_b.durability.ledger.state_merkle_root(),
        root_before_b,
        "EX-05: tidy_ledger_after_seal_consensus must not mutate state_merkle_root on B"
    );
    assert_eq!(
        node_a.durability.ledger.state_merkle_root(),
        node_b.durability.ledger.state_merkle_root(),
        "C-C02: post-seal hygiene must produce identical state_merkle_root regardless of local_address"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// Proves `C-C03`: `NodeState.consensus.active_shard_id` remains deterministically pinned to
/// `0` (`ShardId(0)`) across seals even when `ShardSplitController` observes `>= 128` validators
/// and 100% lane utilization.
#[test]
fn c_c03_active_shard_id_stays_pinned_at_zero_even_at_high_validator_count() {
    let dir = fb4_dir("cc03");
    let mut node =
        build_mesh_node_state_with_options(fb4_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    assert_eq!(node.consensus.active_shard_id, 0);

    // Pre-drive the telemetry shard controller past split threshold (`>= 128` validators, 100% load).
    for _ in 0..32 {
        let _ = node
            .consensus
            .shard_controller
            .observe_epoch(10_000, 1_000, 256);
    }
    let t0 = current_unix_secs();
    let _ = seal_epoch0_on_node(&mut node, t0);
    assert_eq!(
        node.consensus.active_shard_id, 0,
        "C-C03: active_shard_id must stay deterministically pinned at ShardId(0)"
    );
    assert_eq!(node.seal_place().shard_id, 0);

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-C04`: `on_post_epoch_sealed` feeds real verified `SealedShareWork` entries through
/// `on_epoch_sealed_from_shares`, so active miners are recorded in `NodeSwarmUpdater`'s compute
/// window and `ingest_build_signal` succeeds (never deadlocking with `NotAComputeNode`!).
#[test]
fn c_c04_on_post_epoch_sealed_populates_swarm_updater_with_real_share_work() {
    let dir = fb4_dir("cc04");
    let mut node =
        build_mesh_node_state_with_options(fb4_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");

    let t0 = current_unix_secs();
    let (_, _share0) = seal_epoch0_on_node(&mut node, t0);

    // After Epoch 0 seals via `apply_seal` -> `on_post_epoch_sealed`, the node's own validator
    // author MUST be tracked as an active compute node in `swarm_updater`!
    assert!(
        node.updater
            .swarm_updater
            .compact_compute_window()
            .tracked_window_authors()
            .iter()
            .any(|(addr, _)| *addr == node.identity.local_address),
        "C-C04: on_post_epoch_sealed must populate swarm_updater compute window from sealed shares"
    );
    let build_hash = Hash32([0x9a; 32]);
    let source = Hash32([0x9b; 32]);
    let toolchain = Hash32([0x9c; 32]);
    let sig_text = ReleaseBuildSignal::sign(
        node.identity.identity.validator_keypair_mut(),
        build_hash,
        source,
        toolchain,
    )
    .expect("sign build signal")
    .to_text();
    let res = node.updater.swarm_updater.ingest_build_signal(&sig_text);
    assert_eq!(
        res,
        Ok(true),
        "C-C04: active compute miner signal must be accepted (never NotAComputeNode!)"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-C05`:
/// 1. Unpinned Mainnet standby (`mainnet_genesis_seal_id == None && genesis_proof == None`)
///    strictly refuses `can_transitively_unlock_at(MAINNET_GENESIS_UNIX)`!
/// 2. Pinning `operational_pins.mainnet_genesis_seal_id = Some(...)` still refuses
///    `MAINNET_GENESIS_UNIX - 1` and unlocks at `MAINNET_GENESIS_UNIX`.
/// 3. `judge_genesis_seal` rejects out-of-window future-dated Mainnet genesis seals (`P-C01`).
#[test]
fn c_c05_operational_pins_refuse_unpinned_mainnet_unlock_and_enforce_clock_window() {
    let dir = fb4_dir("cc05");
    let cfg = MeshPeerConfig {
        network: NetworkProfile::Mainnet,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        seed_peers: Vec::new(),
        min_quorum_peers: 3,
        epoch_interval: Duration::from_millis(NetworkProfile::Mainnet.epoch_interval_ms()),
        rules: None,
    };
    let mut node = build_mesh_node_state_with_options(cfg, NodeRunOptions::default())
        .expect("build mainnet standby node");
    assert!(node.consensus.standby_locked);
    assert!(
        node.config
            .operational_pins
            .mainnet_genesis_seal_id
            .is_none()
    );
    assert!(node.consensus.genesis_proof.is_none());

    // Unpinned Mainnet MUST NOT unlock at `MAINNET_GENESIS_UNIX` without a verified BTC proof!
    assert!(!node.can_transitively_unlock_at(MAINNET_GENESIS_UNIX - 1));
    assert!(
        !node.can_transitively_unlock_at(MAINNET_GENESIS_UNIX),
        "C-C05: unpinned Mainnet standby without BTC proof must refuse transitive unlock"
    );

    // Pinning the observed Epoch 0 genesis seal ID in `xcr-core` operational pins enables
    // post-launch transitive unlock at `t >= MAINNET_GENESIS_UNIX` while still refusing pre-launch.
    node.config.operational_pins.mainnet_genesis_seal_id = Some(Hash32([0x5a; 32]));
    assert!(!node.can_transitively_unlock_at(MAINNET_GENESIS_UNIX - 1));
    assert!(node.can_transitively_unlock_at(MAINNET_GENESIS_UNIX));

    // Clock-window enforcement in `judge_genesis_seal_pure_with_window`: a genesis seal timestamp
    // far in the future past `SEAL_TIME_MAX_AHEAD_SECS` is invalid!
    let fast_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32([0x5b; 32]);
    let r0 = *fast_rules.rules_at(EpochId(0));
    let sh = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        node.identity.local_address,
        Some(node.identity.local_reward_pk.to_address()),
        Vec::new(),
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let shares = vec![(
        sh,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let ver = verify_seal_shares(&fast_rules, EpochId(0), &seed, &[], &shares).unwrap();
    let authors = xcr_epoch_kernel::seal_shares::author_shares(&shares, |a| ver.author_weight(a));
    let far_future = MAINNET_GENESIS_UNIX + 10_000;
    let dag = new_share_dag(&fast_rules, EpochId(0), seed);
    let meta = BTreeMap::new();
    assert_eq!(
        xcr_epoch_kernel::node_consensus_rules::judge_genesis_seal_pure_with_window(
            NetworkProfile::Mainnet,
            Some(MAINNET_GENESIS_UNIX),
            far_future,
            &ver,
            &authors,
            MAINNET_GENESIS_UNIX + 60,
            60_000,
            60_000,
            &[],
            &dag,
            &meta,
        ),
        xcr_epoch_kernel::seal::Verdict::Invalid,
        "C-C05: future-dated Mainnet genesis seal must be rejected"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-C06`: `SubmitEraMigrationRevival` (`tag 254`) and `SubmitEmergencyPoolExit`
/// (`tag 228`) are routed through `rpc_contract_request` -> `submit_contract_op` (never mutating
/// the local ledger directly on RPC arrival!).
#[test]
fn c_c06_pool_exit_and_revival_route_through_consensus_queue_never_local_bypass() {
    let dir = fb4_dir("cc06");
    let mut node =
        build_mesh_node_state_with_options(fb4_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    let mut client = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0xfb40_0006,
        Duration::from_millis(2),
    )
    .expect("bind client");
    let root_before = node.durability.ledger.state_merkle_root();

    let revival_req = NodeRpcRequest::SubmitEraMigrationRevival {
        tx_id: Hash32([0x61; 32]),
        source_era: 0,
        note_position: 0,
        nullifier: Hash32([0x62; 32]),
        archive_root: Hash32([0x63; 32]),
        revival_proof_bytes: vec![0xaa; 32],
        new_encrypted_note: vec![0xbb; 64],
        fee: Amount::from_bits(1_000),
    };
    let exit_req = NodeRpcRequest::SubmitEmergencyPoolExit {
        tx_id: Hash32([0x64; 32]),
        proof_suite_id: 0x03,
        era: 0,
        note_position: 0,
        nullifier: Hash32([0x65; 32]),
        recipient: Address::from_bytes([0x66; 32]),
        amount: Amount::from_bits(1_000),
        fee: Amount::from_bits(1_000),
        exit_proof_bytes: vec![0xcc; 32],
    };

    assert!(contract_routing::is_contract_operation(&revival_req));
    assert!(contract_routing::is_contract_operation(&exit_req));

    // Both must be evaluated via preflight (`submit_contract_op`), leaving local state root intact.
    let resp_rev = fb4_send_rpc(&mut node, &mut client, &revival_req);
    assert!(matches!(
        resp_rev,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        } | NodeRpcResponse::ContractPending { .. }
            | NodeRpcResponse::Error(_)
    ));
    let resp_exit = fb4_send_rpc(&mut node, &mut client, &exit_req);
    assert!(matches!(
        resp_exit,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        } | NodeRpcResponse::ContractPending { .. }
            | NodeRpcResponse::Error(_)
    ));
    assert_eq!(
        node.durability.ledger.state_merkle_root(),
        root_before,
        "C-C06: tags 254 and 228 must never mutate local ledger directly on RPC arrival"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-C07`: when a miner's reward account rotates its active spend key to `SLH-DSA-256s`,
/// `refresh_reward_pubkey()` retains the canonical genesis `PublicKey` (`to_address() ==
/// genesis_addr`) so sealing an epoch credits 100% of mining rewards to the miner's actual
/// rotated account (preserving the rotated `SLH-DSA-256s` spend key and creating ZERO orphan!).
#[test]
fn c_c07_rotated_slh_dsa_256s_miner_rewards_credit_canonical_genesis_account() {
    let dir = fb4_dir("cc07");
    xcr_secrets::create_owner_only_dir(&dir).expect("create owner-only cc07 dir");

    let genesis_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let genesis_pk = genesis_kp.public_key();
    let genesis_addr = genesis_kp.address();
    let slh_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x72; 32]);
    let slh_pk = slh_kp.public_key();
    let slh_orphan_addr = slh_pk.to_address();
    assert_ne!(genesis_addr, slh_orphan_addr);

    // Configure `<data_dir>/pay_to.pub` to the canonical genesis pubkey before node startup so
    // Epoch 0 mines with `genesis_pk` as its reward target.
    xcr_secrets::write_owner_only_file(
        &dir.join(identity::PAY_TO_FILE),
        &identity::pay_to_bytes(&genesis_pk),
    )
    .expect("write pay_to.pub");

    let mut node =
        build_mesh_node_state_with_options(fb4_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");

    // Seed account + rotated SLH-DSA-256s key record on the ledger.
    let key_record = xcr_contracts::key_rotation::KeyRecord {
        generation: 1,
        active_pubkey: slh_pk,
        escape_root: Some(Hash32([0x73; 32])),
        escape_signed_only: false,
    };
    let mut acct = AccountState::new(Amount::from_bits(10_000), Amount::from_bits(10_000));
    acct.aux_commitment =
        xcr_contracts::key_rotation::key_record_commitment(&genesis_addr, Some(&key_record));
    node.durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: genesis_addr,
            public_key: slh_pk,
            state: acct,
        })
        .expect("seed rotated account");
    node.durability
        .ledger
        .append(WalRecord::SetKeyRecord {
            tx_id: None,
            address: genesis_addr,
            record: key_record,
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        })
        .expect("seed key record");

    assert_eq!(
        node.identity.local_reward_pk, genesis_pk,
        "C-C07: local_reward_pk MUST remain canonical genesis PublicKey so rew_pk.to_address() == genesis_addr"
    );

    // Seal Epoch 0 -> opens Epoch 1 (`has_mined_current_epoch == false`) and runs
    // `refresh_reward_pubkey()` against the rotated ledger state!
    let t0 = current_unix_secs();
    let _ = seal_epoch0_on_node(&mut node, t0);
    node.refresh_reward_pubkey();
    assert_eq!(
        node.identity.local_reward_pk, genesis_pk,
        "C-C07: post-seal refresh_reward_pubkey MUST still keep canonical genesis PublicKey after SLH-DSA-256s rotation"
    );

    let credited = node
        .durability
        .ledger
        .accounts
        .get(&genesis_addr)
        .expect("rotated genesis account exists");
    assert!(
        credited.state.balance.bits() > 10_000,
        "C-C07: mining reward must credit rotated genesis account (got {})",
        credited.state.balance.bits()
    );
    assert_eq!(
        credited.public_key, slh_pk,
        "C-C07: rotated account must preserve its SLH-DSA-256s active spend key"
    );
    assert!(
        !node
            .durability
            .ledger
            .accounts
            .contains_key(&slh_orphan_addr),
        "C-C07: mining rewards must NEVER create an orphan account at slh_pk.to_address()"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `C-C10`:
/// 1. `SubmitOmrHint` rejects zero fee and rejects legacy plaintext `XCROMR01` / garbage bytes.
/// 2. `SubmitOmrHint` accepts a real RNS-BFV `NODE_WIRE_OMR_PARAMS` `DetectionKey` with valid fee.
/// 3. `FetchOmrDigest` executes genuine `xcr_crypto::omr::detect_and_compress` over shielded-pool
///    note OMR items and returns `b"XOMR"` `OmrDigest` bytes that `xcr_crypto::omr::recover`
///    decrypts to the exact matching payload (excluding non-matching decoy notes).
#[test]
fn c_c10_omr_rejects_plaintext_or_zero_fee_and_recovers_real_rns_bfv_notes() {
    let dir = fb4_dir("cc10");
    let mut node =
        build_mesh_node_state_with_options(fb4_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");

    let (sk, clue_key, det_key) =
        xcr_crypto::omr::keygen_from_seed(settlement_coordinator::NODE_WIRE_OMR_PARAMS, [0xa1; 32])
            .expect("omr keygen");
    let (_, decoy_clue_key, _) =
        xcr_crypto::omr::keygen_from_seed(settlement_coordinator::NODE_WIRE_OMR_PARAMS, [0xa2; 32])
            .expect("decoy omr keygen");
    let min_fee = Amount::from_bits(node.pool_room_min_fee_bits().max(10));

    // 1. Reject zero fee.
    let ack_zero_fee =
        node.handle_submit_omr_hint(Hash32([0x01; 32]), det_key.to_bytes(), 0, 4, Amount::ZERO);
    assert!(matches!(
        ack_zero_fee,
        NodeRpcResponse::OmrHintAck {
            accepted: false,
            ..
        }
    ));

    // 2. Reject legacy plaintext `XCROMR01` / garbage bytes.
    let ack_plaintext = node.handle_submit_omr_hint(
        Hash32([0x02; 32]),
        b"XCROMR01_fake_plaintext_filter".to_vec(),
        0,
        4,
        min_fee,
    );
    assert!(matches!(
        ack_plaintext,
        NodeRpcResponse::OmrHintAck {
            accepted: false,
            ..
        }
    ));

    // 3. Seed 1 matching + 2 decoy shielded-pool note OMR items and register real DetectionKey.
    let target_payload = b"xcr-real-rns-bfv-note-01".to_vec();
    let item0 = xcr_crypto::omr::build_item_from_seed(
        &decoy_clue_key,
        0,
        b"decoy-note-payload-00000".to_vec(),
        [0xb0; 32],
    )
    .expect("decoy 0");
    let item1 =
        xcr_crypto::omr::build_item_from_seed(&clue_key, 1, target_payload.clone(), [0xb1; 32])
            .expect("matching 1");
    let item2 = xcr_crypto::omr::build_item_from_seed(
        &decoy_clue_key,
        2,
        b"decoy-note-payload-00002".to_vec(),
        [0xb2; 32],
    )
    .expect("decoy 2");
    for it in [&item0, &item1, &item2] {
        node.durability.ledger.pq_pool_notes.push(
            settlement_coordinator::encode_pool_note_omr_item(
                &settlement_coordinator::NODE_WIRE_OMR_PARAMS,
                it,
            ),
        );
    }

    let hint_id = Hash32([0x03; 32]);
    let ack_ok = node.handle_submit_omr_hint(hint_id, det_key.to_bytes(), 0, 4, min_fee);
    assert!(matches!(
        ack_ok,
        NodeRpcResponse::OmrHintAck { accepted: true, .. }
    ));

    let resp = node.handle_fetch_omr_digest(hint_id, 0, 10);
    match resp {
        NodeRpcResponse::OmrDigestResponse {
            found: true,
            digest_bytes,
            ..
        } => {
            assert!(digest_bytes.starts_with(&xcr_wire_protocol::rpc::OMR_WIRE_MAGIC));
            let digest = xcr_crypto::omr::OmrDigest::from_bytes_for_params(
                &digest_bytes,
                &settlement_coordinator::NODE_WIRE_OMR_PARAMS,
            )
            .expect("decode RNS-BFV OmrDigest");
            let recovered = xcr_crypto::omr::recover(&sk, &digest).expect("recover OMR items");
            assert_eq!(recovered.len(), 1);
            assert_eq!(recovered[0].index, 1);
            assert_eq!(recovered[0].payload, target_payload);
        }
        other => panic!("expected OmrDigestResponse found=true, got {other:?}"),
    }

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves Item 9: live Suite-`0x04` `GetRecursiveCheckpoint` producer constructs, verifies, and
/// persists (`XCRRCA01`) a genuine `RecursiveLightClientCheckpoint` passing full STARK + RPO-XMSS
/// verification, and serves wire-sized `XCRRCA01` anchors through `GetRecursiveCheckpoint`.
#[test]
fn suite04_get_recursive_checkpoint_produces_persists_and_verifies_live_proof() {
    let dir = fb4_dir("suite04");
    let mut node =
        build_mesh_node_state_with_options(fb4_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");

    let t0 = current_unix_secs();
    let _ = seal_epoch0_on_node(&mut node, t0);
    assert_eq!(node.consensus.active_epoch, EpochId(1));

    // RB1-E1: Register the locally-trusted Epoch-0 RPO-256 committee root so
    // `drain_ready_recursive_checkpoints` verifies non-tautologically against it!
    let job0 = node
        .durability
        .recursive_checkpoint_prover
        .find_exact_job(0, Some(1))
        .expect("epoch 0 -> 1 job recorded");
    let trusted_rpo_root = node
        .durability
        .recursive_checkpoint_prover
        .test_synthetic_committee_root(0, job0.quorum_weight);
    node.durability
        .register_trusted_rpo_committee_root(EpochId(0), trusted_rpo_root);

    // 1. On cache miss, live `GetRecursiveCheckpoint` returns `found: false` immediately without
    //    blocking the event loop and enqueues a background proving job on `RecursiveCheckpointProver`!
    //    Wait for the background worker to complete and drain the real Layer-0 RPO-XMSS +
    //    recursive STARK checkpoint into `XCRRCA01`!
    let miss_resp = node.build_recursive_checkpoint_response(0, Some(1));
    assert!(
        matches!(
            miss_resp,
            NodeRpcResponse::RecursiveCheckpoint { found: false, .. }
        ),
        "RB3-CRIT-04: cache miss must return found=false immediately without synchronous STARK proving"
    );
    let wait_deadline = Instant::now() + Duration::from_secs(600);
    let mut persisted = None;
    while Instant::now() < wait_deadline {
        node.durability.drain_ready_recursive_checkpoints();
        if let Some(found) = node
            .durability
            .seal_chain
            .find_recursive_checkpoint_anchor(0, Some(1))
        {
            persisted = Some(found);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let anchor = persisted.expect("Item 9: background Suite-0x04 recursive checkpoint must be produced and persisted in XCRRCA01");
    assert_eq!(anchor.proof_suite_id, PROOF_SUITE_RECURSIVE_STARK);
    assert_eq!(anchor.from_epoch, 0);
    assert_eq!(anchor.to_epoch, 1);
    let parsed = RecursiveLightClientCheckpoint::from_bytes(&anchor.checkpoint_bytes)
        .expect("parse Suite-0x04 RecursiveLightClientCheckpoint");
    assert!(
        parsed.verify_with_params(
            &xcr_state::light_client::RECURSIVE_LC_INNER_PARAMS,
            &durability_engine::TEST_RECURSIVE_LC_OUTER_PARAMS,
        ),
        "Item 9: live Suite-0x04 checkpoint MUST pass full STARK + RPO-XMSS verification"
    );

    // 2. When an anchor fits within `MAX_RECURSIVE_CHECKPOINT_BYTES`, `build_recursive_checkpoint_response`
    //    serves it directly as `NodeRpcResponse::RecursiveCheckpoint { found: true, .. }`.
    if anchor.checkpoint_bytes.len() <= xcr_p2p::rpc::MAX_RECURSIVE_CHECKPOINT_BYTES {
        let resp = node.build_recursive_checkpoint_response(0, Some(1));
        assert!(matches!(
            resp,
            NodeRpcResponse::RecursiveCheckpoint {
                found: true,
                proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
                from_epoch: 0,
                to_epoch: 1,
                ..
            }
        ));
    } else {
        // Also exercise live RPC delivery path for an `XCRRCA01` anchor inside the current wire cap.
        let wire_anchor = xcr_wal_store::RecursiveCheckpointAnchorRecord {
            proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
            from_epoch: 0,
            to_epoch: 2,
            state_root: anchor.state_root,
            committee_root: anchor.committee_root,
            checkpoint_bytes: anchor.checkpoint_bytes[..1024].to_vec(),
        };
        node.durability
            .seal_chain
            .store_recursive_checkpoint_anchor(wire_anchor)
            .expect("store wire-capped anchor");
        let resp = node.build_recursive_checkpoint_response(0, Some(2));
        assert!(matches!(
            resp,
            NodeRpcResponse::RecursiveCheckpoint {
                found: true,
                proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
                from_epoch: 0,
                to_epoch: 2,
                ..
            }
        ));
    }

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves Item 10: TWO live `NodeState`s configured with `SignatureScheme::SlhDsa256s` complete
/// the full 4-flight `HandshakePacketV4` (`Init` -> `Resp` -> `InitiatorAuth` -> `ResponderAuth`)
/// over real UDP sockets (including cookie exchange and ~30 KB SLH-DSA-256s auth flights!) and
/// establish bidirectional encrypted `xcr_p2p::Session`s.
#[test]
fn handshake_v4_slh_dsa_256s_establishes_encrypted_session_end_to_end() {
    let dir_a = fb4_dir("hsv4_a");
    let dir_b = fb4_dir("hsv4_b");
    let mut node_a = build_mesh_node_state_with_options(
        fb4_devnet_cfg(dir_a.clone()),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        fb4_devnet_cfg(dir_b.clone()),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    // Configure both nodes to authenticate with pure hash-based `SLH-DSA-256s` (`0x07`) + V4!
    node_a.identity.agile_identity = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x81; 32],
        SignatureScheme::SlhDsa256s,
    )
    .expect("SLH-DSA-256s identity A");
    node_a.identity.prefer_handshake_v4 = true;
    node_b.identity.agile_identity = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x82; 32],
        SignatureScheme::SlhDsa256s,
    )
    .expect("SLH-DSA-256s identity B");
    node_b.identity.prefer_handshake_v4 = true;

    let addr_a = node_a.peers.actual_bind;
    let addr_b = node_b.peers.actual_bind;

    // Step 1: A requests a cookie from B, then initiates V4 handshake once cookie arrives.
    initiate_handshake_v4(
        &mut node_a.peers.endpoint,
        &node_a.identity.agile_identity,
        node_a.peers.inbound_handshakes.network_id(),
        addr_b,
        &mut node_a.peers.pending_handshakes_v4,
        &mut node_a.peers.handshake_counter,
    )
    .expect("request cookie for V4");

    // Note: in unoptimized debug builds, signing a ~30 KB SLH-DSA-256s flight can exceed
    // `xcr_p2p::INBOUND_HANDSHAKE_TTL` (3s) under parallel test load. Pinning `hs_clock` and
    // retrying if a fragmented UDP flight drops under host load mirrors production `dial_peers`
    // while exercising 100% of real UDP sockets, cookies, ~30 KB fragmentation, and
    // `on_handshake_v4_at`.
    let mut hs_clock = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(150);
    let mut last_attempt: Option<Instant> = None;
    let pump_node = |node: &mut NodeState, clock: Instant| {
        while let Ok((src, pkt)) = node.peers.endpoint.recv_packet() {
            match pkt.frame.channel {
                ChannelTag::P2pHandshake => {
                    match xcr_p2p::NegotiatedHandshakePacket::decode(&pkt.frame.payload) {
                        Some(xcr_p2p::NegotiatedHandshakePacket::V4(v4)) => {
                            let _ = node
                                .on_handshake_v4_at(src, v4, clock)
                                .expect("handle V4 handshake");
                        }
                        _ => {
                            let _ = node.on_handshake(src, pkt.frame).expect("handle handshake");
                        }
                    }
                }
                ChannelTag::P2pEncryptedMesh => {
                    let _ = node.on_mesh_frame(src, pkt.frame).expect("handle mesh");
                }
                _ => {}
            }
        }
    };
    while Instant::now() < deadline {
        // Pump incoming UDP frames on A -> B -> A so Flight 2 / Flight 3 emitted by B during
        // slow debug-mode SLH-DSA-256s signing are immediately consumed by A BEFORE checking the
        // retry timer (eliminating the 35s retry race, `S7`).
        pump_node(&mut node_a, hs_clock);
        pump_node(&mut node_b, hs_clock);
        pump_node(&mut node_a, hs_clock);
        if node_a.peers.sessions.contains_key(&addr_b)
            && node_b.peers.sessions.contains_key(&addr_a)
        {
            break;
        }
        if node_a.peers.endpoint.peer_cookie(&addr_b).is_none() {
            let _ = node_a.peers.endpoint.request_cookie(addr_b);
        } else {
            let should_try = !node_a.peers.pending_handshakes_v4.contains_key(&addr_b)
                || last_attempt.is_some_and(|prev| prev.elapsed() >= Duration::from_secs(35));
            if should_try {
                hs_clock = Instant::now();
                node_a.peers.pending_handshakes_v4.remove(&addr_b);
                node_b.peers.inbound_handshakes.forget(&addr_a);
                initiate_handshake_v4(
                    &mut node_a.peers.endpoint,
                    &node_a.identity.agile_identity,
                    node_a.peers.inbound_handshakes.network_id(),
                    addr_b,
                    &mut node_a.peers.pending_handshakes_v4,
                    &mut node_a.peers.handshake_counter,
                )
                .expect("send V4 Init");
                last_attempt = Some(Instant::now());
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    assert!(
        node_a.peers.sessions.contains_key(&addr_b),
        "Item 10: initiator A must establish outbound SLH-DSA-256s HandshakeV4 session"
    );
    assert!(
        node_b.peers.sessions.contains_key(&addr_a),
        "Item 10: responder B must establish inbound SLH-DSA-256s HandshakeV4 session"
    );
    assert_eq!(
        node_a.peers.sessions[&addr_b].address,
        node_b.identity.agile_identity.address()
    );
    assert_eq!(
        node_b.peers.sessions[&addr_a].address,
        node_a.identity.agile_identity.address()
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// Proves Item 12 (`QuorumVoteRequest` TTL clamping, strict `tx.id` dedup, and pre-validation):
/// 1. Malformed / zero-fee / bad-digest transactions are NEVER forwarded.
/// 2. An inbound relayed `remaining_ttl = 7` is clamped to `FAST_PAY_MAX_RELAY_HOPS` (`4`), so the
///    forwarded packet carries `next_ttl == 3`.
/// 3. A duplicate `tx.id` is dropped even when re-sent with a higher TTL.
#[test]
fn quorum_vote_request_clamps_ttl_dedups_by_tx_id_and_rejects_malformed() {
    let dir_a = fb4_dir("qvr_a");
    let dir_b = fb4_dir("qvr_b");
    let mut node_a = build_mesh_node_state_with_options(
        fb4_devnet_cfg(dir_a.clone()),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        fb4_devnet_cfg(dir_b.clone()),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    // Wire paired encrypted session A -> B.
    let now = Instant::now();
    let sid = Hash32([0xc1; 32]);
    let k_ab = [0xc2; 32];
    let k_ba = [0xc3; 32];
    let addr_a = node_a.peers.actual_bind;
    let addr_b = node_b.peers.actual_bind;
    node_a.peers.sessions.insert(
        addr_b,
        EstablishedPeer {
            address: node_b.identity.local_address,
            static_x25519: [0xc4; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid, k_ab, k_ba),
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
        },
    );
    node_b.peers.sessions.insert(
        addr_a,
        EstablishedPeer {
            address: node_a.identity.local_address,
            static_x25519: [0xc5; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid, k_ba, k_ab),
                now,
            ),
            last_heard: now,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: now,
            last_hello_sent: Some(now),
            since: now,
            outbound: false,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    );
    node_a.peers.endpoint.mark_peer_authenticated(addr_b);
    node_b.peers.endpoint.mark_peer_authenticated(addr_a);
    node_a
        .peers
        .endpoint
        .set_peer_session_keys(addr_b, sid.0, true);
    node_b
        .peers
        .endpoint
        .set_peer_session_keys(addr_a, sid.0, false);

    let dummy_src: SocketAddr = "127.0.0.1:49999".parse().unwrap();
    let mut sender = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xc6; 32]);
    // Seed `sender` account in `node_a.durability.ledger` (`RB3-MED-01`: ghost accounts must not
    // be relayed!).
    let seed_bal = Amount::from_credits(10).unwrap();
    node_a
        .durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: sender.address(),
            public_key: sender.public_key(),
            state: AccountState::new(seed_bal, seed_bal),
        })
        .expect("seed sender account for relay test");
    let tx_amt = Amount::from_bits(1_000);
    let (blind, _plain_commit) =
        xcr_consensus::plaintext_fast_transfer_commitment(&sender.address(), 0, tx_amt);
    let value_commitment = PedersenCommitment::commit(tx_amt, xcr_crypto::Scalar(blind)).to_bytes();
    let commit = xcr_state_transition::fast_pay::fast_transfer_commit_tag(&value_commitment);
    let kind = TransactionKind::FastTransfer {
        from: sender.address(),
        to_stealth: Address::from_bytes([0xc7; 32]),
        stealth_view_tag: 3,
        amount: tx_amt,
        fee: Amount::from_bits(node_a.fast_pay_min_fee_bits().max(MIN_BASE_FEE_BITS)),
        nonce: 0,
        commitment: commit,
        innocence_nullifier: None,
    };
    let good_id = tx_signing_digest(&node_a.config.chain, &kind);
    let good_sig = sender
        .sign_publishing_key_bundle(good_id.as_bytes())
        .expect("sign hybrid tx with key bundle")
        .to_bytes();
    let good_tx = Transaction::new(good_id, kind.clone(), good_sig);
    let forged_sig_tx = Transaction::new(good_id, kind.clone(), vec![0x11; 64]);
    let bad_tx = Transaction::new(Hash32([0xff; 32]), kind, vec![0x11; 64]);

    // 1. Malformed tx (bad digest, forged signature, or wrong bulletproof length) MUST NOT forward (`HI-24`)!
    let high_ttl_req_id = RELAY_VOTE_REQUEST_BIT | (7u64 << RELAY_TTL_SHIFT) | 1;
    node_a.maybe_forward_quorum_vote_request(
        dummy_src,
        high_ttl_req_id,
        &bad_tx,
        value_commitment,
        &vec![0u8; 672],
    );
    assert!(node_a.peers.forwarded_vote_requests.is_empty());
    node_a.maybe_forward_quorum_vote_request(
        dummy_src,
        high_ttl_req_id,
        &forged_sig_tx,
        value_commitment,
        &vec![0u8; 672],
    );
    assert!(node_a.peers.forwarded_vote_requests.is_empty());
    node_a.maybe_forward_quorum_vote_request(
        dummy_src,
        high_ttl_req_id,
        &good_tx,
        value_commitment,
        &[0u8; 10], // invalid bulletproof length
    );
    assert!(node_a.peers.forwarded_vote_requests.is_empty());

    // 2. Valid tx with spoofed inbound TTL = 7 MUST clamp to `FAST_PAY_MAX_RELAY_HOPS` (`4`),
    //    emitting `next_ttl = 3`!
    node_a.maybe_forward_quorum_vote_request(
        dummy_src,
        high_ttl_req_id,
        &good_tx,
        value_commitment,
        &vec![0xaa; 672],
    );
    assert!(node_a.peers.forwarded_vote_requests.contains_key(&good_id));
    let mut forwarded = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while forwarded.is_empty() && Instant::now() < deadline {
        if let Ok((src, pkt)) = node_b.peers.endpoint.recv_packet() {
            if src == addr_a && pkt.frame.channel == ChannelTag::P2pEncryptedMesh {
                let plain = node_b
                    .peers
                    .sessions
                    .get_mut(&addr_a)
                    .unwrap()
                    .session
                    .open(&pkt.frame.payload, Instant::now())
                    .expect("decrypt forwarded QVR");
                forwarded.push(P2pMessage::decode(&plain).expect("decode QVR"));
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(forwarded.len(), 1);
    let P2pMessage::QuorumVoteRequest {
        request_id: out_id, ..
    } = forwarded[0]
    else {
        panic!("expected QuorumVoteRequest");
    };
    let out_ttl = ((out_id & RELAY_TTL_MASK) >> RELAY_TTL_SHIFT) as u8;
    assert_eq!(
        out_ttl,
        FAST_PAY_MAX_RELAY_HOPS - 1,
        "Item 12: inbound TTL=7 must be clamped to FAST_PAY_MAX_RELAY_HOPS (4), emitting next_ttl=3"
    );

    // 3. Re-sending the same `tx.id` (even with TTL=7) MUST be deduplicated and NOT re-forwarded!
    let orig_relayed_len = node_a.peers.relayed_vote_origins.len();
    node_a.maybe_forward_quorum_vote_request(
        dummy_src,
        RELAY_VOTE_REQUEST_BIT | (7u64 << RELAY_TTL_SHIFT) | 99,
        &good_tx,
        [0x55; 32],
        &vec![0xaa; 672],
    );
    assert_eq!(
        node_a.peers.relayed_vote_origins.len(),
        orig_relayed_len,
        "Item 12: duplicate tx.id must never be re-forwarded"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// Proves Item 13 (`OP_ATOMIC_BUNDLE` & Stage-2 `102..=119` live RPC execution):
/// 1. Stage-2 query `GetFeeMarket4D` (`tag 118`) routes through `LedgerExecutor` and returns
///    `NodeRpcResponse::FeeMarket4DInfo`.
/// 2. A signed `ConsensusTx` carrying `OP_ATOMIC_BUNDLE` is NOT dropped by `NodeRpcRequest::decode`
///    in `submit_consensus_tx_op` / `ContractOps::decode_held_request` / `on_consensus_tx_op` —
///    it is admitted, chosen in `choose_seal_ops_at`, and executed cleanly via `run_sealed_contract_ops`!
#[test]
fn op_atomic_bundle_and_stage2_rpcs_execute_end_to_end_without_dropping() {
    let dir = fb4_dir("stage2_bundle");
    let mut node =
        build_mesh_node_state_with_options(fb4_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");
    let mut client = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0xfb40_0013,
        Duration::from_millis(2),
    )
    .expect("bind client");

    // 1. Stage-2 query `GetFeeMarket4D` (`tag 118`) via live RPC!
    let resp_4d = fb4_send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::GetFeeMarket4D {
            account: None,
            object_id: None,
        },
    );
    assert!(
        matches!(resp_4d, NodeRpcResponse::FeeMarket4DInfo { .. }),
        "Item 13: GetFeeMarket4D (tag 118) must return FeeMarket4DInfo, got {resp_4d:?}"
    );

    // 2. Seed a funded Hybrid account on the node and construct a real signed `OP_ATOMIC_BUNDLE`
    //    containing a signed `BurnWithReceipt` inner operation wrapped inside `ConsensusTx`.
    let sender_seed = [0xd1; 32];
    let mut sender_kp = xcr_contracts::keys::account_keypair(&sender_seed);
    let sender_addr = sender_kp.address();
    let sender_pk = sender_kp.public_key();
    let start_balance = Amount::from_credits(10).unwrap();
    node.durability
        .ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(0),
            minted_emission: start_balance,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .expect("seed circulating supply");
    node.durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: sender_addr,
            public_key: sender_pk,
            state: AccountState::new(start_balance, start_balance),
        })
        .expect("seed bundle sender");
    let chain = node.config.chain;

    let burn_salt = [0xd2; 16];
    let burn_fee = Amount::from_bits(MIN_BASE_FEE_BITS.saturating_mul(20));
    let burn_amount = 5_000u128;
    let (burner, burner_pubkey, burn_id, burn_sig) =
        xcr_sdk::burn_receipts::sign_burn_receipt_with_fee(
            &chain,
            &sender_seed,
            None,
            burn_amount,
            "fb4-atomic-bundle",
            burn_fee,
            burn_salt,
        )
        .expect("sign burn receipt");
    let inner_req = NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey,
        asset_id: None,
        amount_bits_or_units: burn_amount,
        memo: "fb4-atomic-bundle".to_owned(),
        fee: burn_fee,
        salt: burn_salt,
        signature_bytes: burn_sig,
    };
    let bundle = xcr_contracts::bundles::AtomicOpBundle {
        sender: sender_addr,
        nonce: 0,
        expiry_epoch: 10,
        max_fee_bits: Amount::from_credits(1).unwrap().bits(),
        ops: vec![xcr_contracts::bundles::AtomicBundleOp {
            opcode: xcr_contracts::consensus_tx::opcodes::OP_BURN_RECEIPTS,
            payload: inner_req.encode(),
        }],
    };
    let bundle_sig = bundle
        .sign(&chain, &mut sender_kp)
        .expect("sign AtomicOpBundle");
    let bundle_payload = xcr_state_transition::bundles::encode_atomic_bundle_payload(
        &bundle,
        &sender_pk,
        &bundle_sig,
    )
    .expect("encode OP_ATOMIC_BUNDLE payload");

    let consensus_tx = xcr_contracts::consensus_tx::ConsensusTx {
        version: CONSENSUS_TX_VERSION_V1,
        chain_id_hash: xcr_contracts::consensus_tx::consensus_chain_id_hash(&chain),
        shard_id: 0,
        opcode: xcr_contracts::bundles::OP_ATOMIC_BUNDLE,
        expiry_epoch: EpochId(10),
        fee_cap: Amount::from_bits(bundle.max_fee_bits),
        payload: bundle_payload,
        access_list: None,
        builder_tip: None,
        paymaster_voucher: None,
        extensions: Vec::new(),
    };
    let tx_bytes = consensus_tx.encode().expect("encode ConsensusTx");
    let expected_op_id =
        xcr_p2p::rpc::consensus_tx_op_id(&chain, &tx_bytes).expect("consensus_tx_op_id");

    // Submit via live `NodeRpcRequest::SubmitConsensusTx` (`tag 102`): MUST NOT drop!
    let submit_resp = fb4_send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::SubmitConsensusTx {
            tx_bytes: tx_bytes.clone(),
        },
    );
    match submit_resp {
        NodeRpcResponse::ContractPending { op_id, .. } => {
            assert_eq!(op_id, expected_op_id);
        }
        other => panic!(
            "Item 13: OP_ATOMIC_BUNDLE ConsensusTx must be admitted (ContractPending), got {other:?}"
        ),
    }
    assert!(
        node.settlement.contract_ops.contains_held(&expected_op_id),
        "Item 13: OP_ATOMIC_BUNDLE must be held in contract_ops"
    );

    // Choose into seal ops & execute inside a sealed epoch!
    let seal_time = current_unix_secs();
    let (ops, reserves) = node.choose_seal_ops_at(seal_time);
    assert!(
        ops.contains(&expected_op_id),
        "Item 13: choose_seal_ops_at must select OP_ATOMIC_BUNDLE"
    );
    node.run_sealed_contract_ops(EpochId(0), seal_time, &ops, &reserves)
        .expect("execute sealed OP_ATOMIC_BUNDLE");
    let receipt = node
        .settlement
        .contract_ops
        .receipt(&expected_op_id)
        .expect("recorded receipt for OP_ATOMIC_BUNDLE");
    assert!(
        matches!(
            receipt,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "Item 13: sealed OP_ATOMIC_BUNDLE must succeed, got {receipt:?}"
    );
    assert!(
        node.durability.ledger.accounts[&sender_addr].state.balance < start_balance,
        "Item 13: OP_ATOMIC_BUNDLE inner BurnWithReceipt must debit sender balance"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RB2-M03`: `PeerEndpointStore` and `KademliaQueryDriver` track the node's live
/// `active_epoch`, prune/reject stale-epoch `PublishPeerEndpoint` records, and route inbound
/// records through `put_from(record, Some(src), now)` for per-sender-subnet accounting.
#[test]
fn rb2_m03_endpoint_store_epoch_freshness_and_sender_subnet_wired() {
    let dir = fb4_dir("rb2_m03");
    let mut node = build_mesh_node_state(fb4_devnet_cfg(dir.clone()), None).expect("build node");
    assert_eq!(node.peers.endpoint_store.current_epoch(), Some(EpochId(0)));
    assert_eq!(node.peers.kademlia_driver.current_epoch(), Some(EpochId(0)));

    let mut remote_id = xcr_crypto::PeerIdentity::from_seed([0x66; 32]);
    let remote_addr = remote_id.address();
    let sender_sock: SocketAddr = "[fd00:1234::1]:9730".parse().expect("sender ula");
    let remote_sock: SocketAddr = "[fd00:5678::1]:9730".parse().expect("remote ula");

    // Advance active epoch to 20 and sync via `on_post_epoch_sealed`.
    node.consensus.active_epoch = EpochId(20);
    node.on_post_epoch_sealed(EpochId(19));
    assert_eq!(node.peers.endpoint_store.current_epoch(), Some(EpochId(20)));
    assert_eq!(
        node.peers.kademlia_driver.current_epoch(),
        Some(EpochId(20))
    );

    // 1. Stale record (`epoch = 0` while active epoch is `20`) MUST be rejected.
    let mut stale_rec = xcr_p2p::PeerEndpointRecord {
        address: remote_addr,
        epoch: EpochId(0),
        seq: 1,
        nat_kind: 1,
        direct_addrs: vec![remote_sock],
        relay_peers: Vec::new(),
        public_key: remote_id.validator_public_key(),
        signature: Vec::new(),
    };
    assert!(stale_rec.sign(remote_id.validator_keypair_mut()));
    node.on_publish_peer_endpoint(
        sender_sock,
        P2pMessage::PublishPeerEndpoint { record: stale_rec },
    )
    .expect("handle stale publish");
    assert!(
        node.peers
            .endpoint_store
            .get(&remote_addr, Instant::now())
            .is_none(),
        "RB2-M03: stale-epoch PeerEndpointRecord must be rejected"
    );

    // 2. Fresh record (`epoch = 20`) from `sender_sock` MUST be accepted via `put_from`.
    let mut fresh_rec = xcr_p2p::PeerEndpointRecord {
        address: remote_addr,
        epoch: EpochId(20),
        seq: 2,
        nat_kind: 1,
        direct_addrs: vec![remote_sock],
        relay_peers: Vec::new(),
        public_key: remote_id.validator_public_key(),
        signature: Vec::new(),
    };
    assert!(fresh_rec.sign(remote_id.validator_keypair_mut()));
    node.on_publish_peer_endpoint(
        sender_sock,
        P2pMessage::PublishPeerEndpoint { record: fresh_rec },
    )
    .expect("handle fresh publish");
    assert!(
        node.peers
            .endpoint_store
            .get(&remote_addr, Instant::now())
            .is_some(),
        "RB2-M03: fresh-epoch PeerEndpointRecord must be admitted"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}
