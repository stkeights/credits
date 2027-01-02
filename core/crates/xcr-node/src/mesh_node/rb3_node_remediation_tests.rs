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

//! Regression suite covering all `RB3-node` (5 Critical, 5 High, 4 Medium) and `RB4-MED-01`
//! remediation findings in `xcr-node`.

use super::sync_handlers::SyncRefused;
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use xcr_consensus::{SealEngine, SealTimeouts, SealVote, SealVoteKind, seal_vote_signing_bytes};
use xcr_crypto::MultisigPolicy;
use xcr_epoch_kernel::seal::seal_header_id;
use xcr_epoch_kernel::seal_chain::EpochWorkWitness;
use xcr_primitives::{DigestWidth, MIN_BASE_FEE_BITS};
use xcr_release::{
    FOUNDER_RELEASE_KEY_SUNSET_EPOCHS, ReleasePolicyRotation, derive_hybrid_release_keypair,
    derive_release_signing_keypair,
};
use xcr_state::light_client::PROOF_SUITE_RECURSIVE_STARK;
use xcr_wire_protocol::release_wire::{PreSunsetAnchor, ReleaseAuthority};
use xcr_wire_protocol::shred::Da2DMatrix;

static RB3_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn rb3_dir(label: &str) -> PathBuf {
    let seq = RB3_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("xcr_rb3_{label}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn rb3_devnet_cfg(data_dir: PathBuf, rules: Option<RuleSchedule>) -> MeshPeerConfig {
    MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        epoch_interval: Duration::from_secs(60),
        rules,
    }
}

/// Mines and certifies one epoch seal on a single-validator `LocalDevnet` node, returning the
/// applied `(SealLink, shares, verified)` tuple so tests can inspect or replay it on peer nodes.
fn certify_and_apply_epoch(
    node: &mut NodeState,
    time_unix: u64,
    extensions: Option<Vec<u8>>,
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
    let (mut header, next_committee) = seal_agreement::header_of(
        &node.seal_place(),
        time_unix,
        &[],
        &reserves,
        Amount::ZERO,
        &shares,
        &verified,
        None,
    );
    if let Some(ext) = extensions {
        header.extensions = ext;
    }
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
        let cert = engine
            .on_vote(vote)
            .into_iter()
            .find_map(|a| match a {
                xcr_consensus::SealAction::Decided(c) => Some(c),
                _ => None,
            })
            .expect("single-validator quorum decides seal");
        SealProof::Certified(cert)
    };
    let link = SealLink {
        header,
        proof,
        next_committee: SealLink::seats_of(&next_committee),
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
    .expect("apply certified seal");
    (link, shares, verified)
}

/// `[RB3-CRIT-01]`: Two honest nodes applying the exact same certified Epoch 1 seal while holding
/// divergent node-local `epoch_start_tx_count` values (as happens after a restart or asynchronous
/// FastPay gossip arrival) MUST compute bit-for-bit identical `LaneFeeMarket` and
/// `state_merkle_root()`.
#[test]
fn rb3_crit_01_identical_seal_with_divergent_local_fast_pay_counts_produces_identical_state_root() {
    let dir_a = rb3_dir("crit01_a");
    let dir_b = rb3_dir("crit01_b");
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.elastic_fee_rooms = true;
            r.fast_path_lane_capacity = 4;
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .unwrap();

    let mut node_a = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_a.clone(), Some(rules.clone())),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_b.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    // Seed the identical 20 historical finalized transactions on both nodes (e.g. from Epoch 0).
    let entries: Vec<(EpochId, Hash32)> = (0..20u8)
        .map(|i| (EpochId(0), Hash32([i.wrapping_add(1); 32])))
        .collect();
    let val_a_addr = node_a.identity.local_address;
    let val_a_bundle = node_a.identity.identity.validator_key_bundle().clone();
    for node in [&mut node_a, &mut node_b] {
        node.durability
            .ledger
            .append(WalRecord::RestoreFinalizedTxOrder {
                entries: entries.clone(),
            })
            .expect("seed finalized txs");
        node.consensus
            .validator_bundles
            .insert(val_a_addr, val_a_bundle.clone());
    }

    // Node A restarted right before Epoch 0 sealed (`epoch_start_tx_count = 0`, so local delta is
    // `20`); Node B stayed online (`epoch_start_tx_count = 20`, so local delta is `0`).
    node_a.consensus.epoch_start_tx_count = 0;
    node_b.consensus.epoch_start_tx_count = 20;

    let t0 = 1_800_000_000u64;
    let (link0, shares0, ver0) = certify_and_apply_epoch(&mut node_a, t0, None);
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
        .expect("apply epoch 0 on node B");

    // Diverge `epoch_start_tx_count` again before Epoch 1 seals (simulating restart/async gossip).
    node_a.consensus.epoch_start_tx_count = 0;
    node_b.consensus.epoch_start_tx_count = node_b.durability.ledger.finalized_txs.len();

    let t1 = t0 + 60;
    let (link1, shares1, ver1) = certify_and_apply_epoch(&mut node_a, t1, None);
    node_b
        .apply_seal(
            EpochId(1),
            Amount::ZERO,
            t1,
            &[],
            &SealReserves::default(),
            &shares1,
            &ver1,
            link1,
        )
        .expect("apply epoch 1 on node B");

    assert_eq!(
        node_a.durability.ledger.lane_fee_market, node_b.durability.ledger.lane_fee_market,
        "RB3-CRIT-01: LaneFeeMarket must not depend on node-local fast_pay_count"
    );
    assert_eq!(
        node_a.durability.ledger.state_merkle_root(),
        node_b.durability.ledger.state_merkle_root(),
        "RB3-CRIT-01: state_merkle_root() must stay bit-identical across nodes with divergent local fast-pay counts"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// `[RB3-CRIT-02]`:
/// 1. Full WAN snapshot sync and `adopt_staged_wal_verified` succeeds cleanly on a `Bits384` era
///    (verifying native 384-bit `RadixMerkleSet384` commitment, NOT mismatched `V2_384`).
/// 2. When staged WAL verification fails (tampered/mismatched state), `adopt_synced_snapshot` and
///    `adopt_staged_wal_verified` fail closed WITHOUT mutating `seal_chain` on disk or leaving
///    `credit.sync_stage.wal` behind.
#[test]
fn rb3_crit_02_bits384_snapshot_adoption_succeeds_and_tampered_wal_leaves_seal_chain_untouched() {
    let dir_src = rb3_dir("crit02_src");
    let dir_join = rb3_dir("crit02_join");
    let dir_bad = rb3_dir("crit02_bad");

    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.state_commitment_width = DigestWidth::Bits256;
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .unwrap()
        .with_local_test_activation(EpochId(1), |r| {
            r.state_commitment_width = DigestWidth::Bits384;
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .unwrap();

    let mut source = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_src.clone(), Some(rules.clone())),
        NodeRunOptions::default(),
    )
    .expect("build source");

    let t0 = current_unix_secs().saturating_sub(300);
    let _ = certify_and_apply_epoch(&mut source, t0, None);
    let _ = certify_and_apply_epoch(&mut source, t0 + 60, None);
    let expected_e1_root = source.durability.ledger.state_merkle_root();
    let expected_e1_true_384 = source.durability.ledger.state_commitment_true_384();
    // Seal Epoch 2 under `Bits384` so Epoch 1's `Bits384` snapshot is attested by Epoch 2's cert!
    let _ = certify_and_apply_epoch(&mut source, t0 + 120, None);

    let (snap_epoch, snap_commitment, snap_items) = source
        .attested_seal_snapshot()
        .expect("attested Bits384 snapshot");
    assert_eq!(snap_epoch, EpochId(1));
    assert_eq!(snap_commitment.digest_width(), DigestWidth::Bits384);

    // Collect full sync stream (bundles + seal chain + snapshot items) just like `on_sync_chunk_request`.
    let mut all_items = Vec::new();
    let mut emitted = BTreeSet::new();
    source
        .durability
        .seal_chain
        .stream_chain_for(source.consensus.active_epoch, |link| {
            for (addr, _, _) in &link.next_committee {
                if emitted.insert(*addr)
                    && let Some(bundle) = source.durability.seal_chain.bundles.get(addr)
                {
                    all_items.push(SyncItem::ValidatorKeyBundle(bundle.clone()));
                }
            }
            all_items.push(seal_chain_store::link_item(link));
            Ok(())
        })
        .expect("stream seal chain");
    all_items.extend(snap_items.iter().cloned());

    let pages = SyncPages::new(all_items);
    let build_finished = |pages: &SyncPages| -> InFlightWanSync {
        let mut sync = InFlightWanSync::default();
        sync.begin("127.0.0.1:4444".parse().unwrap());
        let total = pages.page_count();
        let now = Instant::now();
        for p in 0..total {
            let prog = sync.accept(1, p, total, pages.page(p).unwrap().into_owned(), now);
            assert_eq!(prog == SyncProgress::Complete, p + 1 == total);
        }
        sync
    };

    // Part 1: Fresh joiner adopts the `Bits384` snapshot cleanly!
    let mut joiner = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_join.clone(), Some(rules.clone())),
        NodeRunOptions::default(),
    )
    .expect("build joiner");
    joiner
        .adopt_certified_snapshot(build_finished(&pages))
        .expect("RB3-CRIT-02: Bits384 snapshot adoption MUST succeed cleanly");
    assert_eq!(
        joiner.durability.ledger.state_merkle_root(),
        expected_e1_root
    );
    assert_eq!(
        joiner.durability.ledger.state_commitment_true_384(),
        expected_e1_true_384
    );
    assert!(
        !dir_join.join("credit.sync_stage.wal").exists(),
        "stage_wal must be removed after adoption"
    );

    // Part 2: Tampered staged WAL / mismatched 384-bit root fails closed WITHOUT mutating
    // `seal_chain` on disk or leaving `credit.sync_stage.wal` behind.
    let mut bad_joiner = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_bad.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build bad joiner");
    let before_tip = bad_joiner
        .durability
        .seal_chain
        .tip(&bad_joiner.config.chain, bad_joiner.consensus.epoch0_seed);
    let mut tampered = build_finished(&pages);
    tampered.circulating_supply = Amount::from_bits(tampered.circulating_supply.bits() + 1);
    let err = bad_joiner.adopt_certified_snapshot(tampered);
    assert!(
        matches!(err, Err(SyncRefused::Invalid(_))),
        "tampered Bits384 snapshot must be refused, got {err:?}"
    );
    assert_eq!(
        bad_joiner
            .durability
            .seal_chain
            .tip(&bad_joiner.config.chain, bad_joiner.consensus.epoch0_seed)
            .next_epoch,
        before_tip.next_epoch,
        "RB3-CRIT-02: failed adoption must NOT advance seal_chain in RAM"
    );
    assert!(
        !dir_bad.join("credit.sync_stage.wal").exists(),
        "RB3-CRIT-02: failed adoption must clean up credit.sync_stage.wal"
    );
    let reopened_chain = seal_chain_store::SealChainStore::open(
        &dir_bad,
        bad_joiner.config.chain,
        NetworkProfile::LocalDevnet,
        EpochId(0),
    )
    .expect("reopen seal chain");
    assert_eq!(
        reopened_chain
            .tip(&bad_joiner.config.chain, bad_joiner.consensus.epoch0_seed)
            .next_epoch,
        before_tip.next_epoch,
        "RB3-CRIT-02: failed adoption must NOT mutate seal_chain on disk"
    );

    // Directly prove `adopt_staged_wal_verified` rejects a corrupted 384-bit commitment too.
    let stage_path = dir_bad.join("credit.sync_stage.wal");
    let staged = PersistentLedger::open(&stage_path).expect("open stage wal");
    let root256 = staged.state_merkle_root();
    let mut wrong_384 = staged.state_commitment_true_384();
    wrong_384[0] ^= 0xff;
    drop(staged);
    assert!(
        bad_joiner
            .durability
            .adopt_staged_wal_verified(&stage_path, root256, Some(wrong_384))
            .is_err(),
        "adopt_staged_wal_verified must reject mismatched native 384-bit root"
    );
    let _ = fs::remove_file(&stage_path);

    drop(source);
    drop(joiner);
    drop(bad_joiner);
    let _ = fs::remove_dir_all(&dir_src);
    let _ = fs::remove_dir_all(&dir_join);
    let _ = fs::remove_dir_all(&dir_bad);
}

/// `[RB3-CRIT-04]`:
/// 1. `GetRecursiveCheckpoint` carries high `extra_rpc_request_cost` (`>= 16`).
/// 2. A remote cache miss returns `found: false` immediately without blocking the main loop or
///    synchronously writing `XCRRCA01` on disk.
/// 3. A mismatched `from_epoch` NEVER overwrites `job.prev_epoch` or misbinds `prev_state_root`!
/// 4. An exact transition (`0 -> 1`) proves cleanly via `prove_exact_job_for_test` and is served
///    from cache when stored in `seal_chain`.
#[test]
fn rb3_crit_04_get_recursive_checkpoint_nonblocking_cost_and_no_prev_epoch_misbind() {
    assert!(
        client_rpc::extra_rpc_request_cost(&NodeRpcRequest::GetRecursiveCheckpoint {
            from_epoch: 0,
            to_epoch: None,
        }) >= 16,
        "RB3-CRIT-04: GetRecursiveCheckpoint must carry high RPC rate-limit cost"
    );

    let dir = rb3_dir("crit04");
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let genesis_pre_seal_root = node.durability.ledger.state_merkle_root();
    let enqueued_rx = node
        .durability
        .recursive_checkpoint_prover
        .intercept_jobs_for_test();
    let _ = certify_and_apply_epoch(&mut node, 1_800_000_000, None);
    assert_eq!(node.consensus.active_epoch, EpochId(1));
    // Drain any post-seal proactive enqueue so we strictly assert RPC-driven behavior below.
    while enqueued_rx.try_recv().is_ok() {}

    let remote_ip: std::net::IpAddr = "203.0.113.42".parse().unwrap();
    // 1. Mismatched `from_epoch = 99` MUST NOT overwrite `prev_epoch`, misbind `prev_state_root`,
    //    or enqueue any background proving job!
    assert!(
        node.durability
            .recursive_checkpoint_prover
            .find_exact_job(99, Some(1))
            .is_none(),
        "RB3-CRIT-04: find_exact_job must reject mismatched from_epoch"
    );
    assert!(
        node.durability
            .recursive_checkpoint_prover
            .prove_exact_job_for_test(99, Some(1))
            .is_none(),
        "RB3-CRIT-04: prove_exact_job_for_test must never misbind prev_epoch"
    );
    let bad_miss = node.build_recursive_checkpoint_response_for(remote_ip, false, 99, Some(1));
    assert!(matches!(
        bad_miss,
        NodeRpcResponse::RecursiveCheckpoint { found: false, .. }
    ));
    assert!(
        enqueued_rx.try_recv().is_err(),
        "RB3-CRIT-04: mismatched from_epoch must NOT enqueue background STARK proving"
    );

    // 2. Remote cache miss for exact `(0, 1)` returns `found: false` immediately without mutating
    //    `XCRRCA01` on disk, schedules at most one background proving job, and enforces global/per-IP cooldowns.
    let started = Instant::now();
    let miss = node.build_recursive_checkpoint_response_for(remote_ip, false, 0, Some(1));
    assert!(
        matches!(
            miss,
            NodeRpcResponse::RecursiveCheckpoint { found: false, .. }
        ),
        "RB3-CRIT-04: cache miss must return found=false without blocking the event loop"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "RB3-CRIT-04: GetRecursiveCheckpoint miss must be non-blocking"
    );
    assert!(
        node.durability
            .seal_chain
            .find_recursive_checkpoint_anchor(0, Some(1))
            .is_none(),
        "RB3-CRIT-04: RPC handler must not synchronously mutate XCRRCA01"
    );
    let exact_job = enqueued_rx
        .try_recv()
        .expect("exact (0 -> 1) job must be enqueued to background worker on miss");
    assert_eq!(
        (exact_job.prev_epoch, exact_job.next_epoch),
        (EpochId(0), EpochId(1))
    );
    assert_eq!(exact_job.prev_state_root, genesis_pre_seal_root);
    // Global cooldown rejects immediate repeat remote enqueue from another IP!
    let other_ip: std::net::IpAddr = "198.51.100.99".parse().unwrap();
    let _ = node.build_recursive_checkpoint_response_for(other_ip, false, 0, Some(1));
    assert!(
        enqueued_rx.try_recv().is_err(),
        "RB3-CRIT-04: global cooldown must block immediate back-to-back remote prove enqueue"
    );

    // 3. Cached `XCRRCA01` anchor within wire cap is served directly as `found: true` in O(1).
    let wire_capped = xcr_wal_store::RecursiveCheckpointAnchorRecord {
        proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
        from_epoch: 0,
        to_epoch: 1,
        state_root: exact_job.next_state_root,
        committee_root: exact_job.next_committee_root,
        checkpoint_bytes: vec![0x42; 512],
    };
    node.durability
        .seal_chain
        .store_recursive_checkpoint_anchor(wire_capped)
        .expect("cache anchor");
    let hit = node.build_recursive_checkpoint_response_for(remote_ip, false, 0, Some(1));
    assert!(matches!(
        hit,
        NodeRpcResponse::RecursiveCheckpoint {
            found: true,
            from_epoch: 0,
            to_epoch: 1,
            ..
        }
    ));

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB3-CRIT-05]`: Inside `TestnetBeta`'s Genesis Convergence Window (`10` epochs), an honest
/// chain with Epoch 0 (3 shares) + certified witnessed Epoch 1 (9 shares -> 12 shares total) MUST
/// reject a rival minority fork with a slightly heavier Epoch 0 (4 shares) + certified Epoch 1
/// (3 shares -> 7 shares total). Also verifies wire round-trip of `SYNC_WORK_WITNESS_EXT_TAG` and
/// non-zero `compute_sync_fork_delay_secs`.
#[test]
fn rb3_crit_05_convergence_window_honest_witnessed_chain_rejects_heavier_epoch0_minority_fork() {
    let dir_honest = rb3_dir("crit05_honest");
    let dir_rival = rb3_dir("crit05_rival");
    let testnet_cfg = |data_dir: PathBuf| MeshPeerConfig {
        network: NetworkProfile::TestnetBeta,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        seed_peers: Vec::new(),
        min_quorum_peers: NetworkProfile::TestnetBeta.min_genesis_quorum_peers(),
        epoch_interval: Duration::from_millis(NetworkProfile::TestnetBeta.epoch_interval_ms()),
        rules: None,
    };

    let mut honest = build_mesh_node_state_with_options(
        testnet_cfg(dir_honest.clone()),
        NodeRunOptions::default(),
    )
    .expect("build honest TestnetBeta node");
    let mut rival = build_mesh_node_state_with_options(
        testnet_cfg(dir_rival.clone()),
        NodeRunOptions::default(),
    )
    .expect("build rival TestnetBeta node");
    assert_eq!(honest.consensus.epoch0_seed, rival.consensus.epoch0_seed);

    let honest_ids: Vec<PeerIdentity> = (1..=8u8)
        .map(|s| PeerIdentity::from_seed([s; 32]))
        .collect();
    let rival_ids: Vec<PeerIdentity> = (11..=14u8)
        .map(|s| PeerIdentity::from_seed([s; 32]))
        .collect();
    for id in honest_ids.iter().chain(rival_ids.iter()) {
        for node in [&mut honest, &mut rival] {
            node.consensus
                .validator_bundles
                .insert(id.address(), id.validator_key_bundle().clone());
        }
    }

    let seal_multi = |node: &mut NodeState,
                      miner_ids: &[PeerIdentity],
                      signer_seeds: &[u8],
                      time_unix: u64|
     -> (SealLink, EpochWorkWitness) {
        let epoch = node.consensus.active_epoch;
        let r = *node.config.rules.rules_at(epoch);
        let mut shares = Vec::new();
        for (vi, id) in miner_ids.iter().enumerate() {
            let val_pk = id.validator_public_key();
            let start_nonce = (vi as u64) * 100_000;
            let sh = ComputeShare::mine_cpu_share_with_signals(
                epoch,
                &node.consensus.active_epoch_seed,
                id.address(),
                own_share_reward(&r, &val_pk),
                Vec::new(),
                start_nonce,
                node.config.rules.share_signal_bits_at(epoch),
                r.min_cpu_zero_bits,
                &r.ponc_vm,
            );
            shares.push((sh, val_pk, val_pk));
        }
        let verified = verify_seal_shares(
            &node.config.rules,
            epoch,
            &node.consensus.active_epoch_seed,
            &node.consensus.last_seal_shares,
            &shares,
        )
        .expect("verify multi-validator shares");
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
        let prev_shares = node.consensus.last_seal_shares.clone();
        let proof = if epoch == EpochId(0) {
            SealProof::Genesis(shares.clone())
        } else {
            let mut comm = node.consensus.committee.clone().expect("committee");
            let signer_ids: Vec<PeerIdentity> = signer_seeds
                .iter()
                .map(|&s| PeerIdentity::from_seed([s; 32]))
                .collect();
            for id in &signer_ids {
                comm.attach_key_bundle(id.validator_key_bundle());
            }
            let mut engine = SealEngine::new(
                node.config.chain,
                comm,
                &node.consensus.active_epoch_seed,
                Some(signer_ids[0].address()),
                SealTimeouts::default(),
            )
            .unwrap()
            .with_clock_policy(r.median_seal_clock)
            .with_commitment_width(r.state_commitment_width);
            let state_root = node.durability.seal_chain.last_root();
            let reported_unix = r.median_seal_clock.then_some(time_unix);
            let mut decided = None;
            for &seed in signer_seeds {
                let mut cloned = PeerIdentity::from_seed([seed; 32]);
                let signing_bytes = seal_vote_signing_bytes(
                    &node.config.chain,
                    epoch,
                    0,
                    SealVoteKind::Precommit,
                    Some(seal_id),
                    state_root,
                    reported_unix,
                    None,
                );
                let sig = cloned
                    .validator_keypair_mut()
                    .sign(&signing_bytes)
                    .to_bytes();
                let vote = SealVote {
                    epoch,
                    round: 0,
                    kind: SealVoteKind::Precommit,
                    seal_id: Some(seal_id),
                    state_root,
                    validator: cloned.address(),
                    signature: sig,
                    reported_unix,
                    wide_state_commitment: None,
                };
                for act in engine.on_vote(vote) {
                    if let xcr_consensus::SealAction::Decided(c) = act {
                        decided = Some(c);
                    }
                }
            }
            SealProof::Certified(decided.expect("quorum decides seal"))
        };
        let link = SealLink {
            header,
            proof,
            next_committee: SealLink::seats_of(&next_committee),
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
        .expect("apply multi-validator seal");
        let witness = EpochWorkWitness {
            ops: Vec::new(),
            reserves,
            settled_fees: Amount::ZERO,
            shares,
            trailing_fee_ems_after_bits: None,
            prev_difficulty_q8: None,
            prev_seal_shares: prev_shares,
            silent_intervals: 0,
        };
        (link, witness)
    };

    let t0 = current_unix_secs().saturating_sub(600);
    // Honest chain: Epoch 0 has 3 validators (3 shares), certified Epoch 1 has 8 validators (8 shares) -> 11 total!
    let (h_link0, _) = seal_multi(&mut honest, &honest_ids[..3], &[1, 2, 3], t0);
    assert!(
        honest.in_genesis_convergence_window(),
        "TestnetBeta must be inside Genesis Convergence Window at Epoch 1"
    );
    let (h_link1, _) = seal_multi(&mut honest, &honest_ids[..8], &[1, 2, 3], t0 + 60);
    assert!(
        honest
            .durability
            .seal_chain
            .convergence_witnesses()
            .contains_key(&EpochId(1)),
        "RB3-CRIT-05: applying Epoch 1 inside convergence window must retain EpochWorkWitness"
    );

    // Rival minority chain: slightly HEAVIER Epoch 0 (4 validators = 4 shares > honest's 3 shares!),
    // but weaker certified Epoch 1 (3 validators = 3 shares) -> 7 total < honest's 11 total!
    let (r_link0, _) = seal_multi(&mut rival, &rival_ids[..4], &[11, 12, 13, 14], t0);
    let (r_link1, r_wit1) = seal_multi(&mut rival, &rival_ids[..3], &[11, 12, 13, 14], t0 + 60);

    // Verify wire round-trip of first-class `SyncItem::EpochWorkWitness` (`tag 22`, `CR-19`) and
    // absorption into `InFlightWanSync`.
    let encoded_witness = encode_work_witness_item(EpochId(1), &r_wit1);
    let witness_framed_len = encoded_witness.framed_len();
    let SyncItem::EpochWorkWitness {
        epoch: dec_ep,
        witness: ref dec_wire,
    } = encoded_witness
    else {
        panic!("expected first-class SyncItem::EpochWorkWitness (tag 22) for work witness");
    };
    let dec_wit = state_sync_client::wire_to_epoch_work_witness(dec_wire.clone());
    assert_eq!(dec_ep, EpochId(1));
    assert_eq!(dec_wit.shares.len(), r_wit1.shares.len());

    let mut rival_sync = InFlightWanSync::default();
    rival_sync.begin("127.0.0.1:4555".parse().unwrap());
    let mut sync_items = Vec::new();
    for id in &rival_ids {
        sync_items.push(SyncItem::ValidatorKeyBundle(
            id.validator_key_bundle().clone(),
        ));
    }
    sync_items.push(seal_chain_store::link_item(&r_link0));
    sync_items.push(seal_chain_store::link_item(&r_link1));
    sync_items.push(encoded_witness);
    let pages = SyncPages::new(sync_items);
    let total = pages.page_count();
    let now = Instant::now();
    for p in 0..total {
        let _ = rival_sync.accept(1, p, total, pages.page(p).unwrap().into_owned(), now);
    }
    assert!(rival_sync.work_witnesses.contains_key(&EpochId(1)));

    // [RB5-HIGH-01]: Verify `state_sync_client` tracks & credits convergence `EpochWorkWitness`
    // wire bytes against `MAX_PRE_CERT_SYNC_BYTES` once the corresponding link verifies!
    let mut witness_credit_sync = InFlightWanSync::default();
    witness_credit_sync.begin("127.0.0.1:4555".parse().unwrap());
    for p in 0..total {
        let _ = witness_credit_sync.accept(1, p, total, pages.page(p).unwrap().into_owned(), now);
    }
    let unverified_before = witness_credit_sync.unverified_bytes();
    assert!(
        witness_credit_sync
            .unverified_work_witness_bytes
            .contains_key(&EpochId(1)),
        "RB5-HIGH-01: unverified witness bytes must be tracked prior to link verification"
    );
    let verified_count = witness_credit_sync
        .verify_pending_links(
            &rival.config.chain,
            &rival.config.rules,
            rival.config.cfg.min_quorum_peers,
            &[xcr_epoch_kernel::seal_chain::ChainTip::genesis(
                rival.consensus.epoch0_seed,
            )],
            None,
            |_| None,
        )
        .expect("verify rival convergence links");
    assert_eq!(verified_count, 2);
    assert!(
        witness_credit_sync
            .credited_work_witness_epochs
            .contains(&EpochId(1)),
        "RB5-HIGH-01: verified convergence link must credit EpochWorkWitness wire bytes"
    );
    assert!(
        unverified_before.saturating_sub(witness_credit_sync.unverified_bytes())
            >= witness_framed_len,
        "RB5-HIGH-01: unverified_bytes must decrease by at least the witness framed length"
    );

    // Verify real fork-point MESS delay computation is non-zero (`now_unix - fork_seal_time_unix`),
    // AND cannot be zeroed by an attacker forging a recent `incoming[0].header.time_unix` (`RB5-HIGH-01`)!
    let fork_delay = sync_handlers::compute_sync_fork_delay_secs(
        &honest.config.chain,
        &[h_link0.clone(), h_link1.clone()],
        &[r_link0.clone(), r_link1.clone()],
        t0 + 300,
    );
    assert_eq!(
        fork_delay, 300,
        "RB3-CRIT-05: fork delay must compute now_unix - fork_seal_time_unix (never 0)"
    );
    let mut forged_recent_r0 = r_link0.clone();
    forged_recent_r0.header.time_unix = t0 + 299;
    let forged_delay = sync_handlers::compute_sync_fork_delay_secs(
        &honest.config.chain,
        &[h_link0, h_link1],
        &[forged_recent_r0, r_link1],
        t0 + 300,
    );
    assert_eq!(
        forged_delay, 300,
        "RB5-HIGH-01: forged recent incoming[0].time_unix must NOT zero fork_delay"
    );

    // Honest node MUST reject the minority fork despite its heavier Epoch 0!
    let verdict = honest.sync_trusted_tips_at(&rival_sync, t0 + 300);
    assert!(
        matches!(verdict, Err(SyncRefused::NotNewer)),
        "RB3-CRIT-05: honest witnessed convergence chain (11 shares) must reject heavier-Epoch-0 minority fork (7 shares), got {verdict:?}"
    );

    // [RB5-HIGH-01]: Restart `honest` node from disk inside the Genesis Convergence Window and
    // prove `convergence_witnesses` survives durably so the restarted majority STILL rejects the
    // heavier-Epoch-0 minority fork!
    let honest_chain = honest.config.chain;
    drop(honest);
    let honest_restarted = build_mesh_node_state_with_options(
        testnet_cfg(dir_honest.clone()),
        NodeRunOptions::default(),
    )
    .expect("restart honest TestnetBeta node");
    assert!(
        honest_restarted
            .durability
            .seal_chain
            .convergence_witnesses()
            .contains_key(&EpochId(1)),
        "RB5-HIGH-01: convergence_witnesses must persist durably across node restart"
    );
    let restarted_verdict = honest_restarted.sync_trusted_tips_at(&rival_sync, t0 + 300);
    assert!(
        matches!(restarted_verdict, Err(SyncRefused::NotNewer)),
        "RB5-HIGH-01: restarted majority node must STILL reject heavier-Epoch-0 minority fork, got {restarted_verdict:?}"
    );
    drop(honest_restarted);

    // [RB5-HIGH-01]: Reopening past `genesis_convergence_epochs` prunes & deletes sidecar file!
    let past_window = EpochId(NetworkProfile::TestnetBeta.genesis_convergence_epochs() + 1);
    let pruned_store = seal_chain_store::SealChainStore::open(
        &dir_honest,
        honest_chain,
        NetworkProfile::TestnetBeta,
        past_window,
    )
    .expect("reopen past convergence window");
    assert!(pruned_store.convergence_witnesses().is_empty());
    assert!(
        !dir_honest
            .join(seal_chain_store::SEAL_CHAIN_SEG_DIR)
            .join("convergence_witnesses.bin")
            .exists(),
        "RB5-HIGH-01: convergence_witnesses.bin must be pruned/deleted past convergence window"
    );
    drop(pruned_store);
    drop(rival);
    let _ = fs::remove_dir_all(&dir_honest);
    let _ = fs::remove_dir_all(&dir_rival);
}

/// `[RB3-HIGH-01]`:
/// 1. `sync_stealth_files` propagates I/O errors instead of swallowing `sync_data()` errors.
/// 2. `rpc_announce_stealth_output` flushes pending WAL records through `flush_wal_before_stealth`
///    before syncing stealth sidecars and acknowledging the client.
#[test]
fn rb3_high_01_stealth_handlers_flush_wal_before_stealth_and_propagate_sync_errors() {
    let bad_dir = rb3_dir("high01_err");
    fs::create_dir_all(bad_dir.join(STEALTH_OUTPUTS_FILE)).expect("create dir at sidecar path");
    assert!(
        sync_stealth_files(&bad_dir).is_err(),
        "RB3-HIGH-01: sync_stealth_files must propagate errors rather than silently dropping them"
    );
    let _ = fs::remove_dir_all(&bad_dir);

    let dir = rb3_dir("high01_flush");
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let one_time = Address::from_bytes([0x51; 32]);
    let mut eph = [0x22; 32];
    eph[0] |= 1;
    let kem_ct = vec![0x33; STEALTH_KEM_CT_BYTES];
    assert!(xcr_ledger_executor::is_valid_stealth_announcement(
        &eph, &kem_ct
    ));

    // Buffer an unsynced WAL record (`append_nosync`) funding `one_time`, then announce via RPC.
    node.durability
        .ledger
        .append_nosync(WalRecord::KeepStealthRemainder {
            one_time_address: one_time,
            amount: Amount::from_bits(5_000),
        })
        .expect("buffer unsynced stealth funding");
    let client = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0x5151_0001,
        Duration::from_millis(50),
    )
    .expect("bind client");
    let req = NodeRpcRequest::AnnounceStealthOutput {
        one_time_address: one_time,
        ephemeral_pub: eph,
        view_tag: 7,
        kem_ciphertext: kem_ct,
    };
    node.rpc_announce_stealth_output(client.local_addr(), req)
        .expect("rpc_announce_stealth_output");
    assert!(
        !node.durability.stealth_disk_dirty,
        "RB3-HIGH-01: flush_wal_before_stealth must flush WAL and sync stealth sidecars cleanly"
    );
    drop(node);
    // Reopening WAL from disk proves WAL was flushed before acking stealth sidecar!
    let reopened = PersistentLedger::open(dir.join("credit.wal")).expect("reopen wal");
    assert_eq!(
        reopened.stealth_utxos.get(&one_time).copied(),
        Some(Amount::from_bits(5_000))
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `[RB3-HIGH-02]` + `[RB4-MED-01]`: Live `apply_seal` detects retired shielded-pool eras once
/// past the 1-year nullifier grace window via `has_eligible_retired_pool_era`, triggering
/// `tidy_ledger_after_seal_consensus(..., true)` so era-0 nullifiers compact into
/// `retired_era_nullifier_roots` with bit-identical WAL reopen root.
#[test]
fn rb3_high_02_live_apply_seal_triggers_retired_pool_era_compaction() {
    let dir = rb3_dir("high02");
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.pool_note_eras = true;
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .unwrap();
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // Seed retired era 0 with a persisted note archive root and era-0 nullifiers.
    let retired_epoch = 1u64;
    let grace = xcr_ledger_executor::hygiene::PostSealHygieneConfig::default()
        .retired_era_nullifier_grace_epochs;
    let raw_nf = [0x41u8; 32];
    let keyed_nf = xcr_state::pq_nullifier_key(&raw_nf);
    node.durability
        .ledger
        .append(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![keyed_nf],
        })
        .expect("record era 0 nullifier");
    node.durability
        .ledger
        .append(WalRecord::SetPqPoolMeta {
            total_notes: 1u64 << 32,
            active_era: 1,
            note_acc: Hash32::ZERO,
            backup_root_384: [0u8; 48],
            retired_era_note_roots: vec![(0, Hash32([0x42; 32]))],
            retired_era_nullifier_roots: Vec::new(),
            revival_nullifiers: Vec::new(),
        })
        .expect("set pq pool meta");
    node.durability
        .ledger
        .pq_pool_era_nullifiers
        .entry(0)
        .or_default()
        .insert(keyed_nf);
    node.durability
        .ledger
        .pq_pool_era_raw_nullifiers
        .entry(0)
        .or_default()
        .insert(raw_nf);
    node.durability.ledger.mark_era_retired(0, retired_epoch);

    assert!(
        !has_eligible_retired_pool_era(&node.durability.ledger, EpochId(retired_epoch + grace - 1)),
        "era 0 must not compact before the retirement grace window elapses"
    );
    let compact_epoch = EpochId(retired_epoch + grace);
    assert!(
        has_eligible_retired_pool_era(&node.durability.ledger, compact_epoch),
        "RB3-HIGH-02: era 0 MUST become eligible at retired_at + grace"
    );

    // [EX-05]: `tidy_ledger_after_seal_consensus` is strictly root-preserving; consensus-critical
    // retired-era nullifier compaction executes atomically inside `EpochSealCommitPlan::commit_into`
    // (invoked during `apply_seal`) BEFORE `state_merkle_root()` is certified!
    let root_before_tidy = node.durability.ledger.state_merkle_root();
    let excluded = xcr_ledger_executor::hygiene::ConsensusExcludedAccounts::empty();
    let _ = tidy_ledger_after_seal_consensus(
        &mut node.durability.ledger,
        compact_epoch,
        1_900_000_000,
        &excluded,
        true,
    )
    .expect("root-preserving post-seal hygiene");
    assert_eq!(
        node.durability.ledger.state_merkle_root(),
        root_before_tidy,
        "EX-05: tidy_ledger_after_seal_consensus must be strictly root-preserving"
    );

    // Execute atomic retired-era nullifier compaction through the live production seal-apply
    // entrypoint (`ConsensusCoordinator::apply_verified_seal` -> `EpochSealCommitPlan::commit_into`)
    // at `compact_epoch` and verify bit-identical WAL reopen root (`EX-05`).
    let seed = node.consensus.active_epoch_seed;
    let r_compact = *node.config.rules.rules_at(compact_epoch);
    let share = ComputeShare::mine_cpu_share(
        compact_epoch,
        &seed,
        node.identity.local_address,
        Some(node.identity.identity.validator_public_key().to_address()),
        Vec::new(),
        0,
        r_compact.min_cpu_zero_bits,
        &r_compact.ponc_vm,
    );
    let shares = vec![(
        share,
        node.identity.identity.validator_public_key(),
        node.identity.identity.validator_public_key(),
    )];
    let verified = verify_seal_shares(&node.config.rules, compact_epoch, &seed, &[], &shares)
        .expect("verify share at compact_epoch");
    let proof = SealProof::Genesis(shares.clone());
    let reserves = SealReserves::default();
    node.consensus.active_epoch = compact_epoch;
    let _ = node
        .consensus
        .apply_verified_seal(
            &mut node.config.rules,
            &mut node.durability.ledger,
            &mut node.durability.stealth_announcements,
            None,
            &mut node.settlement.unsettled_fee_bits,
            VerifiedSealExecution {
                sealing_epoch: compact_epoch,
                settled_fees: Amount::ZERO,
                seal_time_unix: 1_900_000_000,
                sealed_shares: &shares,
                verified: &verified,
                reserves: &reserves,
                relay_context: None,
                proof: &proof,
                epoch_interval_ms: 60_000,
                fast_pay_count: 0,
                sealed_ops_count: 0,
                data_dir: None,
            },
        )
        .expect("atomic apply_verified_seal retired-era compaction");

    assert!(
        node.durability
            .ledger
            .retired_era_nullifier_roots
            .contains_key(&0),
        "RB3-HIGH-02 / EX-05: era 0 must be compacted atomically into retired_era_nullifier_roots"
    );
    assert!(
        !node.durability.ledger.spent_nullifiers.contains(&keyed_nf),
        "compacted era-0 keyed nullifier must be pruned from hot spent_nullifiers"
    );
    let root_after = node.durability.ledger.state_merkle_root();
    drop(node);
    let reopened = PersistentLedger::open(dir.join("credit.wal")).expect("reopen compacted wal");
    assert_eq!(reopened.state_merkle_root(), root_after);
    assert!(reopened.retired_era_nullifier_roots.contains_key(&0));

    let _ = fs::remove_dir_all(&dir);
}

/// `[RB3-HIGH-03]`:
/// 1. `GetStealthOutputs` carries non-zero `extra_rpc_request_cost`.
/// 2. 1,000 unannounced `stealth_utxos` trigger ZERO disk reads in `lookup_announcement_on_disk`
///    across V1 (`rpc_get_stealth_outputs`), V2 (`stealth_output_page_with_candidates_and_disk`),
///    and V3 (`stealth_output_page_v3_with_candidates_and_disk`), while evicted-but-announced
///    UTXOs resolve in `O(1)` via `addr_index`.
#[test]
fn rb3_high_03_unannounced_stealth_utxos_trigger_zero_disk_scans_and_cost_is_charged() {
    assert!(
        client_rpc::extra_rpc_request_cost(&NodeRpcRequest::GetStealthOutputs) > 0,
        "RB3-HIGH-03: GetStealthOutputs must be rate-limited via extra_rpc_request_cost"
    );

    let dir = rb3_dir("high03");
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // Seed 1,000 unannounced stealth UTXOs directly into `ledger.stealth_utxos`.
    for i in 0..1_000u32 {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&i.to_le_bytes());
        b[31] = 0x7e;
        node.durability
            .ledger
            .stealth_utxos
            .insert(Address::from_bytes(b), Amount::from_bits(100));
    }

    // Seed 2 announced UTXOs persisted in `stealth_log` and then evicted from hot RAM cache!
    let mut announced = Vec::new();
    for k in 1..=2u8 {
        let addr = Address::from_bytes([k; 32]);
        let mut eph = [k.wrapping_mul(17); 32];
        eph[0] |= 1;
        let kem_ct = vec![k; STEALTH_KEM_CT_BYTES];
        node.durability
            .ledger
            .stealth_utxos
            .insert(addr, Amount::from_bits(500));
        node.durability
            .stealth_log
            .append_record(&addr, &eph, k, &kem_ct, k, 0)
            .expect("append stealth log record");
        announced.push(addr);
    }
    node.durability.stealth_announcements.clear();
    node.durability
        .stealth_log
        .disk_lookup_count
        .store(0, Ordering::Relaxed);

    // 1. V2 paged query
    let page_v2 = stealth_output_page_with_candidates_and_disk(
        &node.durability.ledger,
        &node.durability.stealth_announcements,
        &node.durability.stealth_extra_candidates,
        &node.durability.stealth_memos,
        Some(&node.durability.stealth_log),
        None,
    );
    assert_eq!(page_v2.len(), 2);
    assert_eq!(
        node.durability
            .stealth_log
            .disk_lookup_count
            .load(Ordering::Relaxed),
        2,
        "RB3-HIGH-03: V2 scan must do ZERO disk reads for 1,000 unannounced UTXOs"
    );

    // 2. V3 paged query
    let page_v3 = stealth_output_page_v3_with_candidates_and_disk(
        &node.durability.ledger,
        &node.durability.stealth_announcements,
        &node.durability.stealth_extra_candidates,
        &node.durability.stealth_memos,
        &node.durability.stealth_v3_meta,
        Some(&node.durability.stealth_log),
        None,
    );
    assert_eq!(page_v3.len(), 2);
    assert_eq!(
        node.durability
            .stealth_log
            .disk_lookup_count
            .load(Ordering::Relaxed),
        4,
        "RB3-HIGH-03: V3 scan must do ZERO disk reads for 1,000 unannounced UTXOs"
    );

    // 3. Legacy V1 `rpc_get_stealth_outputs`
    let client = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0x5353_0003,
        Duration::from_millis(50),
    )
    .expect("bind client");
    node.rpc_get_stealth_outputs(client.local_addr(), NodeRpcRequest::GetStealthOutputs)
        .expect("rpc_get_stealth_outputs");
    assert_eq!(
        node.durability
            .stealth_log
            .disk_lookup_count
            .load(Ordering::Relaxed),
        6,
        "RB3-HIGH-03: V1 scan must do ZERO disk reads for 1,000 unannounced UTXOs"
    );
    assert_eq!(announced.len(), 2);

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB3-HIGH-04]`:
/// 1. `SubmitOmrHint` (`>= 8`) and `FetchOmrDigest` (`>= 16`) carry high `extra_rpc_request_cost`.
/// 2. Write-once immutability rejects overwriting an existing `hint_id` with a different
///    `DetectionKey`, even with `fee = u128::MAX`.
/// 3. Per-IP submit rate limit (`4/min`) and per-IP active cap (`8`) prevent a single IP from
///    filling or evicting another IP's hints.
/// 4. Live `rpc_fetch_omr_digest` offloads RNS-BFV `detect_and_compress` onto `BackgroundOmrWorker`
///    and delivers a valid recoverable `b"XOMR"` `OmrDigestResponse` when drained.
#[test]
fn rb3_high_04_omr_prevents_hijack_per_ip_eviction_and_runs_fetch_off_loop() {
    assert!(
        client_rpc::extra_rpc_request_cost(&NodeRpcRequest::SubmitOmrHint {
            hint_id: Hash32::ZERO,
            clue_key_bytes: Vec::new(),
            from_epoch: 0,
            max_matches: 1,
            fee: Amount::ZERO,
        }) >= 8
    );
    assert!(
        client_rpc::extra_rpc_request_cost(&NodeRpcRequest::FetchOmrDigest {
            hint_id: Hash32::ZERO,
            from_epoch: 0,
            to_epoch: 1,
        }) >= 16
    );

    let dir = rb3_dir("high04");
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let (victim_sk, victim_clue_key, victim_det) =
        xcr_crypto::omr::keygen_from_seed(settlement_coordinator::NODE_WIRE_OMR_PARAMS, [0xd1; 32])
            .expect("victim omr keygen");
    let (_, _, attacker_det) =
        xcr_crypto::omr::keygen_from_seed(settlement_coordinator::NODE_WIRE_OMR_PARAMS, [0xd2; 32])
            .expect("attacker omr keygen");
    let min_fee = Amount::from_bits(node.pool_room_min_fee_bits().max(10));
    let victim_ip: std::net::IpAddr = "198.51.100.10".parse().unwrap();
    let attacker_ip: std::net::IpAddr = "203.0.113.77".parse().unwrap();
    let victim_hint = Hash32([0xe1; 32]);
    let now_omr = Instant::now();

    // 1. Register victim hint -> accepted (`max_matches = 4` fits wire digest budget).
    let ok = node.handle_submit_omr_hint_from(
        victim_ip,
        now_omr,
        false,
        victim_hint,
        victim_det.to_bytes(),
        0,
        4,
        min_fee,
    );
    assert!(matches!(
        ok,
        NodeRpcResponse::OmrHintAck { accepted: true, .. }
    ));

    // 2. Attacker tries to hijack `victim_hint` with a different key and `u128::MAX` fee -> REJECTED!
    let hijack = node.handle_submit_omr_hint_from(
        attacker_ip,
        now_omr,
        false,
        victim_hint,
        attacker_det.to_bytes(),
        0,
        100,
        Amount::from_bits(u128::MAX),
    );
    assert!(
        matches!(
            hijack,
            NodeRpcResponse::OmrHintAck {
                accepted: false,
                ..
            }
        ),
        "RB3-HIGH-04: duplicate hint_id with different DetectionKey MUST be rejected (no hijack)"
    );

    // 3. Single attacker IP hits per-IP rate limit at 5th submission (`MAX_OMR_HINTS_PER_IP_PER_MIN = 4`)
    //    and hits per-IP slot cap at 9th submission (`MAX_OMR_HINTS_PER_IP = 8`).
    for i in 0..settlement_coordinator::MAX_OMR_HINTS_PER_IP_PER_MIN {
        let resp = node.handle_submit_omr_hint_from(
            attacker_ip,
            now_omr,
            false,
            Hash32([0xf0 + (i as u8); 32]),
            attacker_det.to_bytes(),
            0,
            10,
            min_fee,
        );
        assert!(matches!(
            resp,
            NodeRpcResponse::OmrHintAck { accepted: true, .. }
        ));
    }
    let rate_limited = node.handle_submit_omr_hint_from(
        attacker_ip,
        now_omr,
        false,
        Hash32([0xf9; 32]),
        attacker_det.to_bytes(),
        0,
        10,
        Amount::from_bits(u128::MAX),
    );
    assert!(
        matches!(
            rate_limited,
            NodeRpcResponse::OmrHintAck {
                accepted: false,
                ..
            }
        ),
        "RB3-HIGH-04: 5th submit from same IP within 60s must be rate-limited"
    );

    // Clear rate-limit window (simulating >60s passing) and fill up to `MAX_OMR_HINTS_PER_IP` (8).
    node.settlement.omr_submit_rate.clear();
    for i in settlement_coordinator::MAX_OMR_HINTS_PER_IP_PER_MIN as usize
        ..settlement_coordinator::MAX_OMR_HINTS_PER_IP
    {
        let resp = node.handle_submit_omr_hint_from(
            attacker_ip,
            now_omr,
            false,
            Hash32([0x80 + (i as u8); 32]),
            attacker_det.to_bytes(),
            0,
            10,
            min_fee,
        );
        assert!(matches!(
            resp,
            NodeRpcResponse::OmrHintAck { accepted: true, .. }
        ));
    }
    node.settlement.omr_submit_rate.clear();
    let cap_exceeded = node.handle_submit_omr_hint_from(
        attacker_ip,
        now_omr,
        false,
        Hash32([0x8f; 32]),
        attacker_det.to_bytes(),
        0,
        10,
        Amount::from_bits(u128::MAX),
    );
    assert!(
        matches!(
            cap_exceeded,
            NodeRpcResponse::OmrHintAck {
                accepted: false,
                ..
            }
        ),
        "RB3-HIGH-04: 9th active hint from same IP must be rejected by MAX_OMR_HINTS_PER_IP"
    );
    assert!(
        node.settlement.omr_hints.contains_key(&victim_hint),
        "RB3-HIGH-04: attacker must never evict victim's hint"
    );

    // 4. Live `rpc_fetch_omr_digest` dispatches off the main loop onto `BackgroundOmrWorker` and
    //    delivers a real recoverable RNS-BFV `OmrDigestResponse` when drained!
    let target_payload = b"rb3-high04-bg-omr-note".to_vec();
    let item = xcr_crypto::omr::build_item_from_seed(
        &victim_clue_key,
        0,
        target_payload.clone(),
        [0xd3; 32],
    )
    .expect("build omr item");
    node.durability
        .ledger
        .pq_pool_notes
        .push(settlement_coordinator::encode_pool_note_omr_item(
            &settlement_coordinator::NODE_WIRE_OMR_PARAMS,
            &item,
        ));

    let client_addr: SocketAddr = "127.0.0.1:45454".parse().unwrap();
    let req = NodeRpcRequest::FetchOmrDigest {
        hint_id: victim_hint,
        from_epoch: 0,
        to_epoch: 16,
    };
    let dispatch_start = Instant::now();
    node.rpc_fetch_omr_digest(client_addr, req)
        .expect("dispatch background omr fetch");
    assert!(
        dispatch_start.elapsed() < Duration::from_secs(2),
        "RB3-HIGH-04: rpc_fetch_omr_digest must dispatch off-loop without stalling main loop"
    );

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut got_resp = None;
    while Instant::now() < deadline {
        for (dst, reply) in node.settlement.drain_ready_omr_digests() {
            if dst == client_addr {
                got_resp = Some(reply);
                break;
            }
        }
        if got_resp.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    match got_resp.expect("background OMR worker must deliver OmrDigestResponse") {
        NodeRpcResponse::OmrDigestResponse {
            found: true,
            digest_bytes,
            ..
        } => {
            let digest = xcr_crypto::omr::OmrDigest::from_bytes_for_params(
                &digest_bytes,
                &settlement_coordinator::NODE_WIRE_OMR_PARAMS,
            )
            .expect("decode OmrDigest");
            let recovered = xcr_crypto::omr::recover(&victim_sk, &digest).expect("recover");
            assert_eq!(recovered.len(), 1);
            assert_eq!(recovered[0].payload, target_payload);
        }
        other => panic!("expected OmrDigestResponse found=true, got {other:?}"),
    }

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB3-HIGH-05]`: On a Year-10+ restart past `FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`, a persisted
/// founder -> M1 rotation fails closed without an on-chain anchor, AND retains `M1` cleanly once
/// a BFT-certified pre-sunset `SealLink` carrying `PreSunsetAnchor::extension_commitment(...)` is
/// persisted in `seal_chain` and reopened from disk!
#[test]
fn rb3_high_05_year10_plus_restart_retains_rotated_release_authority_via_pre_sunset_anchor() {
    let dir = rb3_dir("high05");
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let founder_seed = [0xe4; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let m_member = |s: u8| derive_hybrid_release_keypair(&[s; 32]).0;
    let m1_policy = MultisigPolicy::new(
        2,
        [21u8, 22, 23]
            .iter()
            .map(|&s| m_member(s).public_key())
            .collect(),
    )
    .unwrap();
    let m1_classical = derive_release_signing_keypair(&[88; 32]).1;
    let m1_authority = ReleaseAuthority::threshold(m1_classical, &m1_policy).unwrap();

    let mut rot =
        ReleasePolicyRotation::draft(founder, m1_classical, m1_policy, "pre-sunset founder -> M1")
            .unwrap();
    assert!(rot.sign_as_single_signer(&founder_seed));

    // Advance persisted updater compact compute window to Year 20 (past founder sunset) and write
    // `authority_chain.txt` with the founder -> M1 rotation.
    let year_20 = FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 2;
    {
        let mut seed_updater = crate::self_update::NodeSwarmUpdater::open(
            dir.clone(),
            node.identity.local_address,
            crate::self_update::AutoUpdateMode::Canary,
            founder,
        );
        seed_updater.record_sealed_epoch_work_tally(
            crate::self_update::EpochReleaseWorkTally::new(year_20, 1_000, vec![]),
        );
    }
    fs::write(
        dir.join("releases").join("authority_chain.txt"),
        rot.to_text(),
    )
    .expect("write authority_chain.txt");

    // 1. Without a certified pre-sunset anchor in `seal_chain`, Year-20 restart MUST fail closed to `founder`.
    let unanchored = open_swarm_updater_with_seal_chain(
        &dir,
        node.identity.local_address,
        NetworkProfile::LocalDevnet,
        &node.config.chain,
        &node.durability.seal_chain,
        &node.consensus.validator_bundles,
        founder,
    );
    assert_eq!(
        *unanchored.current_release_authority(),
        founder,
        "RB3-HIGH-05: without certified on-chain anchor, Year-20 restart must fail closed to founder"
    );

    // 2. Seal Epoch 0 + certified Epoch 1 carrying the `XCRP` `PreSunsetAnchor` extension in
    //    `seal_chain`, simulate > `MAX_STORED_VALIDATOR_BUNDLES` (`4,096`) validator churn AND
    //    hot-cache eviction (`RB5-HIGH-02`), reopen `SealChainStore` fresh from disk with EMPTY
    //    in-memory `extra_bundles`, and verify Year-20 restart STILL retains `M1`!
    let t0 = 1_800_000_000u64;
    let _ = certify_and_apply_epoch(&mut node, t0, None);
    let ext = PreSunsetAnchor::extension_commitment(&rot.signing_digest()).to_vec();
    let _ = certify_and_apply_epoch(&mut node, t0 + 60, Some(ext));

    // Simulate 4,100 churn validators (> `MAX_STORED_VALIDATOR_BUNDLES`) + hot-cache eviction so
    // ONLY `preserved_release_anchors` keeps the certifying committee pinned in `bound_validator_bundles()`.
    let churn_bundle = PeerIdentity::from_seed([0xfe; 32])
        .validator_key_bundle()
        .clone();
    for i in 0..4_100u32 {
        let mut raw = [0u8; 32];
        raw[..4].copy_from_slice(&i.to_le_bytes());
        raw[31] = 0x5c;
        node.durability
            .seal_chain
            .bundles
            .entry(Address::from_bytes(raw))
            .or_insert_with(|| churn_bundle.clone());
    }
    assert!(node.durability.seal_chain.bundles.len() > 4_096);
    node.durability.seal_chain.bound_validator_bundles();
    node.durability
        .seal_chain
        .persist_bundles()
        .expect("persist bounded validator bundles");
    assert!(
        node.durability
            .seal_chain
            .bundles
            .contains_key(&node.identity.local_address),
        "RB5-HIGH-02: certifying committee bundle for preserved release anchor must survive >4,096 churn"
    );

    let chain = node.config.chain;
    let active_ep = node.consensus.active_epoch;
    let local_addr = node.identity.local_address;
    drop(node);

    let reopened_chain =
        seal_chain_store::SealChainStore::open(&dir, chain, NetworkProfile::LocalDevnet, active_ep)
            .expect("reopen seal chain");
    // Pass EMPTY `extra_bundles` to prove `seal_chain.bundles` itself persisted the pinned bundle!
    let empty_bundles = BTreeMap::new();
    let anchored = open_swarm_updater_with_seal_chain(
        &dir,
        local_addr,
        NetworkProfile::LocalDevnet,
        &chain,
        &reopened_chain,
        &empty_bundles,
        founder,
    );
    assert_eq!(
        *anchored.current_release_authority(),
        m1_authority,
        "RB3-HIGH-05 / RB5-HIGH-02: Year-10+ restart MUST retain rotated M1 authority via certified PreSunsetAnchor even after >4,096 validator churn"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `[RB3-MED-01]`: `maybe_forward_quorum_vote_request` rejects ghost senders (absent from
/// `ledger.accounts`), empty signatures, oversized signatures, and budget-exhausted sources BEFORE
/// recording relay state or forwarding.
#[test]
fn rb3_med_01_quorum_vote_request_rejects_empty_sig_ghost_sender_and_budget_exhaustion() {
    let dir_a = rb3_dir("med01_a");
    let dir_b = rb3_dir("med01_b");
    let mut node_a = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let node_b = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    let now = Instant::now();
    node_a.peers.sessions.insert(
        node_b.peers.actual_bind,
        EstablishedPeer {
            address: node_b.identity.local_address,
            static_x25519: [0x21; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(Hash32([0x22; 32]), [0x23; 32], [0x24; 32]),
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

    let src: SocketAddr = "198.51.100.50:9000".parse().unwrap();
    let sender = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x25; 32]);
    let tx_amt = Amount::from_bits(1_000);
    let (_blind, commit) =
        xcr_consensus::plaintext_fast_transfer_commitment(&sender.address(), 0, tx_amt);
    let kind = TransactionKind::FastTransfer {
        from: sender.address(),
        to_stealth: Address::from_bytes([0x26; 32]),
        stealth_view_tag: 1,
        amount: tx_amt,
        fee: Amount::from_bits(node_a.fast_pay_min_fee_bits().max(MIN_BASE_FEE_BITS)),
        nonce: 0,
        commitment: commit,
        innocence_nullifier: None,
    };
    let tx_id = tx_signing_digest(&node_a.config.chain, &kind);
    let req_id = RELAY_VOTE_REQUEST_BIT | (3u64 << RELAY_TTL_SHIFT) | 1;
    let bp = vec![0xaa; 672];

    // 1. Ghost sender (not in `ledger.accounts`) -> MUST NOT forward!
    let valid_tx = Transaction::new(tx_id, kind.clone(), vec![0x11; 64]);
    node_a.maybe_forward_quorum_vote_request(src, req_id, &valid_tx, [0x33; 32], &bp);
    assert!(
        node_a.peers.forwarded_vote_requests.is_empty(),
        "RB3-MED-01: ghost sender not in ledger must not be forwarded"
    );

    // Seed sender account in `ledger.accounts`.
    let seed_bal = Amount::from_credits(10).unwrap();
    node_a
        .durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: sender.address(),
            public_key: sender.public_key(),
            state: AccountState::new(seed_bal, seed_bal),
        })
        .expect("seed sender account");

    // 2. Empty signature -> MUST NOT forward!
    let empty_sig_tx = Transaction::new(tx_id, kind.clone(), Vec::new());
    node_a.maybe_forward_quorum_vote_request(src, req_id, &empty_sig_tx, [0x33; 32], &bp);
    assert!(
        node_a.peers.forwarded_vote_requests.is_empty(),
        "RB3-MED-01: empty signature must not be forwarded"
    );

    // 3. Oversized signature -> MUST NOT forward!
    let max_sig = xcr_crypto::max_signature_bytes_for_scheme(sender.public_key().scheme);
    let huge_sig_tx = Transaction::new(tx_id, kind, vec![0x11; max_sig + 1]);
    node_a.maybe_forward_quorum_vote_request(src, req_id, &huge_sig_tx, [0x33; 32], &bp);
    assert!(
        node_a.peers.forwarded_vote_requests.is_empty(),
        "RB3-MED-01: oversized signature must not be forwarded"
    );

    // 4. Exhausted `p2p_request_budget` for `src` -> MUST NOT forward even valid tx!
    let now_exhaust = Instant::now();
    while node_a
        .peers
        .p2p_request_budget
        .allow_request(src, now_exhaust)
    {}
    node_a.maybe_forward_quorum_vote_request(src, req_id, &valid_tx, [0x33; 32], &bp);
    assert!(
        node_a.peers.forwarded_vote_requests.is_empty(),
        "RB3-MED-01: exhausted p2p_request_budget must block forwarding"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// `[RB3-MED-02]`:
/// 1. A spoofed Flight-4 `HandshakePacketV4::ResponderAuth` does NOT abort `pending_handshakes_v4`,
///    allowing the genuine `ResponderAuth` to complete the V4 session!
/// 2. `rehandshake_after_unreadable_frame` honors `prefer_handshake_v4 = true` (no V3 downgrade!).
/// 3. Verified `PublishPeerEndpoint` binds `v4_validator_addrs` for an `SLH-DSA-256s` committee
///    peer so `is_protected_session_peer` stays `true`.
#[test]
fn rb3_med_02_handshake_v4_spoofed_flight4_does_not_abort_and_rekey_preserves_v4() {
    let dir_a = rb3_dir("med02_a");
    let dir_b = rb3_dir("med02_b");
    let mut node_a = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    node_a.identity.prefer_handshake_v4 = true;
    node_b.identity.prefer_handshake_v4 = true;
    let addr_a = node_a.peers.actual_bind;
    let addr_b = node_b.peers.actual_bind;

    // Step 1: Exchange cookie so A can emit V4 Flight 1 (`Init`).
    let mut last_cookie_req = Instant::now() - Duration::from_secs(1);
    let cookie_deadline = Instant::now() + Duration::from_secs(10);
    while node_a.peers.endpoint.peer_cookie(&addr_b).is_none() && Instant::now() < cookie_deadline {
        if last_cookie_req.elapsed() >= Duration::from_millis(200) {
            let _ = node_a.peers.endpoint.request_cookie(addr_b);
            last_cookie_req = Instant::now();
        }
        let _ = node_b.peers.endpoint.recv_packet();
        let _ = node_a.peers.endpoint.recv_packet();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(node_a.peers.endpoint.peer_cookie(&addr_b).is_some());

    initiate_handshake_v4(
        &mut node_a.peers.endpoint,
        &node_a.identity.agile_identity,
        node_a.peers.inbound_handshakes.network_id(),
        addr_b,
        &mut node_a.peers.pending_handshakes_v4,
        &mut node_a.peers.handshake_counter,
    )
    .expect("initiate V4");

    // Step 2: Drive Flights 1 -> 2 -> 3 and intercept Flight 4 (`ResponderAuth`) from B!
    let hs_clock = Instant::now();
    let mut genuine_flight4: Option<xcr_crypto::HandshakeAuthV4> = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while genuine_flight4.is_none() && Instant::now() < deadline {
        while let Ok((src, pkt)) = node_b.peers.endpoint.recv_packet() {
            if pkt.frame.channel == ChannelTag::P2pHandshake
                && let Some(xcr_p2p::NegotiatedHandshakePacket::V4(v4)) =
                    xcr_p2p::NegotiatedHandshakePacket::decode(&pkt.frame.payload)
            {
                let _ = node_b
                    .on_handshake_v4_at(src, v4, hs_clock)
                    .expect("B handle V4");
            }
        }
        while let Ok((src, pkt)) = node_a.peers.endpoint.recv_packet() {
            if pkt.frame.channel == ChannelTag::P2pHandshake
                && let Some(xcr_p2p::NegotiatedHandshakePacket::V4(v4)) =
                    xcr_p2p::NegotiatedHandshakePacket::decode(&pkt.frame.payload)
            {
                match v4 {
                    xcr_p2p::HandshakePacketV4::ResponderAuth(auth) => {
                        genuine_flight4 = Some(auth);
                    }
                    other => {
                        let _ = node_a
                            .on_handshake_v4_at(src, other, hs_clock)
                            .expect("A handle V4");
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let real_auth = genuine_flight4.expect("captured genuine V4 Flight 4 ResponderAuth");

    // Step 3: Inject single-UDP-packet spoofed `ResponderAuth` (156 B) AND zero-tag full-size
    // `ResponderAuth` BEFORE the real Flight 4! Neither may touch `pending_handshakes_v4`.
    let single_pkt_spoof = xcr_crypto::HandshakeAuthV4 {
        ciphertext: vec![0xaa; 156],
        tag: [0xbb; 16],
    };
    node_a
        .on_handshake_v4_at(
            addr_b,
            xcr_p2p::HandshakePacketV4::ResponderAuth(single_pkt_spoof),
            hs_clock,
        )
        .expect("handle single-packet spoofed flight 4");
    let mut zero_tag_spoof = real_auth.clone();
    zero_tag_spoof.tag = [0u8; 16];
    node_a
        .on_handshake_v4_at(
            addr_b,
            xcr_p2p::HandshakePacketV4::ResponderAuth(zero_tag_spoof),
            hs_clock,
        )
        .expect("handle zero-tag spoofed flight 4");
    assert!(
        node_a.peers.pending_handshakes_v4.contains_key(&addr_b),
        "RB3-MED-02: spoofed Flight-4 ResponderAuth MUST NOT abort pending V4 handshake"
    );
    assert!(
        !node_a.peers.sessions.contains_key(&addr_b),
        "spoofed Flight-4 must not admit a session"
    );

    // Step 4: Now deliver the genuine Flight 4 -> V4 session completes cleanly!
    node_a
        .on_handshake_v4_at(
            addr_b,
            xcr_p2p::HandshakePacketV4::ResponderAuth(real_auth.clone()),
            hs_clock,
        )
        .expect("handle genuine flight 4");
    assert!(
        node_a.peers.sessions.contains_key(&addr_b),
        "RB3-MED-02: genuine Flight-4 must still complete V4 handshake after spoofed packet"
    );

    // Step 4b: Also verify a full-size forged-tag Flight-4 triggers bounded V4 recovery (never V3!).
    node_a.peers.sessions.remove(&addr_b);
    node_b.peers.sessions.remove(&addr_a);
    initiate_handshake_v4(
        &mut node_a.peers.endpoint,
        &node_a.identity.agile_identity,
        node_a.peers.inbound_handshakes.network_id(),
        addr_b,
        &mut node_a.peers.pending_handshakes_v4,
        &mut node_a.peers.handshake_counter,
    )
    .expect("re-init V4 for full-size spoof recovery");
    // Mark negotiated suite as received so full-size spoof exercises `NotForThisHandshake` recovery.
    if let Some(p) = node_a.peers.pending_handshakes_v4.get_mut(&addr_b) {
        p.chosen_suite = Some(xcr_crypto::SUITE_V4_MLKEM768_HYBRID65);
    }
    let mut full_spoof = real_auth;
    full_spoof.tag[0] ^= 0xff;
    node_a
        .on_handshake_v4_at(
            addr_b,
            xcr_p2p::HandshakePacketV4::ResponderAuth(full_spoof),
            hs_clock,
        )
        .expect("handle full-size spoofed flight 4");
    assert!(
        node_a.peers.pending_handshakes_v4.contains_key(&addr_b)
            && !node_a.peers.pending_handshakes.contains_key(&addr_b),
        "RB3-MED-02: full-size forged Flight-4 must re-initiate bounded V4 recovery without V3 downgrade"
    );

    // Step 5: `rehandshake_after_unreadable_frame` preserves V4 when `prefer_handshake_v4 == true`.
    let bad_frame = WireFrame {
        channel: ChannelTag::P2pEncryptedMesh,
        payload: vec![0xde, 0xad, 0xbe, 0xef],
    };
    node_a.rehandshake_after_unreadable_frame(addr_b, &bad_frame);
    assert!(
        node_a.peers.pending_handshakes_v4.contains_key(&addr_b),
        "RB3-MED-02: rehandshake_after_unreadable_frame must initiate V4 when prefer_handshake_v4=true"
    );
    assert!(
        !node_a.peers.pending_handshakes.contains_key(&addr_b),
        "RB3-MED-02: must NOT silently downgrade to V3 handshake"
    );

    // Step 6: `SLH-DSA-256s` committee peer retains committee protection via `PublishPeerEndpoint`
    // binding `v4_validator_addrs`!
    let slh_b = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x77; 32],
        SignatureScheme::SlhDsa256s,
    )
    .expect("slh-dsa identity");
    assert_ne!(slh_b.address(), node_b.identity.local_address);
    let mut comm = QuorumCommittee::new(
        EpochId(1),
        vec![QuorumMember {
            address: node_b.identity.local_address,
            public_key: node_b.identity.local_val_pk,
            weight: 10,
            wan_rtt_ms: 10,
        }],
    );
    comm.attach_key_bundle(node_b.identity.identity.validator_key_bundle());
    node_a.consensus.committee = Some(comm);
    node_a.peers.sessions.insert(
        addr_b,
        EstablishedPeer {
            address: slh_b.address(),
            static_x25519: slh_b.static_pub(),
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(Hash32([0x78; 32]), [0x79; 32], [0x7a; 32]),
                hs_clock,
            ),
            last_heard: hs_clock,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: hs_clock,
            last_hello_sent: Some(hs_clock),
            since: hs_clock,
            outbound: true,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    );
    let mut rec = xcr_p2p::PeerEndpointRecord {
        address: node_b.identity.local_address,
        epoch: EpochId(1),
        seq: 1,
        nat_kind: 1,
        direct_addrs: vec![addr_b],
        relay_peers: Vec::new(),
        public_key: node_b.identity.local_val_pk,
        signature: Vec::new(),
    };
    assert!(rec.sign(node_b.identity.identity.validator_keypair_mut()));
    node_a
        .on_publish_peer_endpoint(addr_b, P2pMessage::PublishPeerEndpoint { record: rec })
        .expect("publish peer endpoint");
    assert_eq!(
        node_a.peers.v4_validator_addrs.get(&addr_b).copied(),
        Some(node_b.identity.local_address),
        "RB3-MED-02: PublishPeerEndpoint must bind SLH-DSA-256s session to committee validator address"
    );
    assert!(
        node_a.is_protected_session_peer(&addr_b, &slh_b.address()),
        "RB3-MED-02: SLH-DSA-256s committee peer must retain committee session protection"
    );
    let _ = addr_a;

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// `[RB3-MED-03]`: When `apply_seal` fails at `seal_chain.append` (AFTER `run_seal_apply_order`
/// executes inside the open WAL group), ZERO premature sidecar files (`last_seal_shares.bin`,
/// `contract_receipts.bin`) are written and all RAM sidecar state (`stealth_announcements`,
/// `pending_seal_sidecars`, `active_epoch`, `state_merkle_root`) is cleanly rolled back.
#[test]
fn rb3_med_03_failed_seal_commit_leaves_zero_sidecar_writes_and_restores_ram() {
    let dir = rb3_dir("med03");
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let t0 = 1_800_000_000u64;
    let _ = certify_and_apply_epoch(&mut node, t0, None);
    let shares_file = dir.join("last_seal_shares.bin");
    let shares_before = fs::read(&shares_file).expect("epoch 0 last_seal_shares.bin exists");
    let receipts_file = dir.join("contract_receipts.bin");
    let receipts_before_exists = receipts_file.exists();
    let root_before = node.durability.ledger.state_merkle_root();
    let active_before = node.consensus.active_epoch;

    // Mine valid Epoch 1 shares, then supply a mismatched `SealLink` (epoch 5) so
    // `run_seal_apply_order` completes cleanly inside the WAL group and `seal_chain.append` fails!
    let t1 = t0 + 60;
    let r1 = *node.config.rules.rules_at(EpochId(1));
    let sh1 = ComputeShare::mine_cpu_share_with_signals(
        EpochId(1),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&r1, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        node.config.rules.share_signal_bits_at(EpochId(1)),
        r1.min_cpu_zero_bits,
        &r1.ponc_vm,
    );
    let shares1 = vec![(
        sh1,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let ver1 = verify_seal_shares(
        &node.config.rules,
        EpochId(1),
        &node.consensus.active_epoch_seed,
        &node.consensus.last_seal_shares,
        &shares1,
    )
    .expect("verify e1 shares");
    let reserves = SealReserves::default();
    let (mut bad_hdr, next_comm) = seal_agreement::header_of(
        &node.seal_place(),
        t1,
        &[],
        &reserves,
        Amount::ZERO,
        &shares1,
        &ver1,
        None,
    );
    bad_hdr.epoch = EpochId(5); // Out-of-order epoch -> guaranteed `seal_chain.append` failure!
    let bad_link = SealLink {
        header: bad_hdr,
        proof: SealProof::Genesis(shares1.clone()),
        next_committee: SealLink::seats_of(&next_comm),
    };

    let res = node.apply_seal(
        EpochId(1),
        Amount::ZERO,
        t1,
        &[],
        &reserves,
        &shares1,
        &ver1,
        bad_link,
    );
    assert!(
        res.is_err(),
        "out-of-order SealLink must fail seal_chain.append"
    );
    assert_eq!(
        fs::read(&shares_file).expect("read last_seal_shares.bin"),
        shares_before,
        "RB3-MED-03: failed seal commit must NOT overwrite last_seal_shares.bin on disk"
    );
    assert_eq!(
        receipts_file.exists(),
        receipts_before_exists,
        "RB3-MED-03: failed seal commit must NOT create contract_receipts.bin on disk"
    );
    assert!(
        node.settlement
            .pending_seal_sidecars
            .contract_receipts
            .is_empty()
            && node
                .settlement
                .pending_seal_sidecars
                .stealth_announcements
                .is_empty()
            && node
                .settlement
                .pending_seal_sidecars
                .pool_outcomes
                .is_empty(),
        "RB3-MED-03: failed seal commit must clear PendingSealSidecars"
    );
    assert_eq!(node.consensus.active_epoch, active_before);
    assert_eq!(node.durability.ledger.state_merkle_root(), root_before);

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB3-MED-04]`: Once `da_cell_samples[commitment]` reaches `64` entries, a valid 65th
/// `GossipDa2DCellSample` MUST return early without amplifying `broadcast_reliable` /
/// `gossip_outbox`.
#[test]
fn rb3_med_04_da2d_cell_sample_stops_relaying_past_64_samples() {
    let dir = rb3_dir("med04");
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // Add a connected mesh peer so `broadcast_reliable` would enqueue into `gossip_outbox` if called.
    let now = Instant::now();
    let peer_addr: SocketAddr = "127.0.0.1:49888".parse().unwrap();
    node.peers.sessions.insert(
        peer_addr,
        EstablishedPeer {
            address: Address::from_bytes([0x91; 32]),
            static_x25519: [0x92; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(Hash32([0x93; 32]), [0x94; 32], [0x95; 32]),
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

    let matrix =
        Da2DMatrix::encode(b"rb3-med-04-da2d-matrix-blob-data", 2, 16).expect("da2d matrix");
    let commitment = Hash32::from_bytes(matrix.commitment);
    let sample = matrix.sample(0, 0).expect("sample cell (0,0)");
    let sample_bytes =
        xcr_ledger_executor::encode_da_2d_cell_samples(&[sample]).expect("encode da2d cell sample");

    // Pre-fill `da_cell_samples[commitment]` to the exact 64-entry cap with distinct entries.
    let bucket: Vec<Vec<u8>> = (0..64u8).map(|i| vec![0xaa, i]).collect();
    node.consensus.da_cell_samples.insert(commitment, bucket);
    let outbox_before = node.peers.gossip_outbox.pending_len();

    let src: SocketAddr = "198.51.100.64:9000".parse().unwrap();
    node.on_gossip_da2d_cell_sample(
        src,
        P2pMessage::GossipDa2DCellSample {
            commitment,
            matrix_k: 2,
            sample_bytes,
        },
    )
    .expect("handle 65th da2d sample");

    assert_eq!(
        node.consensus.da_cell_samples[&commitment].len(),
        64,
        "bucket must remain capped at 64"
    );
    assert_eq!(
        node.peers.gossip_outbox.pending_len(),
        outbox_before,
        "RB3-MED-04: 65th DA sample must NOT bypass dedup to amplify broadcast_reliable"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB5-MED-01]`: After restart (`recent_jobs` empty) at `from_epoch > 0`,
/// `lookup_recursive_checkpoint_nonblocking` MUST NEVER pull `prev_state_root` from
/// `SealSnapshot.commitment` (`attested_snapshot_root`); it resolves `prev_state_root` STRICTLY
/// from an already-stored `RecursiveCheckpointAnchorRecord` with `to_epoch == from_epoch` and only
/// when `ledger.state_merkle_root()` matches the sealed root.
#[test]
fn rb5_med_01_recursive_checkpoint_restart_fallback_never_uses_snapshot_commitment() {
    let dir = rb3_dir("rb5_med01");
    let mut node = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let t0 = current_unix_secs().saturating_sub(300);
    let _ = certify_and_apply_epoch(&mut node, t0, None);
    let e1_state_root = node.durability.ledger.state_merkle_root();
    let _ = certify_and_apply_epoch(&mut node, t0 + 60, None);
    assert_eq!(node.consensus.active_epoch, EpochId(2));
    assert!(
        node.durability
            .seal_snapshots
            .iter()
            .any(|s| s.epoch == EpochId(0)),
        "Epoch 0 SealSnapshot is present (with attested_snapshot_root != raw state_merkle_root)"
    );

    // Simulate restart by replacing `recursive_checkpoint_prover` with a fresh prover (empty `recent_jobs`).
    let mut fresh_prover =
        RecursiveCheckpointProver::spawn([0x55; 32]).expect("spawn fresh prover");
    let rx = fresh_prover.intercept_jobs_for_test();
    node.durability.recursive_checkpoint_prover = fresh_prover;

    let remote_ip: std::net::IpAddr = "203.0.113.88".parse().unwrap();
    // 1. Without a stored anchor ending at `to_epoch == 1`, fallback MUST return `None` and
    //    enqueue ZERO jobs (NEVER pulling `SealSnapshot.commitment`!).
    let miss1 = node.build_recursive_checkpoint_response_for(remote_ip, false, 1, Some(2));
    assert!(matches!(
        miss1,
        NodeRpcResponse::RecursiveCheckpoint { found: false, .. }
    ));
    assert!(
        rx.try_recv().is_err(),
        "RB5-MED-01: restart fallback must NOT use SealSnapshot.commitment when no prior anchor ends at from_epoch"
    );

    // 2. Store a verified prior anchor with `to_epoch == 1` carrying `e1_state_root`. Now
    //    restart fallback enqueues `(1 -> 2)` with `prev_state_root == e1_state_root`!
    node.durability
        .seal_chain
        .store_recursive_checkpoint_anchor(xcr_wal_store::RecursiveCheckpointAnchorRecord {
            proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
            from_epoch: 0,
            to_epoch: 1,
            state_root: e1_state_root,
            committee_root: Hash32([0xaa; 32]),
            checkpoint_bytes: vec![0x77; 128],
        })
        .expect("store anchor ending at epoch 1");
    let miss2 = node.build_recursive_checkpoint_response_for(remote_ip, false, 1, Some(2));
    assert!(matches!(
        miss2,
        NodeRpcResponse::RecursiveCheckpoint { found: false, .. }
    ));
    let job = rx.try_recv().expect(
        "RB5-MED-01: restart fallback should enqueue exact (1 -> 2) once prior anchor exists",
    );
    assert_eq!((job.prev_epoch, job.next_epoch), (EpochId(1), EpochId(2)));
    assert_eq!(
        job.prev_state_root, e1_state_root,
        "RB5-MED-01: prev_state_root MUST equal stored anchor.state_root (never attested snapshot commitment)"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[RB5-MED-02]`:
/// 1. `dial_committee_endpoint_record` honors `prefer_handshake_v4`, checks `pending_handshakes_v4`,
///    and recognizes already-connected V4 committee peers via `v4_validator_addrs`.
/// 2. `reconcile_and_retry` targets post-lattice V4 committee peers mapped in `v4_validator_addrs`.
/// 3. `on_discover_pong` re-publishes signed `PublishPeerEndpoint` carrying both the newly learned
///    NAT external address and `actual_bind` (deduped) when `agile_identity.address() != local_address`.
#[test]
fn rb5_med_02_v4_committee_dial_reconcile_and_nat_endpoint_binding() {
    let dir_a = rb3_dir("rb5_med02_a");
    let dir_b = rb3_dir("rb5_med02_b");
    let mut node_a = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    node_a.identity.prefer_handshake_v4 = true;
    let addr_b = node_b.peers.actual_bind;
    // Exchange cookie so `initiate_handshake_v4` can emit Flight-1 immediately.
    let mut last_cookie_req = Instant::now() - Duration::from_secs(1);
    let deadline = Instant::now() + Duration::from_secs(10);
    while node_a.peers.endpoint.peer_cookie(&addr_b).is_none() && Instant::now() < deadline {
        if last_cookie_req.elapsed() >= Duration::from_millis(200) {
            let _ = node_a.peers.endpoint.request_cookie(addr_b);
            last_cookie_req = Instant::now();
        }
        let _ = node_b.peers.endpoint.recv_packet();
        let _ = node_a.peers.endpoint.recv_packet();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(node_a.peers.endpoint.peer_cookie(&addr_b).is_some());

    let mut rec_b = xcr_p2p::PeerEndpointRecord {
        address: node_b.identity.local_address,
        epoch: EpochId(1),
        seq: 1,
        nat_kind: 1,
        direct_addrs: vec![addr_b],
        relay_peers: Vec::new(),
        public_key: node_b.identity.local_val_pk,
        signature: Vec::new(),
    };
    assert!(rec_b.sign(node_b.identity.identity.validator_keypair_mut()));

    // 1. `dial_committee_endpoint_record` uses V4 (`pending_handshakes_v4`), NOT V3!
    node_a.dial_committee_endpoint_record(&rec_b);
    assert!(
        node_a.peers.pending_handshakes_v4.contains_key(&addr_b),
        "RB5-MED-02: dial_committee_endpoint_record must initiate V4 when prefer_handshake_v4=true"
    );
    assert!(
        !node_a.peers.pending_handshakes.contains_key(&addr_b),
        "RB5-MED-02: dial_committee_endpoint_record must NOT silently downgrade to V3"
    );

    // 2. Once `addr_b` has an established SLH-DSA-256s V4 session mapped via `v4_validator_addrs`,
    //    `dial_committee_endpoint_record` skips re-dialing it!
    node_a.peers.pending_handshakes_v4.remove(&addr_b);
    let slh_b = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x66; 32],
        SignatureScheme::SlhDsa256s,
    )
    .expect("slh identity");
    assert_ne!(slh_b.address(), node_b.identity.local_address);
    let now = Instant::now();
    let sid = Hash32([0x67; 32]);
    let k_ab = [0x68; 32];
    let k_ba = [0x69; 32];
    node_a.peers.sessions.insert(
        addr_b,
        EstablishedPeer {
            address: slh_b.address(),
            static_x25519: slh_b.static_pub(),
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
    node_a
        .peers
        .v4_validator_addrs
        .insert(addr_b, node_b.identity.local_address);
    node_a.dial_committee_endpoint_record(&rec_b);
    assert!(
        !node_a.peers.pending_handshakes_v4.contains_key(&addr_b),
        "RB5-MED-02: dial_committee_endpoint_record must recognize connected V4 committee peer via v4_validator_addrs"
    );

    // 3. `on_discover_pong` on a post-lattice V4 node publishes a signed `PublishPeerEndpoint`
    //    containing BOTH the newly discovered NAT external address AND `actual_bind` (deduped)!
    let addr_a = node_a.peers.actual_bind;
    node_b.peers.sessions.insert(
        addr_a,
        EstablishedPeer {
            address: node_a.identity.local_address,
            static_x25519: [0x6a; 32],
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
    node_a.identity.agile_identity = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x6b; 32],
        SignatureScheme::SlhDsa256s,
    )
    .expect("slh identity A");
    assert_ne!(
        node_a.identity.agile_identity.address(),
        node_a.identity.local_address
    );
    let ext_nat: SocketAddr = "198.51.100.55:19999".parse().unwrap();
    // Drain any earlier packets queued at B, then feed 2 independent `DiscoverPong` observations
    // Feed 3 distinct `/24` `DiscoverPong` observations (`NatDetector::QUORUM_MIN_PEERS = 3`)
    // so `NatDetector` classifies `ext_nat` and triggers `publish_v4_validator_endpoint_to`.
    while node_b.peers.endpoint.recv_packet().is_ok() {}
    for stun_str in ["198.51.100.1:40001", "203.0.113.1:40002", "192.0.2.1:40003"] {
        let stun_src: SocketAddr = stun_str.parse().unwrap();
        node_a
            .on_discover_pong(
                stun_src,
                P2pMessage::DiscoverPong {
                    observed_caller_addr: ext_nat,
                    closest_peers: Vec::new(),
                },
            )
            .expect("on_discover_pong");
    }
    let mut published_rec = None;
    let pong_deadline = Instant::now() + Duration::from_secs(5);
    while published_rec.is_none() && Instant::now() < pong_deadline {
        let _ = node_a.peers.endpoint.recv_packet();
        if let Ok((src, pkt)) = node_b.peers.endpoint.recv_packet() {
            if src == addr_a && pkt.frame.channel == ChannelTag::P2pEncryptedMesh {
                let plain = node_b
                    .peers
                    .sessions
                    .get_mut(&addr_a)
                    .unwrap()
                    .session
                    .open(&pkt.frame.payload, Instant::now())
                    .expect("decrypt PublishPeerEndpoint");
                if let Some(P2pMessage::PublishPeerEndpoint { record }) = P2pMessage::decode(&plain)
                {
                    published_rec = Some(record);
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    let rec = published_rec.expect("RB5-MED-02: DiscoverPong NAT update must publish V4 endpoint");
    assert_eq!(rec.address, node_a.identity.local_address);
    assert!(
        rec.direct_addrs.contains(&ext_nat) && rec.direct_addrs.contains(&addr_a),
        "RB5-MED-02: PublishPeerEndpoint must include both NAT external addr and actual_bind, got {:?}",
        rec.direct_addrs
    );
    assert_eq!(
        rec.direct_addrs.len(),
        2,
        "RB5-MED-02: direct_addrs must be deduped"
    );

    // 4. `reconcile_and_retry` routes FastPay `QuorumVoteRequest` retries to the post-lattice
    //    `SLH-DSA-256s` V4 committee peer mapped via `v4_validator_addrs` (even though
    //    `peer.address != committee_member.address`)!
    let mut comm = QuorumCommittee::new(
        EpochId(1),
        vec![QuorumMember {
            address: node_b.identity.local_address,
            public_key: node_b.identity.local_val_pk,
            weight: 10,
            wan_rtt_ms: 10,
        }],
    );
    comm.attach_key_bundle(node_b.identity.identity.validator_key_bundle());
    node_a.consensus.committee = Some(comm);
    let sender = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x6c; 32]);
    let tx_amt = Amount::from_bits(1_000);
    let (_blind, commit) =
        xcr_consensus::plaintext_fast_transfer_commitment(&sender.address(), 0, tx_amt);
    let kind = TransactionKind::FastTransfer {
        from: sender.address(),
        to_stealth: Address::from_bytes([0x6d; 32]),
        stealth_view_tag: 2,
        amount: tx_amt,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: commit,
        innocence_nullifier: None,
    };
    let tx_id = tx_signing_digest(&node_a.config.chain, &kind);
    let old_retry = Instant::now() - Duration::from_secs(2);
    node_a.settlement.pending_votes.insert(
        42,
        PendingQuorumRequest {
            client_addr: "127.0.0.1:49991".parse().unwrap(),
            tx: Transaction::new(tx_id, kind, vec![0x11; 64]),
            value_commitment: [0x22; 32],
            bulletproof_672: vec![0x33; 672],
            votes: Vec::new(),
            signed_weight: 0,
            votes_epoch: EpochId(1),
            started_at: old_retry,
            last_retry: old_retry,
        },
    );
    while node_b.peers.endpoint.recv_packet().is_ok() {}
    node_a.reconcile_and_retry().expect("reconcile_and_retry");
    assert!(
        node_a.settlement.reconcile_sends_last_tick >= 1,
        "RB5-MED-02: reconcile_and_retry must send retry to post-lattice V4 committee peer via v4_validator_addrs"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// Regression test for the live `chaos_soak` Phase-3 `XQF3` fragment-key direction bug
/// (`peer_handlers.rs::admit_established_session`):
/// When Peer A originally dialed Peer B (`existing.outbound == true` on A) and Peer B later
/// restarts and initiates an opposite-direction re-handshake toward A (`peer.outbound == false` on
/// A), A MUST pass `handshake_is_initiator = false` (NOT sticky `existing.outbound || peer.outbound`)
/// to `endpoint.set_peer_session_keys` so multi-fragment `XQF3` payloads succeed in BOTH
/// directions!
#[test]
fn opposite_direction_rehandshake_preserves_bidirectional_xqf3_fragment_keys() {
    let dir_a = rb3_dir("rehandshake_xqf3_a");
    let dir_b = rb3_dir("rehandshake_xqf3_b");
    let mut node_a = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        rb3_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    let addr_a = node_a.peers.actual_bind;
    let addr_b = node_b.peers.actual_bind;
    let peer_id_a = node_a.identity.local_address;
    let peer_id_b = node_b.identity.local_address;
    let now = Instant::now();

    // 1. Initial handshake: A dials B (`A` is initiator => `outbound = true` on A).
    let sid1 = Hash32([0x71; 32]);
    let k_i2r_1 = [0x72; 32];
    let k_r2i_1 = [0x73; 32];
    assert!(node_a.admit_established_session(
        addr_b,
        EstablishedPeer {
            address: peer_id_b,
            static_x25519: [0x74; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid1, k_i2r_1, k_r2i_1),
                now,
            ),
            hello: None,
            hello_sent: false,
            hello_sent_at: now,
            last_hello_sent: None,
            outbound: true,
            since: now,
            last_heard: now,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));
    assert!(node_b.admit_established_session(
        addr_a,
        EstablishedPeer {
            address: peer_id_a,
            static_x25519: [0x75; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid1, k_r2i_1, k_i2r_1),
                now,
            ),
            hello: None,
            hello_sent: false,
            hello_sent_at: now,
            last_hello_sent: None,
            outbound: false,
            since: now,
            last_heard: now,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));

    // 2. Opposite-direction re-handshake (e.g. after B restarts from SIGKILL and dials A):
    //    B is now initiator (`outbound = true`), while A already has `existing.outbound == true`
    //    and receives the new handshake as responder (`peer.outbound == false`)!
    let now2 = now + Duration::from_secs(1);
    let sid2 = Hash32([0x81; 32]);
    let k_i2r_2 = [0x82; 32];
    let k_r2i_2 = [0x83; 32];
    assert!(node_a.admit_established_session(
        addr_b,
        EstablishedPeer {
            address: peer_id_b,
            static_x25519: [0x74; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid2, k_r2i_2, k_i2r_2),
                now2,
            ),
            hello: None,
            hello_sent: false,
            hello_sent_at: now2,
            last_hello_sent: None,
            outbound: false,
            since: now2,
            last_heard: now2,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));
    // Simulate B starting fresh (or rekeying) with `outbound = true`.
    node_b.peers.sessions.remove(&addr_a);
    node_b.peers.endpoint.clear_peer_session(&addr_a);
    assert!(node_b.admit_established_session(
        addr_a,
        EstablishedPeer {
            address: peer_id_a,
            static_x25519: [0x75; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid2, k_i2r_2, k_r2i_2),
                now2,
            ),
            hello: None,
            hello_sent: false,
            hello_sent_at: now2,
            last_hello_sent: None,
            outbound: true,
            since: now2,
            last_heard: now2,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));
    assert!(
        node_a
            .peers
            .sessions
            .get(&addr_b)
            .expect("A session")
            .outbound,
        "A should preserve its sticky outbound admission preference"
    );

    // 3. Exchange 16 KiB multi-fragment XQF3 payloads in BOTH directions!
    let big_a_to_b = vec![0xA5u8; 16 * 1024];
    let ct_ab = node_a
        .peers
        .sessions
        .get_mut(&addr_b)
        .unwrap()
        .session
        .seal(&big_a_to_b, now2)
        .expect("A seals 16 KiB");
    node_a
        .peers
        .endpoint
        .send_1rtt_raw(addr_b, ChannelTag::P2pEncryptedMesh, &ct_ab)
        .expect("A sends multi-fragment XQF3");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got_ab = None;
    while Instant::now() < deadline && got_ab.is_none() {
        let _ = node_a.peers.endpoint.recv_packet();
        if let Ok((src, pkt)) = node_b.peers.endpoint.recv_packet() {
            if src == addr_a && pkt.frame.channel == ChannelTag::P2pEncryptedMesh {
                let plain = node_b
                    .peers
                    .sessions
                    .get_mut(&addr_a)
                    .unwrap()
                    .session
                    .open(&pkt.frame.payload, Instant::now())
                    .expect("B decrypts 16 KiB XQF3 from A");
                got_ab = Some(plain);
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(
        got_ab.as_deref(),
        Some(big_a_to_b.as_slice()),
        "A -> B 16 KiB multi-fragment XQF3 MUST survive opposite-direction re-handshake"
    );

    let big_b_to_a = vec![0x5Au8; 16 * 1024];
    let ct_ba = node_b
        .peers
        .sessions
        .get_mut(&addr_a)
        .unwrap()
        .session
        .seal(&big_b_to_a, now2)
        .expect("B seals 16 KiB");
    node_b
        .peers
        .endpoint
        .send_1rtt_raw(addr_a, ChannelTag::P2pEncryptedMesh, &ct_ba)
        .expect("B sends multi-fragment XQF3");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got_ba = None;
    while Instant::now() < deadline && got_ba.is_none() {
        let _ = node_b.peers.endpoint.recv_packet();
        if let Ok((src, pkt)) = node_a.peers.endpoint.recv_packet() {
            if src == addr_b && pkt.frame.channel == ChannelTag::P2pEncryptedMesh {
                let plain = node_a
                    .peers
                    .sessions
                    .get_mut(&addr_b)
                    .unwrap()
                    .session
                    .open(&pkt.frame.payload, Instant::now())
                    .expect("A decrypts 16 KiB XQF3 from B");
                got_ba = Some(plain);
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(
        got_ba.as_deref(),
        Some(big_b_to_a.as_slice()),
        "B -> A 16 KiB multi-fragment XQF3 MUST survive opposite-direction re-handshake"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}
