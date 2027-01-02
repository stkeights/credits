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

//! Regression tests for live-cluster chaos fixes:
//! - `C1`: Flapping-partition state-divergence detection, same-epoch certified divergence heal,
//!   newest attested snapshot serving past checkpoint boundaries, and extended commit/committee
//!   retention + `seal_chain` fallback.
//! - `C3`: `SLH-DSA-256s` NAT/relay alt-socket ping-pong suppression, real IP migration,
//!   dual-key V4 validator binding behind relays (with replay and anti-Sybil defense), and
//!   V4 simultaneous-open tie-breaking.
//! - `C2`/`C4`/`C5`: Crash-restart `Hello` reply deadlock after in-place re-handshake (`S4-03`).

use std::sync::atomic::{AtomicU64, Ordering};

use super::seal_agreement::{DECIDED_SEALS_KEPT, detect_seal_state_divergence};
use super::sync_handlers::SyncRefused;
use super::*;
use xcr_consensus::{
    SealCertificate, SealEngine, SealPrecommit, SealTimeouts, SealVote, SealVoteKind,
    seal_vote_signing_bytes,
};
use xcr_epoch_kernel::seal::seal_header_id;
use xcr_primitives::{DigestWidth, MIN_BASE_FEE_BITS, StateCommitment};

static CHAOS_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn chaos_dir(label: &str) -> PathBuf {
    let seq = CHAOS_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("xcr_chaos_{label}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn fast_devnet_rules() -> RuleSchedule {
    RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .expect("fast devnet rules")
}

fn chaos_devnet_cfg(data_dir: PathBuf, rules: Option<RuleSchedule>) -> MeshPeerConfig {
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

fn make_established_peer(
    address: Address,
    static_x25519: [u8; 32],
    sid: u8,
    outbound: bool,
    hello: Option<(u16, u16, u64)>,
    last_heard: Instant,
) -> EstablishedPeer {
    EstablishedPeer {
        address,
        static_x25519,
        session: xcr_p2p::Session::with_default_policy(
            SessionCipher::new(Hash32([sid; 32]), [sid; 32], [sid.wrapping_add(1); 32]),
            last_heard,
        ),
        last_heard,
        hello,
        hello_sent: hello.is_some(),
        hello_sent_at: last_heard,
        last_hello_sent: hello.map(|_| last_heard),
        since: last_heard,
        outbound,
        v4_inbound_flight4_pending: false,
        telemetry: PeerTelemetryState::default(),
    }
}

/// Mines and certifies one epoch seal on a single-validator `LocalDevnet` node, returning the
/// applied `(SealLink, shares, verified)` tuple.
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

fn build_sync_stream_for_attested_snapshot(
    source: &NodeState,
) -> (EpochId, StateCommitment, SyncPages) {
    let (snap_epoch, snap_commitment, snap_items) = source
        .attested_seal_snapshot()
        .expect("source has attested seal snapshot");
    let mut all_items = Vec::new();
    let mut emitted = BTreeSet::new();
    source
        .durability
        .seal_chain
        .stream_chain_for(snap_epoch, |link| {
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
    (snap_epoch, snap_commitment, SyncPages::new(all_items))
}

fn collect_in_flight_sync(pages: &SyncPages, peer: SocketAddr) -> InFlightWanSync {
    let mut sync = InFlightWanSync::default();
    sync.begin(peer);
    let total = pages.page_count();
    let now = Instant::now();
    for p in 0..total {
        let prog = sync.accept(1, p, total, pages.page(p).unwrap().into_owned(), now);
        assert_eq!(prog == SyncProgress::Complete, p + 1 == total);
    }
    sync
}

/// `C1` Regression #1: `detect_seal_state_divergence` triggers ONLY strictly above `1/3`
/// committee weight on a single non-zero commitment, blocks `<= 1/3` Byzantine DoS attempts
/// (including duplicate precommits), works for wide commitments, and `cast_seal_vote` halts
/// voting immediately when `state_diverged` is active.
#[test]
fn c1_detect_seal_state_divergence_triggers_only_above_one_third_and_blocks_byzantine_dos() {
    let kps: Vec<Keypair> = (1u8..=3)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
        .collect();
    let members: Vec<QuorumMember> = kps
        .iter()
        .map(|kp| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 10,
            wan_rtt_ms: 50,
        })
        .collect();
    let comm = QuorumCommittee::new(EpochId(3), members);

    let root_local = Hash32([0x11; 32]);
    let root_canon = Hash32([0x22; 32]);
    let root_byz = Hash32([0x99; 32]);
    let comm_local = StateCommitment::v1(root_local);
    let comm_canon = StateCommitment::v1(root_canon);

    let precommit = |idx: usize, root: Hash32, wide: Option<StateCommitment>| SealPrecommit {
        validator: kps[idx].address(),
        state_root: root,
        signature: vec![0xaa; 64],
        reported_unix: None,
        wide_state_commitment: wide,
    };

    // 1. Epoch 0 and mismatched committee epoch must never trigger divergence.
    let e0_cert = SealCertificate {
        epoch: EpochId(0),
        round: 0,
        seal_id: Hash32([1; 32]),
        precommits: vec![
            precommit(0, root_canon, None),
            precommit(1, root_canon, None),
        ],
    };
    assert_eq!(
        detect_seal_state_divergence(&e0_cert, &comm, comm_local),
        None
    );

    let wrong_epoch_cert = SealCertificate {
        epoch: EpochId(4),
        round: 0,
        seal_id: Hash32([1; 32]),
        precommits: vec![
            precommit(0, root_canon, None),
            precommit(1, root_canon, None),
        ],
    };
    assert_eq!(
        detect_seal_state_divergence(&wrong_epoch_cert, &comm, comm_local),
        None
    );

    // 2. Byzantine `<= 1/3` DoS (exact 1/3 weight = 10/30, even duplicated!) must NOT trigger.
    let byz_dup_cert = SealCertificate {
        epoch: EpochId(3),
        round: 0,
        seal_id: Hash32([2; 32]),
        precommits: vec![
            precommit(0, root_byz, None),
            precommit(0, root_byz, None), // duplicate validator must be deduplicated
            precommit(1, Hash32::ZERO, None),
        ],
    };
    assert_eq!(
        detect_seal_state_divergence(&byz_dup_cert, &comm, comm_local),
        None,
        "C1: <= 1/3 Byzantine weight (even duplicated) must NEVER trigger divergence DoS"
    );

    // 3. Honest quorum agreeing with local commitment (2/3 local + 1/3 Byzantine) -> None.
    let aligned_cert = SealCertificate {
        epoch: EpochId(3),
        round: 0,
        seal_id: Hash32([3; 32]),
        precommits: vec![
            precommit(0, root_local, None),
            precommit(1, root_local, None),
            precommit(2, root_byz, None),
        ],
    };
    assert_eq!(
        detect_seal_state_divergence(&aligned_cert, &comm, comm_local),
        None
    );

    // 4. Genuine divergence (`> 1/3` = 20/30 attest `root_canon != root_local`) -> Some(comm_canon).
    let diverged_cert = SealCertificate {
        epoch: EpochId(3),
        round: 0,
        seal_id: Hash32([4; 32]),
        precommits: vec![
            precommit(0, root_canon, None),
            precommit(1, root_canon, None),
            precommit(2, root_local, None),
        ],
    };
    assert_eq!(
        detect_seal_state_divergence(&diverged_cert, &comm, comm_local),
        Some(comm_canon)
    );
    // And if local already matches `comm_canon`, returns None.
    assert_eq!(
        detect_seal_state_divergence(&diverged_cert, &comm, comm_canon),
        None
    );

    // 5. Wide 384-bit commitments (`StateCommitment::V2_384`) follow identical > 1/3 rule.
    let wide_local = StateCommitment::V2_384([0x33; 48]);
    let wide_canon = StateCommitment::V2_384([0x44; 48]);
    let wide_cert = SealCertificate {
        epoch: EpochId(3),
        round: 0,
        seal_id: Hash32([5; 32]),
        precommits: vec![
            precommit(0, Hash32::ZERO, Some(wide_canon)),
            precommit(1, Hash32::ZERO, Some(wide_canon)),
            precommit(2, Hash32::ZERO, Some(wide_local)),
        ],
    };
    assert_eq!(
        detect_seal_state_divergence(&wide_cert, &comm, wide_local),
        Some(wide_canon)
    );

    // 6. Active `state_diverged` halts `cast_seal_vote` immediately.
    let dir = chaos_dir("c1_halt_vote");
    let mut node = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir.clone(), Some(fast_devnet_rules())),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let t0 = current_unix_secs().saturating_sub(300);
    let _ = seal_one_epoch(&mut node, t0);
    node.consensus.seal.state_diverged = Some(seal_agreement::StateDivergence {
        epoch: node.consensus.active_epoch,
        canonical_commitment: comm_canon,
        detected_at: Instant::now(),
        prover: None,
    });
    assert!(
        node.cast_seal_vote(0, SealVoteKind::Prevote, Some(Hash32([7; 32])))
            .is_empty(),
        "C1: diverged validator must refuse to cast seal votes until canonical state is synced"
    );
    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `C1` Regression #2: A node diverged at `active_epoch == 2` detects divergence on a verified
/// Epoch 2 `SealCommit`, refuses to apply Epoch 2 on diverged state, rejects forged and
/// same-commitment snapshots, and heals cleanly via same-epoch certified snapshot adoption
/// without ever rolling back an epoch.
#[test]
fn c1_same_epoch_divergence_heal_adopts_canonical_snapshot_and_rejects_forged() {
    let dir_src = chaos_dir("c1_heal_src");
    let dir_div = chaos_dir("c1_heal_div");
    let rules = fast_devnet_rules();

    let mut source = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir_src.clone(), Some(rules.clone())),
        NodeRunOptions::default(),
    )
    .expect("build source");

    let t0 = current_unix_secs().saturating_sub(300);
    let (link0, shares0, ver0) = seal_one_epoch(&mut source, t0);
    let (link1, shares1, ver1) = seal_one_epoch(&mut source, t0 + 60);
    let canonical_e1_root = source.durability.ledger.state_merkle_root();
    let canonical_e1_comm = source.durability.seal_chain.last_commitment();
    assert_eq!(source.consensus.active_epoch, EpochId(2));

    // Seal Epoch 2 on `source` so Epoch 1's snapshot (`active_epoch == 2`) is attested by Epoch 2's cert.
    let (link2, _, _) = seal_one_epoch(&mut source, t0 + 120);
    let SealProof::Certified(cert2) = link2.proof.clone() else {
        panic!("Epoch 2 link must carry a SealCertificate");
    };
    let (snap_epoch, snap_comm, snap_pages) = build_sync_stream_for_attested_snapshot(&source);
    assert_eq!(snap_epoch, EpochId(1));
    assert_eq!(snap_comm, canonical_e1_comm);

    // Build `diverged` node and replay identical Epochs 0 and 1 so it sits at `active_epoch == 2`,
    // then inject a diverged local account & commitment (simulating a missed fast-pay tx during a
    // flapping partition).
    let mut diverged = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir_div.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build diverged");
    diverged.consensus.validator_bundles.insert(
        source.identity.local_address,
        source.identity.identity.validator_key_bundle().clone(),
    );
    diverged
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
        .expect("apply e0 on diverged");
    diverged
        .apply_seal(
            EpochId(1),
            Amount::ZERO,
            t0 + 60,
            &[],
            &SealReserves::default(),
            &shares1,
            &ver1,
            link1,
        )
        .expect("apply e1 on diverged");
    assert_eq!(diverged.consensus.active_epoch, EpochId(2));

    let ghost_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xee; 32]);
    let ghost_bal = Amount::from_credits(5).unwrap();
    diverged
        .durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: ghost_kp.address(),
            public_key: ghost_kp.public_key(),
            state: AccountState::new(ghost_bal, ghost_bal),
        })
        .expect("mutate diverged ledger");
    let diverged_comm = StateCommitment::v1(Hash32([0xde; 32]));
    diverged
        .durability
        .seal_chain
        .note_commitment(&dir_div, diverged_comm);
    assert_ne!(
        diverged.durability.ledger.state_merkle_root(),
        canonical_e1_root
    );

    // 1. Without `state_diverged`, same-epoch adoption MUST still return `NotNewer`.
    let src_sock: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let sync_before_detect = collect_in_flight_sync(&snap_pages, src_sock);
    assert!(
        matches!(
            diverged.adopt_certified_snapshot(sync_before_detect),
            Err(SyncRefused::NotNewer)
        ),
        "same-epoch snapshot must be rejected as NotNewer when node is not diverged"
    );

    // 2. Deliver verified `SealCommit` for Epoch 2 -> detects divergence, refuses to apply seal!
    diverged
        .on_seal_commit(src_sock, P2pMessage::SealCommit { certificate: cert2 })
        .expect("on_seal_commit");
    assert_eq!(
        diverged.consensus.active_epoch,
        EpochId(2),
        "C1: diverged node must NOT apply Epoch 2 seal on diverged state"
    );
    let div_state = diverged
        .consensus
        .seal
        .state_diverged
        .as_ref()
        .expect("C1: on_seal_commit must record state_diverged");
    assert_eq!(div_state.epoch, EpochId(2));
    assert_eq!(div_state.canonical_commitment, canonical_e1_comm);

    // 3. Forged/tampered snapshot (mutated balance) MUST be rejected with `SyncRefused::Invalid`.
    let mut forged_sync = collect_in_flight_sync(&snap_pages, src_sock);
    forged_sync.unsettled_fee_bits = forged_sync.unsettled_fee_bits.wrapping_add(123_456);
    forged_sync.accounts.insert(
        ghost_kp.address(),
        StoredAccount {
            public_key: ghost_kp.public_key(),
            state: AccountState::new(ghost_bal, ghost_bal),
        },
    );
    assert!(
        matches!(
            diverged.adopt_certified_snapshot(forged_sync),
            Err(SyncRefused::Invalid(_))
        ),
        "C1: forged same-epoch snapshot must fail certified commitment verification"
    );
    assert!(
        diverged.consensus.seal.state_diverged.is_some(),
        "failed forged sync must keep state_diverged active"
    );

    // 4. Genuine canonical Epoch 1 snapshot heals `diverged` at `active_epoch == 2` cleanly!
    let valid_sync = collect_in_flight_sync(&snap_pages, src_sock);
    diverged
        .adopt_certified_snapshot(valid_sync)
        .expect("C1: genuine canonical same-epoch snapshot must heal divergence");
    assert_eq!(diverged.consensus.active_epoch, EpochId(2));
    assert_eq!(
        diverged.durability.ledger.state_merkle_root(),
        canonical_e1_root,
        "C1: healed node must match canonical state_merkle_root bit-for-bit"
    );
    assert_eq!(
        diverged.durability.seal_chain.last_commitment(),
        canonical_e1_comm
    );
    assert!(
        diverged.consensus.seal.state_diverged.is_none(),
        "C1: state_diverged must clear after successful heal"
    );
    assert!(
        diverged
            .settlement
            .commit_tracker
            .payment_day(EpochId(2))
            .is_some()
            && diverged
                .settlement
                .commit_tracker
                .payment_day(EpochId(1))
                .is_some(),
        "C1: adopt_certified_snapshot must seed recent epoch opening times from seal_chain"
    );

    // 5. Same-commitment no-op during divergence heal MUST return `SyncRefused::NotNewer`.
    diverged.consensus.seal.state_diverged = Some(seal_agreement::StateDivergence {
        epoch: EpochId(2),
        canonical_commitment: StateCommitment::v1(Hash32([0xaa; 32])),
        detected_at: Instant::now(),
        prover: Some(src_sock),
    });
    let same_comm_sync = collect_in_flight_sync(&snap_pages, src_sock);
    assert!(
        matches!(
            diverged.adopt_certified_snapshot(same_comm_sync),
            Err(SyncRefused::NotNewer)
        ),
        "C1: same-epoch divergence heal must reject a snapshot with identical local commitment as NotNewer"
    );

    drop(source);
    drop(diverged);
    let _ = fs::remove_dir_all(&dir_src);
    let _ = fs::remove_dir_all(&dir_div);
}

/// `C1` Regression #3: Past the first checkpoint boundary (`checkpoint_interval(LocalDevnet) = 8`),
/// `attested_seal_snapshot` ALWAYS serves the newest attested snapshot (e.g. Epoch 9) instead of
/// locking onto the stale Epoch 8 checkpoint (eliminating the `NotNewer` livelock), while still
/// keeping the Epoch 8 checkpoint snapshot pinned in `seal_snapshots`.
#[test]
fn c1_attested_seal_snapshot_prefers_newest_past_checkpoint_interval() {
    let dir = chaos_dir("c1_newest_snap");
    let mut node = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir.clone(), Some(fast_devnet_rules())),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let cp_interval =
        xcr_epoch_kernel::seal_chain::checkpoint_interval(NetworkProfile::LocalDevnet);
    assert!(cp_interval > 0);
    let target_last_sealed = cp_interval + 2;
    let base_t = current_unix_secs().saturating_sub((target_last_sealed + 5) * 60);
    for i in 0..=target_last_sealed {
        let _ = seal_one_epoch(&mut node, base_t + i * 60);
    }

    assert!(
        node.durability
            .seal_snapshots
            .iter()
            .any(|s| s.epoch == EpochId(cp_interval)),
        "checkpoint snapshot at epoch {cp_interval} should remain pinned alongside rolling seals"
    );
    let (served_epoch, _, _) = node
        .attested_seal_snapshot()
        .expect("attested snapshot available past checkpoint interval");
    assert_eq!(
        served_epoch,
        EpochId(target_last_sealed - 1),
        "C1: attested_seal_snapshot MUST return the newest attested snapshot (epoch {}), never stale checkpoint epoch {cp_interval}",
        target_last_sealed - 1
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `C1` Regression #4: `COMMIT_RETENTION_SEALS` (`12`) and `COMMITTEE_HISTORY` (`>= 12`) cover
/// `DECIDED_SEALS_KEPT` (`8`), `resolve_committee_for_epoch` falls back to bounded `seal_chain`
/// reconstruction (`<= MAX_SEAL_CHAIN_COMMITTEE_LOOKBACK = 32`) for delayed `FinalityCommit` and
/// `PoolSpendCommit` verification, and startup seeds `EPOCH_TIMES_KEPT` opening times from
/// `seal_chain`.
#[test]
fn c1_commit_tracker_and_seal_chain_fallback_verify_commits_across_decided_seals_kept() {
    assert_eq!(DECIDED_SEALS_KEPT, 8);
    assert_eq!(COMMIT_RETENTION_SEALS, DECIDED_SEALS_KEPT + 4);
    const { assert!(COMMITTEE_HISTORY >= DECIDED_SEALS_KEPT + 4) };
    assert_eq!(MAX_SEAL_CHAIN_COMMITTEE_LOOKBACK, 32);

    let dir = chaos_dir("c1_fallback_verify");
    let rules = fast_devnet_rules();
    let mut node = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir.clone(), Some(rules.clone())),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // Seed a funded sender account before sealing so delayed FastTransfer applies cleanly.
    let sender = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
    let seed_bal = Amount::from_credits(10).unwrap();
    node.durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: sender.address(),
            public_key: sender.public_key(),
            state: AccountState::new(seed_bal, seed_bal),
        })
        .expect("seed sender account");

    let base_t = current_unix_secs().saturating_sub(600);
    for i in 0..=4u64 {
        let _ = seal_one_epoch(&mut node, base_t + i * 60);
    }
    assert_eq!(node.consensus.active_epoch, EpochId(5));

    // Evict `committee_history` completely to exercise the bounded `seal_chain` fallback path.
    node.consensus.committee_history.clear();
    let resolved_e2 = node
        .resolve_committee_for_epoch(EpochId(2))
        .expect("C1: resolve_committee_for_epoch must reconstruct Epoch 2 from seal_chain");
    assert_eq!(resolved_e2.epoch, EpochId(2));
    assert!(
        resolved_e2.members_missing_key_bundles().is_empty(),
        "reconstructed committee must attach key bundles"
    );

    // 1. Delayed `FinalityCommit` from Epoch 2 verifies & applies via `on_finality_commit`!
    let tx_amt = Amount::from_bits(1_000);
    let (_blind, commit) =
        xcr_consensus::plaintext_fast_transfer_commitment(&sender.address(), 0, tx_amt);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS.max(1_000));
    let kind = TransactionKind::FastTransfer {
        from: sender.address(),
        to_stealth: Address::from_bytes([0x42; 32]),
        stealth_view_tag: 5,
        amount: tx_amt,
        fee,
        nonce: 0,
        commitment: commit,
        innocence_nullifier: None,
    };
    let tx_id = tx_signing_digest(&node.config.chain, &kind);
    let tx = Transaction::new(tx_id, kind, Vec::new());
    let batch = VoteBatch::new(vec![tx.id]).unwrap();
    let sig = batch.sign(
        node.identity.identity.validator_keypair_mut(),
        &node.config.chain,
        EpochId(2),
    );
    let vote = batch
        .vote(0, node.identity.local_address, &sig)
        .expect("batch vote");
    let cert = QuorumCertificate {
        epoch: EpochId(2),
        votes: vec![vote],
    };
    let fs = crate::charge_split(
        node.config
            .rules
            .rules_at(EpochId(2))
            .effective_legacy_floor_bps(),
        tx.fee(),
    );
    let peer_src: SocketAddr = "127.0.0.1:41002".parse().unwrap();
    node.on_finality_commit(
        peer_src,
        P2pMessage::FinalityCommit {
            tx: tx.clone(),
            fee_worker: fs.worker_reward,
            fee_burned: fs.burned,
            certificate: cert,
        },
    )
    .expect("on_finality_commit");
    assert!(
        node.durability.ledger.finalized_txs.contains(&tx.id),
        "C1: delayed FinalityCommit from Epoch 2 must verify & apply via seal_chain fallback"
    );

    // 2. Delayed `PoolSpendCommit` from Epoch 2 verifies & certifies via `on_pool_spend_commit`!
    let spend_tx_id = Hash32([0x55; 32]);
    let spend_digest = pool_spend_vote_digest(&node.config.chain, &spend_tx_id);
    let pbatch = VoteBatch::new(vec![spend_digest]).unwrap();
    let psig = pbatch.sign(
        node.identity.identity.validator_keypair_mut(),
        &node.config.chain,
        EpochId(2),
    );
    let pvote = pbatch
        .vote(0, node.identity.local_address, &psig)
        .expect("pool batch vote");
    let pcert = QuorumCertificate {
        epoch: EpochId(2),
        votes: vec![pvote],
    };
    node.on_pool_spend_commit(
        peer_src,
        P2pMessage::PoolSpendCommit {
            tx_id: spend_tx_id,
            certificate: pcert,
        },
    )
    .expect("on_pool_spend_commit");
    assert!(
        node.settlement.pool_book.certs.contains_key(&spend_tx_id),
        "C1: delayed PoolSpendCommit from Epoch 2 must verify via seal_chain fallback"
    );

    // 3. Lookback strictly beyond `MAX_SEAL_CHAIN_COMMITTEE_LOOKBACK` (`32`) is refused.
    node.consensus.active_epoch = EpochId(40);
    assert!(
        node.resolve_committee_for_epoch(EpochId(2)).is_none(),
        "C1: seal_chain committee fallback must enforce MAX_SEAL_CHAIN_COMMITTEE_LOOKBACK (32)"
    );
    node.consensus.active_epoch = EpochId(5);

    // 4. Restarting on the same data directory seeds `commit_tracker` epoch times from `seal_chain`.
    node.durability.ledger.flush_wal().expect("flush wal");
    drop(node);
    let reopened = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("reopen node");
    for ep in 1..=5u64 {
        assert!(
            reopened
                .settlement
                .commit_tracker
                .payment_day(EpochId(ep))
                .is_some(),
            "C1: startup must seed commit_tracker opening time for recent epoch {ep}"
        );
    }

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

/// `C3` Regression #5: A peer holding a healthy greeted session suppresses alternate/NAT-reflexive
/// sockets (preventing ping-pong eviction, stripping non-pinned targets, filtering `peers_worth_saving`,
/// and dropping suppressed inbound V4 `Init`s), while allowing genuine IP migration once the old
/// session goes stale (`>= 15s`) or disconnects.
#[test]
fn c3_healthy_session_prevents_alt_socket_ping_pong_and_allows_real_ip_migration() {
    let dir = chaos_dir("c3_alt_sock");
    let mut node = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let now = Instant::now();
    let peer_id = Address::from_bytes([0x61; 32]);
    let peer_static = [0x62; 32];
    let sock_direct: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let sock_relay: SocketAddr = "127.0.0.1:42002".parse().unwrap();
    let sock_migrated: SocketAddr = "127.0.0.1:42003".parse().unwrap();

    // 1. Admit healthy greeted session on `sock_direct`.
    assert!(node.admit_established_session(
        sock_direct,
        make_established_peer(peer_id, peer_static, 1, true, Some((1, 1, 1)), now),
    ));
    node.peers.known_targets.insert(sock_relay);
    node.peers
        .dht
        .upsert_peer(PeerDescriptor::new(peer_id, peer_static, sock_relay));

    // 2. Alternate socket for the same healthy peer MUST be refused (no ping-pong eviction!).
    assert!(
        !node.admit_established_session(
            sock_relay,
            make_established_peer(peer_id, peer_static, 2, false, None, now),
        ),
        "C3: alternate socket must be refused while primary session is healthy"
    );
    assert!(node.peers.sessions.contains_key(&sock_direct));
    assert!(!node.peers.sessions.contains_key(&sock_relay));
    assert!(node.is_suppressed_alt_socket(&sock_relay, Instant::now()));
    assert!(
        !node.peers.known_targets.contains(&sock_relay),
        "C3: suppressed non-pinned alt socket must be removed from known_targets"
    );

    // `peers_worth_saving` must deduplicate by Address and omit suppressed `sock_relay`.
    let saved = node.peers_worth_saving();
    assert!(saved.contains(&sock_direct));
    assert!(!saved.contains(&sock_relay));

    // Inbound V4 `Init` from suppressed `sock_relay` (even with a valid cookie) must be dropped!
    let alt_agile = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x63; 32],
        SignatureScheme::HybridSchnorr25519MlDsa65,
    )
    .expect("agile id");
    let (_, init_msg) = xcr_p2p::InitiatorHandshakeV4::start_with_entropy(
        &alt_agile,
        node.peers.inbound_handshakes.network_id(),
        xcr_p2p::KemSuiteId::X25519MlKem768,
        xcr_p2p::DEFAULT_V4_SUPPORTED_SUITES,
        &[0x64; 32],
    )
    .expect("v4 init");
    let valid_cookie = node.peers.endpoint.cookie_for(sock_relay);
    let now_init = Instant::now();
    node.on_handshake_v4_at(
        sock_relay,
        xcr_p2p::HandshakePacketV4::Init {
            cookie: valid_cookie,
            init: init_msg,
        },
        now_init,
    )
    .expect("handle suppressed v4 init");
    assert!(
        !node
            .peers
            .inbound_handshakes
            .contains(&sock_relay, now_init),
        "C3: suppressed alt socket V4 Init must be dropped before allocating inbound handshake state"
    );

    // 3. Real IP migration once `sock_direct` becomes stale (`>= SAME_ID_HEALTHY_WINDOW`).
    node.peers
        .sessions
        .get_mut(&sock_direct)
        .unwrap()
        .last_heard = Instant::now() - SAME_ID_HEALTHY_WINDOW - Duration::from_secs(2);
    let now_migrate = Instant::now();
    assert!(
        node.admit_established_session(
            sock_migrated,
            make_established_peer(peer_id, peer_static, 3, false, Some((1, 1, 1)), now_migrate),
        ),
        "C3: real IP migration must succeed once old session is stale"
    );
    assert!(!node.peers.sessions.contains_key(&sock_direct));
    assert!(node.peers.sessions.contains_key(&sock_migrated));
    assert!(node.is_suppressed_alt_socket(&sock_direct, now_migrate));

    // 4. Disconnecting primary session instantly un-suppresses alt sockets for `peer_id`.
    node.remove_peer_session(sock_migrated);
    assert!(
        !node.is_suppressed_alt_socket(&sock_direct, Instant::now()),
        "C3: removing primary session must immediately un-suppress peer's alt sockets"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `C3` Regression #6: Validator-signed dual-key `PeerEndpointRecord` binds a post-lattice
/// `SLH-DSA-256s` V4 committee session behind a relay/NAT (where `src` is NOT in `direct_addrs`),
/// blocks cross-session replay by an attacker, blocks Sybil multi-session hijacking of the same
/// validator identity, and caches `(static_x25519, agile_addr) -> val_addr` for reconnects.
#[test]
fn c3_v4_dual_key_endpoint_binds_behind_relay_and_blocks_replay_and_sybil() {
    let dir_a = chaos_dir("c3_v4_bind_a");
    let dir_b = chaos_dir("c3_v4_bind_b");
    let mut node_a = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    let slh_b = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x71; 32],
        SignatureScheme::SlhDsa256s,
    )
    .expect("slh identity B");
    assert_ne!(slh_b.address(), node_b.identity.local_address);

    // Put `node_b.identity.local_address` on `node_a`'s active committee.
    let mut comm = QuorumCommittee::new(
        EpochId(1),
        vec![QuorumMember {
            address: node_b.identity.local_address,
            public_key: node_b.identity.local_val_pk,
            weight: 10,
            wan_rtt_ms: 20,
        }],
    );
    comm.attach_key_bundle(node_b.identity.identity.validator_key_bundle());
    node_a.consensus.active_epoch = EpochId(1);
    node_a.consensus.committee = Some(comm);

    let now = Instant::now();
    let relay_sock: SocketAddr = "127.0.0.1:43001".parse().unwrap();
    let mallory_sock: SocketAddr = "127.0.0.1:43002".parse().unwrap();
    let sybil_sock: SocketAddr = "127.0.0.1:43003".parse().unwrap();
    let unrelated_direct: SocketAddr = "127.0.0.1:43099".parse().unwrap();

    // Admit genuine B behind `relay_sock`, Mallory on `mallory_sock`, and a second V4 session
    // `sybil_sock` (simulating Sybil multi-session attempt).
    assert!(node_a.admit_established_session(
        relay_sock,
        make_established_peer(
            slh_b.address(),
            slh_b.static_pub(),
            10,
            false,
            Some((1, 1, 1)),
            now,
        ),
    ));
    let mallory_id = Address::from_bytes([0x72; 32]);
    let mallory_static = [0x73; 32];
    assert!(node_a.admit_established_session(
        mallory_sock,
        make_established_peer(mallory_id, mallory_static, 11, false, Some((1, 1, 1)), now),
    ));
    let slh_b2 = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x74; 32],
        SignatureScheme::SlhDsa256s,
    )
    .expect("slh identity B2");
    assert!(node_a.admit_established_session(
        sybil_sock,
        make_established_peer(
            slh_b2.address(),
            slh_b2.static_pub(),
            12,
            false,
            Some((1, 1, 1)),
            now,
        ),
    ));

    // 1. Replay attack: Mallory replays B's validator-signed record (`seq = 1`) over `mallory_sock`.
    let mut rec_replay = xcr_p2p::PeerEndpointRecord {
        address: node_b.identity.local_address,
        epoch: EpochId(1),
        seq: 1,
        nat_kind: 3,
        direct_addrs: vec![unrelated_direct],
        relay_peers: vec![Address::from_bytes(slh_b.static_pub()), slh_b.address()],
        public_key: node_b.identity.local_val_pk,
        signature: Vec::new(),
    };
    assert!(rec_replay.sign(node_b.identity.identity.validator_keypair_mut()));
    node_a
        .on_publish_peer_endpoint(
            mallory_sock,
            P2pMessage::PublishPeerEndpoint { record: rec_replay },
        )
        .expect("handle replayed record");
    assert_eq!(
        node_a.peers.v4_validator_addrs.get(&mallory_sock),
        None,
        "C3: Mallory replaying B's signed record over a different V4 session MUST NOT bind B's validator identity"
    );

    // 2. Genuine dual-key binding behind relay (`relay_sock` NOT in `direct_addrs`, `seq = 2`).
    let mut rec_genuine = xcr_p2p::PeerEndpointRecord {
        address: node_b.identity.local_address,
        epoch: EpochId(1),
        seq: 2,
        nat_kind: 3,
        direct_addrs: vec![unrelated_direct],
        relay_peers: vec![Address::from_bytes(slh_b.static_pub()), slh_b.address()],
        public_key: node_b.identity.local_val_pk,
        signature: Vec::new(),
    };
    assert!(rec_genuine.sign(node_b.identity.identity.validator_keypair_mut()));
    node_a
        .on_publish_peer_endpoint(
            relay_sock,
            P2pMessage::PublishPeerEndpoint {
                record: rec_genuine,
            },
        )
        .expect("handle genuine dual-key record");
    assert_eq!(
        node_a.peers.v4_validator_addrs.get(&relay_sock).copied(),
        Some(node_b.identity.local_address),
        "C3: dual-key signed record must bind V4 committee peer behind relay"
    );
    assert!(node_a.is_protected_session_peer(&relay_sock, &slh_b.address()));
    assert_eq!(
        node_a.resolve_validator_addr_for_v4(&slh_b.static_pub(), slh_b.address()),
        Some(node_b.identity.local_address),
        "C3: verified dual-key binding must be cached for fast reconnect resolution"
    );

    // 3. Anti-Sybil: second healthy V4 session trying to bind the SAME `node_b` validator identity
    //    while `relay_sock` is healthy MUST be refused!
    let mut rec_sybil = xcr_p2p::PeerEndpointRecord {
        address: node_b.identity.local_address,
        epoch: EpochId(1),
        seq: 3,
        nat_kind: 3,
        direct_addrs: vec![unrelated_direct],
        relay_peers: vec![Address::from_bytes(slh_b2.static_pub()), slh_b2.address()],
        public_key: node_b.identity.local_val_pk,
        signature: Vec::new(),
    };
    assert!(rec_sybil.sign(node_b.identity.identity.validator_keypair_mut()));
    node_a
        .on_publish_peer_endpoint(
            sybil_sock,
            P2pMessage::PublishPeerEndpoint { record: rec_sybil },
        )
        .expect("handle sybil second bind");
    assert_eq!(
        node_a.peers.v4_validator_addrs.get(&sybil_sock),
        None,
        "C3: anti-Sybil cap must allow at most 1 healthy V4 session bound per validator address"
    );
    assert_eq!(
        node_a.peers.v4_validator_addrs.get(&relay_sock).copied(),
        Some(node_b.identity.local_address)
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// `C3` Regression #7: V4 simultaneous-open tie-breaker deterministically keeps strictly one
/// initiator (smaller `ephemeral_pub`), cancels the loser's pending V4 handshake to respond, and
/// never drops an already-progressed handshake (`chosen_suite.is_some()`).
#[test]
fn c3_v4_simultaneous_open_tie_breaker_picks_single_initiator() {
    let dir_a = chaos_dir("c3_tie_a");
    let dir_b = chaos_dir("c3_tie_b");
    let mut node_a = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    // Use direct synchronous loopback `DatagramEndpoint`s (without background `SO_RCVTIMEO`
    // polling) so this unit test exercises full real UDP loopback + `XQ02` + V4 handshake + AEAD
    // without Windows `SO_RCVTIMEO` IRP-cancellation drops.
    let sync_ep_a = xcr_p2p::DatagramEndpoint::bind_loopback(0x7270_0001, Duration::from_millis(4))
        .expect("bind loopback endpoint A");
    node_a.peers.actual_bind = sync_ep_a.local_addr();
    node_a.peers.endpoint = sync_ep_a;
    let sync_ep_b = xcr_p2p::DatagramEndpoint::bind_loopback(0x7270_0001, Duration::from_millis(4))
        .expect("bind loopback endpoint B");
    node_b.peers.actual_bind = sync_ep_b.local_addr();
    node_b.peers.endpoint = sync_ep_b;

    let addr_a = node_a.peers.actual_bind;
    let addr_b = node_b.peers.actual_bind;

    // Exchange cookies in both directions.
    let mut last_req = Instant::now() - Duration::from_secs(1);
    let deadline = Instant::now() + Duration::from_secs(10);
    while (node_a.peers.endpoint.peer_cookie(&addr_b).is_none()
        || node_b.peers.endpoint.peer_cookie(&addr_a).is_none())
        && Instant::now() < deadline
    {
        if last_req.elapsed() >= Duration::from_millis(150) {
            let _ = node_a.peers.endpoint.request_cookie(addr_b);
            let _ = node_b.peers.endpoint.request_cookie(addr_a);
            last_req = Instant::now();
        }
        let _ = node_a.peers.endpoint.recv_packet();
        let _ = node_b.peers.endpoint.recv_packet();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(node_a.peers.endpoint.peer_cookie(&addr_b).is_some());
    assert!(node_b.peers.endpoint.peer_cookie(&addr_a).is_some());

    // Simultaneous V4 initiate on both sides.
    initiate_handshake_v4(
        &mut node_a.peers.endpoint,
        &node_a.identity.agile_identity,
        node_a.peers.inbound_handshakes.network_id(),
        addr_b,
        &mut node_a.peers.pending_handshakes_v4,
        &mut node_a.peers.handshake_counter,
    )
    .expect("A initiate V4");
    initiate_handshake_v4(
        &mut node_b.peers.endpoint,
        &node_b.identity.agile_identity,
        node_b.peers.inbound_handshakes.network_id(),
        addr_a,
        &mut node_b.peers.pending_handshakes_v4,
        &mut node_b.peers.handshake_counter,
    )
    .expect("B initiate V4");

    let eph_a = node_a.peers.pending_handshakes_v4[&addr_b].ephemeral_pub;
    let eph_b = node_b.peers.pending_handshakes_v4[&addr_a].ephemeral_pub;
    assert_ne!(eph_a, eph_b);

    // Capture the two wire `Init` packets and cross-deliver them.
    let mut init_from_a = None;
    let mut init_from_b = None;
    let rx_deadline = Instant::now() + Duration::from_secs(5);
    while (init_from_a.is_none() || init_from_b.is_none()) && Instant::now() < rx_deadline {
        if let Ok((src, pkt)) = node_b.peers.endpoint.recv_packet()
            && src == addr_a
            && pkt.frame.channel == ChannelTag::P2pHandshake
            && let Some(xcr_p2p::NegotiatedHandshakePacket::V4(
                v4 @ xcr_p2p::HandshakePacketV4::Init { .. },
            )) = xcr_p2p::NegotiatedHandshakePacket::decode(&pkt.frame.payload)
        {
            init_from_a = Some(v4);
        }
        if let Ok((src, pkt)) = node_a.peers.endpoint.recv_packet()
            && src == addr_b
            && pkt.frame.channel == ChannelTag::P2pHandshake
            && let Some(xcr_p2p::NegotiatedHandshakePacket::V4(
                v4 @ xcr_p2p::HandshakePacketV4::Init { .. },
            )) = xcr_p2p::NegotiatedHandshakePacket::decode(&pkt.frame.payload)
        {
            init_from_b = Some(v4);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let init_a = init_from_a.expect("captured V4 Init from A");
    let init_b = init_from_b.expect("captured V4 Init from B");

    let now = Instant::now();
    node_a
        .on_handshake_v4_at(addr_b, init_b, now)
        .expect("A handles B Init");
    node_b
        .on_handshake_v4_at(addr_a, init_a.clone(), now)
        .expect("B handles A Init");

    let a_stayed_initiator = node_a.peers.pending_handshakes_v4.contains_key(&addr_b);
    let b_stayed_initiator = node_b.peers.pending_handshakes_v4.contains_key(&addr_a);
    assert_ne!(
        a_stayed_initiator, b_stayed_initiator,
        "C3: simultaneous V4 open MUST pick strictly one initiator"
    );
    if eph_a < eph_b {
        assert!(a_stayed_initiator);
        assert!(node_b.peers.inbound_handshakes.contains_v4(&addr_a, now));
    } else {
        assert!(b_stayed_initiator);
        assert!(node_a.peers.inbound_handshakes.contains_v4(&addr_b, now));
    }

    // Verify `chosen_suite.is_some()` protection: an initiator that already received Flight 2
    // keeps its pending handshake even against a smaller-ephemeral late `Init`.
    let loser_node = if a_stayed_initiator {
        &mut node_b
    } else {
        &mut node_a
    };
    let peer_sock = if a_stayed_initiator { addr_a } else { addr_b };
    let mut forced_init = init_a;
    if let xcr_p2p::HandshakePacketV4::Init { ref mut init, .. } = forced_init {
        init.ephemeral_pub = [0x01; 32];
    }
    let cookie_loser = loser_node.peers.endpoint.cookie_for(peer_sock);
    if let xcr_p2p::HandshakePacketV4::Init { ref mut cookie, .. } = forced_init {
        *cookie = cookie_loser;
    }
    loser_node.peers.pending_handshakes_v4.insert(
        peer_sock,
        PendingHandshakeV4 {
            state: None,
            chosen_suite: Some(xcr_crypto::SUITE_V4_MLKEM768_HYBRID65),
            ephemeral_pub: [0xff; 32],
            invalid_auth_attempts: 0,
            started: now,
            last_flight_payload: Vec::new(),
            last_sent: now,
            resends: 0,
        },
    );
    loser_node
        .on_handshake_v4_at(peer_sock, forced_init, now)
        .expect("late Init against chosen_suite=Some");
    assert!(
        loser_node
            .peers
            .pending_handshakes_v4
            .contains_key(&peer_sock),
        "C3: pending V4 handshake with chosen_suite=Some must NOT be cancelled by late Init"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// `C2`/`C4`/`C5` Bug #3 Regression #8 (`S4-03`): When Peer B crashes, restarts on the same
/// socket, and completes an in-place re-handshake with Peer A (which still holds `existing.hello`),
/// Peer A preserves `existing.hello` (zero proactive-rekey blackout) AND resets `hello_sent` /
/// `last_hello_sent` so Peer B immediately receives Peer A's `Hello` reply on the first RTT
/// (while rate-limiting duplicate rapid `< 500ms` `Hello` messages).
#[test]
fn c2_c5_restarted_peer_receives_hello_reply_immediately_after_rehandshake() {
    let dir_a = chaos_dir("bug3_hello_a");
    let dir_b = chaos_dir("bug3_hello_b");
    let mut node_a = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir_a.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node A");
    let mut node_b = build_mesh_node_state_with_options(
        chaos_devnet_cfg(dir_b.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node B");

    // Use a direct synchronous loopback `DatagramEndpoint` on B (without background
    // `SO_RCVTIMEO` polling) so this unit test exercises full real UDP loopback + `XQ02` + AEAD
    // `Session::seal`/`open` on a single RTT without Windows `SO_RCVTIMEO` IRP-cancellation drops.
    let sync_ep_b = xcr_p2p::DatagramEndpoint::bind_loopback(0x7270_0001, Duration::from_millis(4))
        .expect("bind loopback endpoint B");
    node_b.peers.actual_bind = sync_ep_b.local_addr();
    node_b.peers.endpoint = sync_ep_b;

    let addr_a = node_a.peers.actual_bind;
    let addr_b = node_b.peers.actual_bind;
    let id_a = node_a.identity.local_address;
    let id_b = node_b.identity.local_address;
    let now = Instant::now();

    // 1. Initial greeted session between A and B.
    let sid1 = Hash32([0x81; 32]);
    assert!(node_a.admit_established_session(
        addr_b,
        EstablishedPeer {
            address: id_b,
            static_x25519: [0x82; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid1, [0x83; 32], [0x84; 32]),
                now,
            ),
            last_heard: now,
            hello: Some((1, 1, xcr_primitives::BUILD_NUMBER)),
            hello_sent: true,
            hello_sent_at: now,
            last_hello_sent: Some(now),
            since: now,
            outbound: true,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));

    // 2. Peer B crashes & restarts fresh (`hello = None`), re-handshaking onto A's same socket
    //    `addr_b` (triggering A's in-place rekey path!).
    let sid2 = Hash32([0x91; 32]);
    let k_i2r = [0x92; 32];
    let k_r2i = [0x93; 32];
    let now2 = Instant::now();
    assert!(node_a.admit_established_session(
        addr_b,
        EstablishedPeer {
            address: id_b,
            static_x25519: [0x82; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid2, k_r2i, k_i2r),
                now2,
            ),
            last_heard: now2,
            hello: None,
            hello_sent: false,
            hello_sent_at: now2,
            last_hello_sent: None,
            since: now2,
            outbound: false,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));
    assert!(node_b.admit_established_session(
        addr_a,
        EstablishedPeer {
            address: id_a,
            static_x25519: [0x85; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid2, k_i2r, k_r2i),
                now2,
            ),
            last_heard: now2,
            hello: None,
            hello_sent: false,
            hello_sent_at: now2,
            last_hello_sent: None,
            since: now2,
            outbound: true,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));

    // Verify A preserved `existing.hello` (zero rekey blackout) AND cleared `hello_sent`/`last_hello_sent`!
    let a_peer_b = &node_a.peers.sessions[&addr_b];
    assert_eq!(a_peer_b.hello, Some((1, 1, xcr_primitives::BUILD_NUMBER)));
    assert!(
        !a_peer_b.hello_sent && a_peer_b.last_hello_sent.is_none(),
        "Bug #3: in-place rekey must reset hello_sent and last_hello_sent so restarted peer gets Hello reply"
    );

    // 3. Restarted Peer B sends its `Hello` to Peer A -> Peer A replies with `Hello` immediately!
    let hello_msg = P2pMessage::Hello {
        chain_id_hash: hello_chain_id_hash(
            node_b.config.cfg.network.chain_id(),
            node_b
                .config
                .operational_pins
                .network_run(node_b.config.cfg.network),
            &node_b.config.cfg.network.genesis_hash(),
        ),
        protocol_version: node_b
            .config
            .rules
            .rules_at(node_b.consensus.active_epoch)
            .version,
        max_known_version: node_b.config.rules.max_known_version(),
        build_number: xcr_primitives::BUILD_NUMBER,
        feature_bits: 0,
    };
    while node_b.peers.endpoint.recv_packet().is_ok() {}
    node_a
        .on_hello(addr_b, hello_msg.clone())
        .expect("A handles restarted B's Hello");
    assert!(
        node_a.peers.sessions[&addr_b].last_hello_sent.is_some(),
        "A must record last_hello_sent after replying"
    );

    // Receive and decrypt A's `Hello` reply at B on the very first RTT!
    let mut received_hello = false;
    let mut seen_events: Vec<String> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !received_hello && Instant::now() < deadline {
        match node_b.peers.endpoint.recv_packet() {
            Ok((src, pkt)) => {
                if src == addr_a && pkt.frame.channel == ChannelTag::P2pEncryptedMesh {
                    let wire_nonce = pkt
                        .frame
                        .payload
                        .get(..8)
                        .and_then(|b| <[u8; 8]>::try_from(b).ok())
                        .map(u64::from_le_bytes);
                    let plain = node_b
                        .peers
                        .sessions
                        .get_mut(&addr_a)
                        .unwrap()
                        .session
                        .open(&pkt.frame.payload, Instant::now())
                        .expect("B decrypts A's Hello reply");
                    let decoded = P2pMessage::decode(&plain);
                    if matches!(decoded, Some(P2pMessage::Hello { .. })) {
                        received_hello = true;
                    } else {
                        seen_events.push(format!(
                            "pkt_num={},nonce={:?},tag={:?},len={}",
                            pkt.packet_number,
                            wire_nonce,
                            plain.first().copied(),
                            plain.len()
                        ));
                    }
                } else {
                    seen_events.push(format!("other({src},{:?})", pkt.frame.channel));
                }
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
    assert!(
        received_hello,
        "Bug #3: restarted Peer B MUST receive Peer A's Hello reply immediately on first RTT \
         (a_sent={}, b_rx_nonce={}, b_stats={:?}, events={:?})",
        node_a.peers.sessions[&addr_b].session.packets_since_rekey(),
        node_b.peers.sessions[&addr_a].session.highest_rx_nonce(),
        node_b.peers.endpoint.receive_queue_stats(),
        seen_events,
    );

    // 4. Anti-amplification: a duplicate immediate `Hello` (`< 500ms`) MUST NOT trigger another reply!
    let sent_before = node_a.peers.sessions[&addr_b].last_hello_sent;
    let pkts_before = node_a.peers.sessions[&addr_b].session.packets_since_rekey();
    node_a
        .on_hello(addr_b, hello_msg)
        .expect("A handles rapid duplicate Hello");
    assert_eq!(
        node_a.peers.sessions[&addr_b].last_hello_sent, sent_before,
        "Bug #3: duplicate Hello within 500ms must be rate-limited"
    );
    assert_eq!(
        node_a.peers.sessions[&addr_b].session.packets_since_rekey(),
        pkts_before,
        "Bug #3: duplicate Hello within 500ms must not transmit an extra encrypted Hello"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}
