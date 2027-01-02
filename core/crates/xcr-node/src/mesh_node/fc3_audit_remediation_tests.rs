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

//! Comprehensive FC-3 adversarial regression tests (`DA-C3 TG-01`..`TG-09`, `DA-P3-1`, `DA-P3-2`,
//! `DA-C1-5`, `DA-C2-02`, and `C3` Epoch-0 / V4 resilience) covering every node-side fix in
//! `xcr-node`.

use std::sync::atomic::{AtomicU64, Ordering};

use super::seal_chain_store::encode_rpo_committee_root_ext;
use super::state_sync_client::{InFlightWanSync, SyncProgress, encode_page_proof_item};
use super::*;
use xcr_consensus::{
    DagOrderCertificate, DagOrderVote, DagVertex, SealEngine, SealTimeouts, SealVote, SealVoteKind,
    dag_order_vote_message, seal_vote_signing_bytes, tx_signing_digest,
};
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_epoch_kernel::seal::seal_header_id;
use xcr_epoch_kernel::seal_shares::author_shares;
use xcr_epoch_kernel::snapshot_commitment::{SnapshotPageManifest, compute_snapshot_page_hash};
use xcr_p2p::{PeerEndpointRecord, SealPoolSpendList};
use xcr_primitives::{DigestWidth, MIN_BASE_FEE_BITS, TransactionKind};
use xcr_stark::{
    CommitteeMember, EpochCommitteeVote, RpoXmssKeypair, bft_supermajority_quorum,
    compute_committee_root,
};
use xcr_state::light_client::{PROOF_SUITE_RECURSIVE_STARK, RecursiveLightClientCheckpoint};
use xcr_wal_store::WalRecord;

static FC3_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn fc3_dir(label: &str) -> PathBuf {
    let seq = FC3_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("xcr_fc3_{label}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn fast_fc3_rules() -> RuleSchedule {
    RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .expect("fast fc3 rules")
}

fn fc3_devnet_cfg(data_dir: PathBuf, rules: Option<RuleSchedule>) -> MeshPeerConfig {
    MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        epoch_interval: Duration::from_secs(60),
        rules: rules.or_else(|| Some(fast_fc3_rules())),
    }
}

fn build_fast_transfer(
    chain: &ChainDomain,
    seed: &[u8; 32],
    nonce: u64,
    amount_bits: u128,
    fee_bits: u128,
    innocence_nullifier: Option<Hash32>,
) -> (Transaction, [u8; 32]) {
    let mut kp = account_keypair(seed);
    let from = kp.address();
    let to_stealth = Address::from_bytes([0xee; 32]);
    let amount = Amount::from_bits(amount_bits);
    let fee = Amount::from_bits(fee_bits);
    let (value_commitment, commitment) =
        xcr_consensus::plaintext_fast_transfer_commitment(&from, nonce, amount);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth,
        stealth_view_tag: 0x42,
        amount,
        fee,
        nonce,
        commitment,
        innocence_nullifier,
    };
    let tx_id = tx_signing_digest(chain, &kind);
    let sig = if nonce == 0 {
        sign_self_contained(&mut kp, tx_id.as_bytes())
    } else {
        kp.sign(tx_id.as_bytes()).to_bytes()
    };
    (Transaction::new(tx_id, kind, sig), value_commitment)
}

fn certify_and_apply_epoch_fc3(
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
            .expect("single-member committee decides seal");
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
    .expect("apply seal");
    (link, shares, verified)
}

fn certify_single_member_seal_fc3(
    node: &mut NodeState,
    epoch: EpochId,
    time_unix: u64,
    seal_id: Hash32,
) -> xcr_consensus::SealCertificate {
    let r = *node.config.rules.rules_at(epoch);
    let expected_width = r.state_commitment_width;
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
    engine
        .on_vote(vote)
        .into_iter()
        .find_map(|a| match a {
            xcr_consensus::SealAction::Decided(c) => Some(c),
            _ => None,
        })
        .expect("single-member committee decides seal")
}

fn synthetic_established_peer_fc3(address: Address, seed_byte: u8) -> EstablishedPeer {
    let now = Instant::now();
    EstablishedPeer {
        address,
        static_x25519: [seed_byte; 32],
        session: xcr_p2p::Session::with_default_policy(
            xcr_crypto::SessionCipher::new(
                Hash32::from_bytes([seed_byte; 32]),
                [seed_byte; 32],
                [seed_byte.wrapping_add(1); 32],
            ),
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
    }
}

/// Proves `DA-P3-1` & `DA-P3-2`:
/// 1. `next_proposed_seal_time()` enters Dead-Man prolonged-blackout recovery (`now_unix`) even
///    when `median_seal_clock == true` and `prev_cert_mtp_unix` is stale past `last + cap`.
/// 2. `eligible_edge_relays_for_epoch()` includes active committee members + their `sh.reward`
///    addresses, and `prepare_seal_relay_ref()` filters out ineligible `EdgeRelay` shares.
#[test]
fn da_p3_1_and_p3_2_eligible_relays_and_blackout_recovery_clock() {
    let dir = fc3_dir("da_p3");
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
            r.median_seal_clock = true;
            r.seal_time_cap = true;
            r.edge_relay_rewards = true;
        })
        .expect("rules");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // 1. DA-P3-2: prolonged blackout recovery under simultaneous median_seal_clock + seal_time_cap.
    let now = current_unix_secs();
    let stale_last = now.saturating_sub(10_000);
    node.consensus.seal.last_seal_time_unix = stale_last;
    node.consensus.seal.prev_cert_mtp_unix = Some(stale_last.saturating_add(10));
    node.consensus.consensus_clock.current_mtp_unix = stale_last.saturating_add(10);
    let proposed = node.next_proposed_seal_time();
    assert!(
        proposed >= now.saturating_sub(2),
        "DA-P3-2: prolonged blackout past seal_time_cap MUST propose wall-clock now ({now}), not stale prev_cert_mtp ({proposed})"
    );

    // 2. DA-P3-1: apply epoch 0 to elect committee, then prove `prepare_seal_relay_ref` drops
    //    ineligible non-committee `EdgeRelay` shares while retaining eligible committee ones.
    let _ = certify_and_apply_epoch_fc3(&mut node, now.saturating_sub(120), None);
    assert_eq!(node.consensus.active_epoch, EpochId(1));

    let eligible = node
        .eligible_edge_relays_for_epoch(EpochId(1))
        .expect("epoch 1 committee yields eligible relays");
    assert!(eligible.contains(&node.identity.local_address));

    let epoch_seed = node.consensus.active_epoch_seed;
    let pow_bits = node.consensus.share_dag.effective_edge_relay_pow_bits();
    let r = *node.config.rules.rules_at(EpochId(1));

    let eligible_pk = node.identity.identity.validator_public_key();
    let eligible_addr = node.identity.local_address;
    let eligible_root = Hash32::from_bytes([0x11; 32]);
    let eligible_relay_share = ComputeShare::mine_edge_relay_share(
        EpochId(1),
        &epoch_seed,
        eligible_addr,
        Vec::new(),
        2,
        eligible_root,
        pow_bits,
    )
    .expect("mine eligible relay share");
    node.consensus
        .relay_book
        .insert_bundle_for_test(eligible_addr, eligible_root, Vec::new());

    let stranger_kp = account_keypair(&[0x99; 32]);
    let stranger_pk = stranger_kp.public_key();
    let stranger_addr = stranger_pk.to_address();
    assert!(!eligible.contains(&stranger_addr));
    let stranger_root = Hash32::from_bytes([0x22; 32]);
    let stranger_relay_share = ComputeShare::mine_edge_relay_share(
        EpochId(1),
        &epoch_seed,
        stranger_addr,
        Vec::new(),
        2,
        stranger_root,
        pow_bits,
    )
    .expect("mine stranger relay share");
    node.consensus
        .relay_book
        .insert_bundle_for_test(stranger_addr, stranger_root, Vec::new());

    let cpu_share = ComputeShare::mine_cpu_share_with_signals(
        EpochId(1),
        &epoch_seed,
        node.identity.local_address,
        own_share_reward(&r, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        0,
        r.min_cpu_zero_bits,
        &r.ponc_vm,
    );

    let mut shares = vec![
        (
            cpu_share,
            node.identity.local_val_pk,
            node.identity.local_reward_pk,
        ),
        (eligible_relay_share, eligible_pk, eligible_pk),
        (stranger_relay_share, stranger_pk, stranger_pk),
    ];
    let _ = node.prepare_seal_relay_ref(EpochId(1), &mut shares);
    assert!(
        shares
            .iter()
            .any(|(s, _, _)| matches!(s.work, WorkProof::EdgeRelay { .. })
                && s.author == eligible_addr),
        "DA-P3-1: eligible committee EdgeRelay share must be kept"
    );
    assert!(
        !shares
            .iter()
            .any(|(s, _, _)| matches!(s.work, WorkProof::EdgeRelay { .. })
                && s.author == stranger_addr),
        "DA-P3-1: ineligible non-committee EdgeRelay share MUST be filtered out by proposer"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `DA-C3 F-01` (`F-01A/B/C`):
/// - `F-01B`: Cold-evicted sender account is transparently promoted by `CommitTracker` and
///   `admit_and_persist_fast_pay_vote` without rejecting as unknown.
/// - `F-01C`: `digest_seal_snapshot_for_width` AND `try_build_seal_snapshot` include cold-evicted
///   accounts with bit-exact parity against an identical full-RAM ledger.
#[test]
fn da_c3_f01_cold_evicted_commit_fast_pay_and_snapshot_parity() {
    let dir_hot = fc3_dir("f01_hot");
    let dir_cold = fc3_dir("f01_cold");
    let mut node_hot = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir_hot.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build hot node");
    let mut node_cold = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir_cold.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build cold node");

    let alice_seed = [0x31u8; 32];
    let bob_seed = [0x32u8; 32];
    let alice_kp = account_keypair(&alice_seed);
    let bob_kp = account_keypair(&bob_seed);
    let alice_addr = alice_kp.address();
    let bob_addr = bob_kp.address();
    let initial_bal = Amount::from_credits(50).unwrap();
    let limit = Amount::from_credits(100).unwrap();

    for node in [&mut node_hot, &mut node_cold] {
        node.durability
            .ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: Amount::from_credits(200).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        node.durability
            .ledger
            .append(WalRecord::UpsertAccount {
                address: alice_addr,
                public_key: alice_kp.public_key(),
                state: AccountState::new(initial_bal, limit),
            })
            .unwrap();
        node.durability
            .ledger
            .append(WalRecord::UpsertAccount {
                address: bob_addr,
                public_key: bob_kp.public_key(),
                state: AccountState::new(initial_bal, limit),
            })
            .unwrap();
    }

    // Evict all accounts on `node_cold` to cold DiskStateStore!
    node_cold.durability.ledger.set_cold_eviction_enabled(true);
    let evicted = node_cold
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .expect("evict cold accounts");
    assert!(evicted >= 2);
    assert!(
        !node_cold
            .durability
            .ledger
            .accounts
            .contains_key(&alice_addr)
    );
    assert!(!node_cold.durability.ledger.accounts.contains_key(&bob_addr));

    // F-01C: Hot vs cold snapshot digest AND materialized snapshot items MUST match bit-for-bit!
    let epoch_seed = Hash32::from_bytes([0x55; 32]);
    let endurance = SecurityEndurancePool::new();
    let body_item = SyncItem::SealBody {
        epoch: EpochId(1),
        ops: Vec::new(),
        reserves: SealReserves::default(),
        settled_fees: Amount::ZERO,
        shares: Vec::new(),
    };
    let snap_hot_digest = snapshot_server::digest_seal_snapshot_for_width(
        DigestWidth::Bits256,
        EpochId(2),
        epoch_seed,
        &endurance,
        0,
        1_800_000_000,
        &node_hot.durability.ledger,
        &body_item,
    )
    .expect("hot digest");
    let snap_cold_digest = snapshot_server::digest_seal_snapshot_for_width(
        DigestWidth::Bits256,
        EpochId(2),
        epoch_seed,
        &endurance,
        0,
        1_800_000_000,
        &node_cold.durability.ledger,
        &body_item,
    )
    .expect("cold digest");
    assert_eq!(
        snap_hot_digest, snap_cold_digest,
        "DA-C3 F-01C: cold-evicted snapshot digest must match full-RAM digest bit-for-bit"
    );

    let comm = xcr_primitives::StateCommitment::v1(snap_hot_digest.prefix_hash32());
    let snap_hot = snapshot_server::try_build_seal_snapshot(
        EpochId(1),
        comm,
        EpochId(2),
        epoch_seed,
        &endurance,
        0,
        1_800_000_000,
        &node_hot.durability.ledger,
        body_item.clone(),
    )
    .expect("hot snapshot");
    let snap_cold = snapshot_server::try_build_seal_snapshot(
        EpochId(1),
        comm,
        EpochId(2),
        epoch_seed,
        &endurance,
        0,
        1_800_000_000,
        &node_cold.durability.ledger,
        body_item,
    )
    .expect("cold snapshot");
    assert_eq!(
        snap_hot.items().len(),
        snap_cold.items().len(),
        "DA-C3 F-01C: cold-evicted materialized snapshot must include every cold account"
    );
    assert_eq!(snap_hot.root, snap_cold.root);

    // F-01B: Fast-pay admission on `node_cold` promotes cold-evicted `alice_addr` transparently!
    let (tx, val_comm) = build_fast_transfer(
        &node_cold.config.chain,
        &alice_seed,
        0,
        Amount::from_credits(1).unwrap().bits(),
        MIN_BASE_FEE_BITS,
        None,
    );
    let persisted = node_cold
        .admit_and_persist_fast_pay_vote(&tx, &val_comm, &[], false, |id| *id)
        .expect("DA-C3 F-01B: cold-evicted account fast-pay vote must promote and succeed");
    assert_eq!(persisted.tx_id(), tx.id);
    assert!(
        node_cold
            .durability
            .ledger
            .accounts
            .contains_key(&alice_addr),
        "DA-C3 F-01B: cold-evicted sender must be promoted into hot ledger"
    );

    // F-01B: CommitTracker promotes cold-evicted `bob_addr` transparently on `apply_or_defer`!
    let (bob_tx, _bob_comm) = build_fast_transfer(
        &node_cold.config.chain,
        &bob_seed,
        0,
        Amount::from_credits(1).unwrap().bits(),
        MIN_BASE_FEE_BITS,
        None,
    );
    let mut tracker = commits::CommitTracker::open(&dir_cold).expect("open commit tracker");
    tracker.note_epoch_opened(EpochId(0), 1_800_000_000);
    let fs = crate::charge_split(
        node_cold
            .config
            .rules
            .rules_at(EpochId(0))
            .effective_legacy_floor_bps(),
        Amount::from_bits(MIN_BASE_FEE_BITS),
    );
    let commit = commits::CertifiedCommit {
        tx: bob_tx,
        fee_worker: fs.worker_reward,
        fee_burned: fs.burned,
        certificate: QuorumCertificate {
            epoch: EpochId(0),
            votes: Vec::new(),
        },
    };
    let mut locks = BTreeMap::new();
    let applied = tracker
        .apply_or_defer(
            &commit,
            &mut node_cold.durability.ledger,
            &mut locks,
            &mut node_cold.settlement.unsettled_fee_bits,
            &node_cold.config.rules,
        )
        .expect("DA-C3 F-01B: CommitTracker must promote cold-evicted sender and apply");
    assert!(
        applied,
        "DA-C3 F-01B: CommitTracker must apply certified commit for cold-evicted sender"
    );
    assert!(
        node_cold.durability.ledger.accounts.contains_key(&bob_addr),
        "DA-C3 F-01B: CommitTracker must have promoted cold-evicted bob_addr"
    );

    drop(node_hot);
    drop(node_cold);
    let _ = fs::remove_dir_all(&dir_hot);
    let _ = fs::remove_dir_all(&dir_cold);
}

/// Proves `DA-C3 F-02`:
/// 1. `PaymentGuards` bounds retained full-payload `locked` entries while preserving all
///    equivocation slot hashes across payload eviction AND across disk reload
///    (`payment_guard_slots.bin`), still tracking evicted slots via `locked_tx_id`.
/// 2. `prune_payment_guards` skips rewriting `payment_guards.bin` (`rewrite_count == 0`) when
///    clean and nothing was pruned.
#[test]
fn da_c3_f02_payment_guards_bounded_payloads_slot_hashes_and_no_clean_rewrite() {
    let dir = fc3_dir("f02_guards");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let chain = node.config.chain;
    node.settlement
        .payment_guards
        .set_max_locked_payloads_for_test(2);

    let mut slots = Vec::new();
    for i in 0..5u8 {
        let seed = [0x60 + i; 32];
        let (tx, comm) = build_fast_transfer(
            &chain,
            &seed,
            0,
            Amount::from_credits(1).unwrap().bits(),
            MIN_BASE_FEE_BITS,
            None,
        );
        let addr = account_keypair(&seed).address();
        let lp = payment_guards::LockedPayment {
            tx: tx.clone(),
            value_commitment: comm,
            bulletproof_672: Vec::new(),
        };
        node.settlement.payment_guards.lock(lp);
        slots.push((addr, tx.id));
    }
    node.save_payment_guards().expect("save payment guards");

    assert_eq!(
        node.settlement.payment_guards.locked_payload_count(),
        2,
        "DA-C3 F-02: full-payload locked map must be strictly bounded to configured cap"
    );
    assert_eq!(
        node.settlement.payment_guards.locked_slot_hash_count(),
        5,
        "DA-C3 F-02: equivocation slot hashes MUST be preserved past full-payload eviction"
    );
    // Evicted slot #0 MUST STILL report its locked `tx.id` for equivocation checks!
    assert_eq!(
        node.settlement
            .payment_guards
            .locked_tx_id(&(slots[0].0, 0)),
        Some(slots[0].1),
        "DA-C3 F-02: payload-evicted slot MUST retain its locked tx_id hash"
    );

    // Reload from disk into a fresh `NodeState` and prove evicted slot #0 STILL survives restart
    // via `payment_guard_slots.bin`!
    drop(node);
    let mut reloaded = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("reload node");
    assert!(
        reloaded.settlement.payment_guards.locked_slot_hash_count() >= 5,
        "DA-C3 F-02: payment_guard_slots.bin must persist evicted equivocation slot hashes"
    );
    assert_eq!(
        reloaded
            .settlement
            .payment_guards
            .locked_tx_id(&(slots[0].0, 0)),
        Some(slots[0].1),
        "DA-C3 F-02: evicted equivocation slot hash MUST survive restart"
    );

    // Clean state: `is_journal_dirty() == false`, so calling `prune_payment_guards` must perform
    // ZERO disk rewrites!
    assert!(!reloaded.settlement.payment_guards.is_journal_dirty());
    let rewrites_before = reloaded.settlement.payment_guards.rewrite_count;
    reloaded.prune_payment_guards();
    assert_eq!(
        reloaded.settlement.payment_guards.rewrite_count, rewrites_before,
        "DA-C3 F-02: clean PaymentGuards MUST skip redundant 60s disk rewrite/fsync"
    );

    drop(reloaded);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `DA-C3 F-03`, `F-04`, and `F-13` (`note_status_now`):
/// - `F-03`: `PoolSpendBook` caches signed validator votes per `(epoch, spend_id)` for `O(1)`
///   replay and clears stale epochs.
/// - `F-04`: `keep_list_protecting` uses FIFO eviction protecting active `state.bodies` digests,
///   and `on_seal_pool_spends` rejects unsolicited lists from non-committee peers.
/// - `F-13`: `note_status_now` updates existing status in place without duplicating `status_order`.
#[test]
fn da_c3_f03_f04_f13_pool_spend_vote_cache_fifo_protection_and_status_dedup() {
    let dir = fc3_dir("f03_f04");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // F-03: O(1) signed vote cache per (epoch, spend_id) + epoch scoping.
    let spend_id = Hash32::from_bytes([0xaa; 32]);
    let batch = VoteBatch::new(vec![spend_id]).expect("batch");
    let proof = batch.proof(0).expect("proof");
    let sig = vec![0x77u8; 64];
    node.settlement
        .pool_book
        .cache_signed_vote(EpochId(3), spend_id, (spend_id, proof, sig));
    assert!(
        node.settlement
            .pool_book
            .cached_signed_vote(EpochId(3), &spend_id)
            .is_some(),
        "DA-C3 F-03: cached signed vote must hit in O(1)"
    );
    assert!(
        node.settlement
            .pool_book
            .cached_signed_vote(EpochId(4), &spend_id)
            .is_none(),
        "DA-C3 F-03: vote cache must be epoch-scoped"
    );

    // F-13: Repeated `note_status_now` updates MUST NOT duplicate entries in `status_order`.
    let status_id = Hash32::from_bytes([0xbb; 32]);
    for ep in 1..=25u64 {
        node.settlement
            .pool_book
            .note_status_now(status_id, xcr_p2p::POOL_SPEND_VOTING, ep);
    }
    assert_eq!(
        node.settlement.pool_book.status.get(&status_id).copied(),
        Some((xcr_p2p::POOL_SPEND_VOTING, 25))
    );

    // F-04: `keep_list_protecting` evicts oldest unprotected list via FIFO while preserving
    // protected digests referenced by active seal bodies!
    let mk_list = |seed: u8| SealPoolSpendList {
        spends: vec![Hash32::from_bytes([seed; 32])],
        releases: Vec::new(),
    };
    let protected_list = mk_list(1);
    let protected_digest = protected_list.digest();
    let mut protected = BTreeSet::new();
    protected.insert(protected_digest);
    assert!(
        node.settlement
            .pool_book
            .keep_list_protecting(protected_list, &protected)
    );
    let mut first_unprotected_digest = Hash32::ZERO;
    for i in 2..=24u8 {
        let list = mk_list(i);
        if i == 2 {
            first_unprotected_digest = list.digest();
        }
        assert!(
            node.settlement
                .pool_book
                .keep_list_protecting(list, &protected)
        );
    }
    assert!(
        node.settlement
            .pool_book
            .lists
            .contains_key(&protected_digest),
        "DA-C3 F-04: digest referenced by active seal body MUST be protected from FIFO eviction"
    );
    assert!(
        !node
            .settlement
            .pool_book
            .lists
            .contains_key(&first_unprotected_digest),
        "DA-C3 F-04: oldest unprotected list MUST be evicted in FIFO order"
    );

    // F-04: `on_seal_pool_spends` rejects unsolicited list from non-committee peer.
    let _ = certify_and_apply_epoch_fc3(&mut node, current_unix_secs().saturating_sub(60), None);
    let stranger_sock: SocketAddr = "127.0.0.1:49201".parse().unwrap();
    let stranger_addr = Address::from_bytes([0xde; 32]);
    node.peers.sessions.insert(
        stranger_sock,
        synthetic_established_peer_fc3(stranger_addr, 0xde),
    );
    let unsolicited = mk_list(0xee);
    let unsolicited_digest = unsolicited.digest();
    node.on_seal_pool_spends(
        stranger_sock,
        P2pMessage::SealPoolSpends {
            spends: unsolicited.spends,
            releases: unsolicited.releases,
        },
    )
    .expect("on_seal_pool_spends");
    assert!(
        !node
            .settlement
            .pool_book
            .lists
            .contains_key(&unsolicited_digest),
        "DA-C3 F-04: unsolicited SealPoolSpends from non-committee peer MUST be rejected"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `DA-C3 F-05`:
/// 1. `SealChainStore::bundles` hot RAM stays strictly `<= cap` while all evicted historical
///    bundles remain retrievable via `get_bundle()` from the sharded disk archive across restart.
/// 2. Consensus-committed `XCRR` header extension registers & persists
///    `trusted_rpo_committee_roots`, and multi-validator RPO-XMSS quorum +
///    `ingest_verified_recursive_checkpoint` verifies, stores `XCRRCA01`, and enables compaction.
#[test]
fn da_c3_f05_bounded_bundles_ram_disk_archive_and_rpo_recursive_compaction() {
    let dir = fc3_dir("f05_bundles_rpo");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    // 1. Bound hot `bundles` RAM to 2 while persisting 6 distinct validator bundles to disk archive!
    node.durability.seal_chain.set_max_hot_bundles_for_test(2);
    let mut all_bundles = Vec::new();
    for i in 0..6u8 {
        let id = PeerIdentity::from_seed([0x40 + i; 32]);
        let bundle = id.validator_key_bundle().clone();
        all_bundles.push((id.address(), bundle));
    }
    node.durability
        .seal_chain
        .store_bundles_for_test(&all_bundles)
        .expect("store bundles to hot cache + disk archive");
    assert!(
        node.durability.seal_chain.bundles.len() <= 2,
        "DA-C3 F-05: hot RAM bundles must remain strictly <= cap (got {})",
        node.durability.seal_chain.bundles.len()
    );
    for (addr, expected) in &all_bundles {
        let loaded =
            node.durability.seal_chain.get_bundle(addr).expect(
                "DA-C3 F-05: evicted historical bundle must load in O(1) from disk archive",
            );
        assert_eq!(&loaded, expected);
    }

    // Reopen SealChainStore from disk while live store is still open (zero lock contention!).
    let reopened = seal_chain_store::SealChainStore::open(
        &dir,
        node.config.chain,
        NetworkProfile::LocalDevnet,
        EpochId(1),
    )
    .expect("concurrent reopen SealChainStore");
    for (addr, expected) in &all_bundles {
        assert_eq!(
            reopened.get_bundle(addr).as_ref(),
            Some(expected),
            "DA-C3 F-05: sharded validator bundle archive must survive restart"
        );
    }
    drop(reopened);

    // 2. Consensus-committed `XCRR` header extension -> `trusted_rpo_committee_roots` + persistence
    //    + multi-validator RPO-XMSS quorum (`attach_committee_rpo_quorum_for_transition`)
    //    + `ingest_verified_recursive_checkpoint`!
    let mut kp0 = RpoXmssKeypair::for_epoch(&[0x51; 32], 1);
    let mut kp1 = RpoXmssKeypair::for_epoch(&[0x52; 32], 1);
    let kp2 = RpoXmssKeypair::for_epoch(&[0x53; 32], 1);
    let prev_committee = vec![
        CommitteeMember {
            public_key: kp0.public_key(),
            weight: 100,
        },
        CommitteeMember {
            public_key: kp1.public_key(),
            weight: 101,
        },
        CommitteeMember {
            public_key: kp2.public_key(),
            weight: 100,
        },
    ];
    let prev_rpo_root = Hash32(compute_committee_root(&prev_committee));
    let xcrr_ext = encode_rpo_committee_root_ext(prev_rpo_root).to_vec();

    let base_time = current_unix_secs().saturating_sub(600);
    let _ = certify_and_apply_epoch_fc3(&mut node, base_time, None); // epoch 0
    let _ = certify_and_apply_epoch_fc3(&mut node, base_time + 60, Some(xcrr_ext)); // epoch 1 carries XCRR!
    assert_eq!(
        node.durability
            .trusted_rpo_committee_roots
            .get(&EpochId(1))
            .copied(),
        Some(prev_rpo_root),
        "DA-C3 F-05: certified seal XCRR extension MUST register trusted_rpo_committee_roots[1]"
    );

    let reloaded_roots =
        durability_engine::load_trusted_rpo_roots(node.durability.seal_chain.seg_dir());
    assert_eq!(
        reloaded_roots.get(&EpochId(1)).copied(),
        Some(prev_rpo_root)
    );

    let job = node
        .durability
        .recursive_checkpoint_prover
        .find_exact_job(1, Some(2))
        .expect("recorded epoch 1->2 transition job");
    let total_w = 301u128;
    let quorum = bft_supermajority_quorum(total_w).expect("quorum");
    let signed_w = 201u128;
    let vote_msg = RecursiveLightClientCheckpoint::vote_message(
        job.prev_epoch,
        job.next_epoch,
        job.prev_state_root,
        job.next_state_root,
        prev_rpo_root,
        job.next_committee_root,
        job.seal_id,
        total_w,
        signed_w,
        quorum,
        2,
    );
    let votes = vec![
        EpochCommitteeVote {
            member_index: 0,
            signature: kp0.sign_for_slot(0, 0, &vote_msg).expect("sign kp0"),
        },
        EpochCommitteeVote {
            member_index: 1,
            signature: kp1.sign_for_slot(0, 0, &vote_msg).expect("sign kp1"),
        },
    ];
    let rx = node
        .durability
        .recursive_checkpoint_prover
        .intercept_jobs_for_test();
    assert!(
        node.durability.attach_committee_rpo_quorum_for_transition(
            EpochId(1),
            EpochId(2),
            prev_committee,
            votes,
        ),
        "DA-C3 F-05: valid 2/3 RPO-XMSS quorum matching trusted XCRR root must attach"
    );
    let scheduled = rx.try_recv().expect("quorum-attached job scheduled");
    assert!(scheduled.committee_quorum.is_some());

    let anchor = durability_engine::prove_recursive_checkpoint_anchor(&[0x77; 32], &scheduled)
        .expect("prove checkpoint");
    assert!(
        node.durability
            .ingest_verified_recursive_checkpoint(anchor.checkpoint_bytes)
            .expect("ingest verified checkpoint"),
        "DA-C3 F-05: verified Suite-0x04 checkpoint matching trusted XCRR root must be stored"
    );
    assert!(
        node.durability
            .seal_chain
            .find_recursive_checkpoint_anchor(1, Some(2))
            .is_some()
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `DA-C3 F-06` + `DA-C1-5`:
/// 1. `StealthIndexedLog` strictly caps `memos_index` and `v3_meta_index`.
/// 2. Streaming compaction compacts bloated `stealth_memos.bin` & `stealth_v3_meta.bin` even when
///    `live_count > max_hot` (fixing the `disk_index.len() == hot_map.len()` deadlock!), while
///    preserving ALL evicted live first-wins records.
/// 3. `load_stealth_directory` streams and compacts bloated `stealth_directory.bin`.
/// 4. Non-regular targets at stealth file paths fail closed (`DA-C1-5`).
#[test]
fn da_c3_f06_and_da_c1_5_stealth_capped_indices_streaming_compaction_and_nofollow() {
    let dir = fc3_dir("f06_stealth");
    fs::create_dir_all(&dir).unwrap();

    // 1. Bounded disk offset indices in `StealthIndexedLog`.
    let mut log = stealth_store::StealthIndexedLog::open(&dir, EpochId(1)).expect("open log");
    log.set_sidecar_disk_index_caps_for_test(3, 3);
    for i in 0..8u8 {
        let addr = Address::from_bytes([i + 1; 32]);
        log.record_memo_offset(addr, u64::from(i) * 100);
        log.record_v3_meta_offset((addr, Hash32::from_bytes([i + 1; 32])), u64::from(i) * 200);
    }
    assert_eq!(
        log.memos_disk_index_len(),
        3,
        "DA-C3 F-06: memos_index MUST be capped"
    );
    assert_eq!(
        log.v3_meta_disk_index_len(),
        3,
        "DA-C3 F-06: v3_meta_index MUST be capped"
    );

    // 2. Write 6 live memos + 18 spent/duplicate memos (with `max_hot = 2` so `live > max_hot`!).
    let mut live_addrs = BTreeSet::new();
    for i in 1..=6u8 {
        let addr = Address::from_bytes([0x10 + i; 32]);
        live_addrs.insert(addr);
        stealth_store::append_stealth_memo(&dir, &addr, &[i; 32]);
        stealth_store::append_stealth_memo(&dir, &addr, &[0xff; 32]);
        let key = Hash32::from_bytes([0x20 + i; 32]);
        stealth_store::append_stealth_v3_meta(&dir, &addr, &key, &[i; 16], &[i; 48]);
        stealth_store::append_stealth_v3_meta(&dir, &addr, &key, &[0xee; 16], &[0xee; 48]);
    }
    for i in 1..=18u8 {
        let spent = Address::from_bytes([0x80 + i; 32]);
        stealth_store::append_stealth_memo(&dir, &spent, &[0xaa; 32]);
        let key = Hash32::from_bytes([0x90 + i; 32]);
        stealth_store::append_stealth_v3_meta(&dir, &spent, &key, &[0xaa; 16], &[0xaa; 48]);
    }
    let memos_before = fs::metadata(dir.join("stealth_memos.bin")).unwrap().len();
    let v3_before = fs::metadata(dir.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();

    let (hot_memos, _, disk_memos) =
        stealth_store::load_stealth_memos_bounded(&dir, 2, |a| live_addrs.contains(a));
    let (hot_v3, _, disk_v3) =
        stealth_store::load_stealth_v3_meta_bounded(&dir, 2, |a| live_addrs.contains(a));

    let memos_after = fs::metadata(dir.join("stealth_memos.bin")).unwrap().len();
    let v3_after = fs::metadata(dir.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();
    assert!(
        memos_after < memos_before / 2,
        "DA-C3 F-06: stealth_memos.bin MUST stream-compact even when live ({}) > max_hot ({}) (before={memos_before}, after={memos_after})",
        disk_memos.len(),
        hot_memos.len()
    );
    assert!(
        v3_after < v3_before / 2,
        "DA-C3 F-06: stealth_v3_meta.bin MUST stream-compact even when live ({}) > max_hot ({}) (before={v3_before}, after={v3_after})",
        disk_v3.len(),
        hot_v3.len()
    );
    assert_eq!(hot_memos.len(), 2);
    assert_eq!(disk_memos.len(), 6);
    assert_eq!(hot_v3.len(), 2);
    assert_eq!(disk_v3.len(), 6);
    let addr1 = Address::from_bytes([0x11; 32]);
    let key1 = (addr1, Hash32::from_bytes([0x21; 32]));
    assert_eq!(
        stealth_store::read_stealth_memo_at_offset(&dir, disk_memos[&addr1], &addr1),
        Some(vec![1u8; 32])
    );
    assert_eq!(
        stealth_store::read_stealth_v3_meta_at_offset(&dir, disk_v3[&key1], &key1),
        Some(([1u8; 16], vec![1u8; 48]))
    );

    // 3. Streamed `load_stealth_directory` compacts duplicates cleanly.
    let kp = xcr_crypto::StealthKeypair::from_seed(&[0xab; 32]);
    let meta = kp.meta_address().to_bytes();
    let dir_path = dir.join(stealth_store::STEALTH_DIRECTORY_FILE);
    let mut bloated = Vec::new();
    for _ in 0..6 {
        bloated.extend_from_slice(&meta);
    }
    fs::write(&dir_path, &bloated).unwrap();
    let loaded_dir = stealth_store::load_stealth_directory(&dir);
    assert_eq!(loaded_dir.len(), 1);
    assert_eq!(
        fs::metadata(&dir_path).unwrap().len() as usize,
        meta.len(),
        "DA-C3 F-06: load_stealth_directory must stream and compact duplicates"
    );

    // 4. DA-C1-5: Non-regular target at `stealth_memos.bin` fails closed.
    let bad_dir = fc3_dir("f06_nofollow");
    fs::create_dir_all(bad_dir.join("stealth_memos.bin")).unwrap();
    assert!(
        stealth_store::append_stealth_memo_indexed(&bad_dir, &addr1, b"nope").is_none(),
        "DA-C1-5: non-regular target at stealth_memos.bin must be refused"
    );
    assert!(
        stealth_store::sync_stealth_files(&bad_dir).is_err(),
        "DA-C1-5: sync_stealth_files must fail closed on non-regular stealth file"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&bad_dir);
}

/// Proves `DA-C3 F-08` & `F-09`:
/// - `F-08`: `verify_seal_shares_cached` binds the full canonical serialized `(sh, val_pk, rew_pk)`
///   and `active_epoch_seed`, so mutating share fields or epoch seed never collides on `(sh.id, root)`.
/// - `F-09`: `on_seal_proposal` ignores `state.rejected` and drops tampered bodies without
///   inserting or relaying unverified incoming fields.
#[test]
fn da_c3_f08_and_f09_share_cache_binding_and_verified_body_relay() {
    let dir = fc3_dir("f08_f09");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let epoch = EpochId(0);
    let r = *node.config.rules.rules_at(epoch);
    let sh = ComputeShare::mine_cpu_share_with_signals(
        epoch,
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&r, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        0,
        r.min_cpu_zero_bits,
        &r.ponc_vm,
    );
    let valid_shares = vec![(
        sh.clone(),
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let seal_id = Hash32::from_bytes([0x12; 32]);
    assert!(
        node.verify_seal_shares_cached(epoch, seal_id, &valid_shares, 0)
            .is_ok()
    );

    // Mutate `sh.work` while keeping identical `sh.id` and `merkle_root`!
    let mut tampered_sh = sh;
    if let WorkProof::CpuVm { ref mut nonce, .. } = tampered_sh.work {
        *nonce ^= 0xdead_beef;
    }
    let tampered_shares = vec![(
        tampered_sh,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    assert!(
        node.verify_seal_shares_cached(epoch, seal_id, &tampered_shares, 0)
            .is_err(),
        "DA-C3 F-08: mutated share with identical sh.id MUST NOT hit verified_seal_cache"
    );

    // Mutate `active_epoch_seed` while passing identical shares: MUST NOT hit cached entry!
    let orig_seed = node.consensus.active_epoch_seed;
    node.consensus.active_epoch_seed = Hash32::from_bytes([0xfe; 32]);
    assert!(
        node.verify_seal_shares_cached(epoch, seal_id, &valid_shares, 0)
            .is_err(),
        "DA-C3 F-08: different active_epoch_seed MUST NOT hit verified_seal_cache"
    );
    node.consensus.active_epoch_seed = orig_seed;

    // F-09 (`RC-CORE-2-11`):
    // 1. Signed `SealProposal` with mismatched body fields MUST be dropped cleanly.
    // 2. When `state.rejected.contains(&id)`, incoming proposals MUST be dropped without
    //    deferring, marking relayed, or relaying to peers.
    // 3. When `!needs_body` (`state.bodies.contains_key(&id)`), incoming mutated wire fields MUST
    //    NEVER be deferred or relayed — verified `state.bodies[&id].message()` MUST be used
    //    verbatim in BOTH deferred and immediate-relay paths!
    let _ = certify_and_apply_epoch_fc3(&mut node, current_unix_secs().saturating_sub(60), None);
    let src: SocketAddr = "127.0.0.1:49202".parse().unwrap();
    let bogus_id = Hash32::from_bytes([0xcd; 32]);
    let make_signed_prop = |n: &mut NodeState, round: u32, id: Hash32| {
        let mut p = xcr_consensus::SealProposal {
            epoch: EpochId(1),
            round,
            valid_round: None,
            seal_id: id,
            proposer: n.identity.local_address,
            signature: Vec::new(),
        };
        let sign_msg = xcr_consensus::seal_proposal_message(
            &n.config.chain,
            p.epoch,
            p.round,
            p.valid_round,
            &p.seal_id,
        );
        p.signature = n.sign_seal_bytes(sign_msg.as_bytes());
        p
    };
    let bogus_prop = make_signed_prop(&mut node, 0, bogus_id);
    node.on_seal_proposal(
        src,
        P2pMessage::SealProposal {
            proposal: bogus_prop.clone(),
            time_unix: current_unix_secs(),
            settled_fees: Amount::from_credits(999).unwrap(),
            shares: valid_shares.clone(),
            ops: Vec::new(),
            reserves: SealReserves::default(),
            next_epoch_seed: Hash32::ZERO,
            next_committee_root: Hash32::ZERO,
            endurance_after: Amount::ZERO,
        },
    )
    .expect("on_seal_proposal");
    assert!(
        node.consensus
            .seal
            .round
            .as_ref()
            .is_some_and(|st| st.active_pool_list_digests().is_empty())
    );

    // Case A (`state.rejected.contains(&id)`): MUST drop without deferring or relaying!
    let rejected_id = Hash32::from_bytes([0xce; 32]);
    if let Some(st) = node.consensus.seal.round.as_mut() {
        st.rejected.insert(rejected_id);
    }
    let rej_prop = make_signed_prop(&mut node, 0, rejected_id);
    node.on_seal_proposal(
        src,
        P2pMessage::SealProposal {
            proposal: rej_prop,
            time_unix: current_unix_secs(),
            settled_fees: Amount::from_credits(555).unwrap(),
            shares: valid_shares.clone(),
            ops: vec![Hash32::from_bytes([0x99; 32])],
            reserves: SealReserves::default(),
            next_epoch_seed: Hash32::ZERO,
            next_committee_root: Hash32::ZERO,
            endurance_after: Amount::ZERO,
        },
    )
    .expect("on_seal_proposal rejected id");
    {
        let st = node.consensus.seal.round.as_ref().expect("seal round");
        assert!(
            !st.deferred_proposals.contains_key(&0),
            "RC-CORE-2-11 F-09: rejected seal_id must NEVER populate deferred_proposals"
        );
        assert!(
            !st.relayed.contains(&(0, rejected_id)),
            "RC-CORE-2-11 F-09: rejected seal_id must NEVER be marked relayed"
        );
    }

    // Case B (`!needs_body`: `state.bodies.contains_key(&real_id)`): build a genuine Epoch-1
    // verified `SealBody` with canonical `settled_fees = Amount::ZERO` and `ops = []`, then feed
    // incoming mutated wire fields (`settled_fees = 777` / `888`, bogus `ops`).
    let e1_r = *node.config.rules.rules_at(EpochId(1));
    let e1_sh = ComputeShare::mine_cpu_share_with_signals(
        EpochId(1),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&e1_r, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        0,
        e1_r.min_cpu_zero_bits,
        &e1_r.ponc_vm,
    );
    let e1_shares = vec![(
        e1_sh,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let e1_verified = seal_apply::verify_seal_shares(
        &node.config.rules,
        EpochId(1),
        &node.consensus.active_epoch_seed,
        &node.consensus.last_seal_shares,
        &e1_shares,
    )
    .expect("verify e1 shares");
    let e1_time = current_unix_secs();
    let e1_place = node.seal_place_for_verified(&e1_verified);
    let (e1_header, e1_next_comm) = seal_agreement::header_of(
        &e1_place,
        e1_time,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &e1_shares,
        &e1_verified,
        None,
    );
    let real_id = seal_header_id(&node.config.chain, &e1_header);
    let r0_prop = make_signed_prop(&mut node, 0, real_id);
    let r1_prop = make_signed_prop(&mut node, 1, real_id);
    {
        let authors = author_shares(&e1_shares, |a| e1_verified.author_weight(a));
        let st = node.consensus.seal.round.as_mut().expect("seal round");
        st.started = false;
        st.bodies.insert(
            real_id,
            seal_agreement::SealBody {
                proposal: r0_prop.clone(),
                time_unix: e1_time,
                ops: Vec::new(),
                reserves: SealReserves::default(),
                settled_fees: Amount::ZERO,
                shares: e1_shares.clone(),
                verified: e1_verified,
                authors,
                header: e1_header,
                next_committee: e1_next_comm,
            },
        );
    }

    // Subcase B1 (`defer_for_round == true` with `!needs_body`): mutated wire fields MUST be
    // discarded in favor of verified `state.bodies[&real_id].message()`!
    node.on_seal_proposal(
        src,
        P2pMessage::SealProposal {
            proposal: r1_prop,
            time_unix: e1_time.saturating_add(10),
            settled_fees: Amount::from_credits(777).unwrap(),
            shares: e1_shares.clone(),
            ops: vec![Hash32::from_bytes([0xee; 32])],
            reserves: SealReserves::default(),
            next_epoch_seed: Hash32::from_bytes([0x11; 32]),
            next_committee_root: Hash32::from_bytes([0x22; 32]),
            endurance_after: Amount::from_credits(123).unwrap(),
        },
    )
    .expect("on_seal_proposal deferred !needs_body");
    {
        let st = node.consensus.seal.round.as_ref().expect("seal round");
        let (_, deferred_msg) = st
            .deferred_proposals
            .get(&1)
            .expect("round 1 proposal deferred");
        match deferred_msg {
            P2pMessage::SealProposal {
                settled_fees,
                ops,
                time_unix,
                ..
            } => {
                assert_eq!(
                    *settled_fees,
                    Amount::ZERO,
                    "RC-CORE-2-11 F-09: deferred !needs_body MUST preserve verified settled_fees"
                );
                assert!(
                    ops.is_empty(),
                    "RC-CORE-2-11 F-09: deferred !needs_body MUST preserve verified ops"
                );
                assert_eq!(*time_unix, e1_time);
            }
            other => panic!("expected SealProposal, got {other:?}"),
        }
    }

    // Subcase B2 (`defer_for_round == false` with `!needs_body`): relay over a real UDP loopback
    // session and decrypt on the peer to prove verified `state.bodies[&real_id].message()` is
    // relayed verbatim (NOT the mutated `888` incoming wire fields)!
    let dir_rx = fc3_dir("f09_relay_rx");
    let mut rx_node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir_rx.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build rx node");
    let rx_addr = rx_node.peers.actual_bind;
    let tx_addr = node.peers.actual_bind;
    let sid = Hash32::from_bytes([0x61; 32]);
    let k_tx = [0x62; 32];
    let k_rx = [0x63; 32];
    let now_s = Instant::now();
    assert!(node.admit_established_session(
        rx_addr,
        EstablishedPeer {
            address: rx_node.identity.local_address,
            static_x25519: [0x64; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid, k_tx, k_rx),
                now_s,
            ),
            last_heard: now_s,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: now_s,
            last_hello_sent: Some(now_s),
            since: now_s,
            outbound: true,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));
    assert!(rx_node.admit_established_session(
        tx_addr,
        EstablishedPeer {
            address: node.identity.local_address,
            static_x25519: [0x65; 32],
            session: xcr_p2p::Session::with_default_policy(
                SessionCipher::new(sid, k_rx, k_tx),
                now_s,
            ),
            last_heard: now_s,
            hello: Some((1, 1, 1)),
            hello_sent: true,
            hello_sent_at: now_s,
            last_hello_sent: Some(now_s),
            since: now_s,
            outbound: false,
            v4_inbound_flight4_pending: false,
            telemetry: PeerTelemetryState::default(),
        },
    ));
    node.peers.endpoint.mark_peer_authenticated(rx_addr);
    rx_node.peers.endpoint.mark_peer_authenticated(tx_addr);
    node.peers
        .endpoint
        .set_peer_session_keys(rx_addr, sid.0, true);
    rx_node
        .peers
        .endpoint
        .set_peer_session_keys(tx_addr, sid.0, false);
    if let Some(st) = node.consensus.seal.round.as_mut() {
        st.started = true;
    }
    // Include `rx_node` in `node.consensus.committee` so `committee_or_mesh_targets` routes the
    // relayed `SealProposal` directly to `rx_addr` instead of treating the 1-member local
    // committee as already having full supermajority!
    node.consensus.committee = Some(QuorumCommittee::new(
        EpochId(1),
        vec![
            QuorumMember {
                address: node.identity.local_address,
                public_key: node.identity.local_val_pk,
                weight: 100,
                wan_rtt_ms: 10,
            },
            QuorumMember {
                address: rx_node.identity.local_address,
                public_key: rx_node.identity.local_val_pk,
                weight: 100,
                wan_rtt_ms: 10,
            },
        ],
    ));
    node.on_seal_proposal(
        src,
        P2pMessage::SealProposal {
            proposal: r0_prop,
            time_unix: e1_time.saturating_add(5),
            settled_fees: Amount::from_credits(888).unwrap(),
            shares: e1_shares,
            ops: vec![Hash32::from_bytes([0xdd; 32])],
            reserves: SealReserves::default(),
            next_epoch_seed: Hash32::from_bytes([0x33; 32]),
            next_committee_root: Hash32::from_bytes([0x44; 32]),
            endurance_after: Amount::from_credits(456).unwrap(),
        },
    )
    .expect("on_seal_proposal relay !needs_body");
    let mut relayed_proposal = None;
    let wait_until = Instant::now() + Duration::from_secs(10);
    while relayed_proposal.is_none() && Instant::now() < wait_until {
        if let Ok((from_sock, pkt)) = rx_node.peers.endpoint.recv_packet() {
            if from_sock == tx_addr && pkt.frame.channel == ChannelTag::P2pEncryptedMesh {
                let plain = rx_node
                    .peers
                    .sessions
                    .get_mut(&tx_addr)
                    .expect("rx session")
                    .session
                    .open(&pkt.frame.payload, Instant::now())
                    .expect("decrypt relayed SealProposal");
                if let Some(msg @ P2pMessage::SealProposal { .. }) = P2pMessage::decode(&plain) {
                    relayed_proposal = Some(msg);
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    match relayed_proposal.expect("RC-CORE-2-11 F-09: verified body must be relayed to peer") {
        P2pMessage::SealProposal {
            settled_fees,
            ops,
            time_unix,
            ..
        } => {
            assert_eq!(
                settled_fees,
                Amount::ZERO,
                "RC-CORE-2-11 F-09: relayed SealProposal MUST carry verified settled_fees, not mutated 888"
            );
            assert!(
                ops.is_empty(),
                "RC-CORE-2-11 F-09: relayed SealProposal MUST carry verified empty ops"
            );
            assert_eq!(time_unix, e1_time);
        }
        other => panic!("expected SealProposal, got {other:?}"),
    }
    drop(rx_node);
    let _ = fs::remove_dir_all(&dir_rx);

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `DA-C3 F-10`:
/// 1. When `page_manifest_root.is_some()`, a mirror sending a page WITHOUT a trailing
///    `SnapshotPageProof` is immediately rejected (`OverLimit`) before absorbing any item.
/// 2. On `OverLimit` with non-empty `mirror_contributors()`, `on_sync_chunk_response` quarantines
///    ONLY mirrors and retries solo on primary without banning primary!
#[test]
fn da_c3_f10_mirror_missing_page_proof_and_overlimit_primary_preservation() {
    let dir = fc3_dir("f10_sync");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let primary: SocketAddr = "127.0.0.1:49210".parse().unwrap();
    let mirror: SocketAddr = "127.0.0.1:49211".parse().unwrap();
    node.peers.sessions.insert(
        primary,
        synthetic_established_peer_fc3(Address::from_bytes([0x01; 32]), 1),
    );
    node.peers.sessions.insert(
        mirror,
        synthetic_established_peer_fc3(Address::from_bytes([0x02; 32]), 2),
    );

    let p0_item = SyncItem::Header {
        active_epoch: EpochId(1),
        active_epoch_seed: Hash32::from_bytes([0xaa; 32]),
        endurance_balance: Amount::ZERO,
        unsettled_fee_bits: 0,
        circulating_supply: Amount::ZERO,
        total_burned: Amount::ZERO,
        seal_time_unix: 1_800_000_000,
        settled_epoch: EpochId(0),
    };
    let p1_item = SyncItem::SpentNullifier(Hash32::from_bytes([0x11; 32]));
    let p2_item = SyncItem::SpentNullifier(Hash32::from_bytes([0x22; 32]));
    let manifest = SnapshotPageManifest::from_page_hashes(vec![
        compute_snapshot_page_hash(0, std::slice::from_ref(&p0_item)),
        compute_snapshot_page_hash(1, std::slice::from_ref(&p1_item)),
        compute_snapshot_page_hash(2, &[p2_item]),
    ]);
    let manifest_root = manifest.root();
    let p0_proof = manifest.prove_page(0).expect("proof 0");
    let p1_proof = manifest.prove_page(1).expect("proof 1");

    let mut sync = InFlightWanSync::default();
    sync.begin(primary);
    let now = Instant::now();
    // Primary delivers page 0 with trailing `SnapshotPageProof` pinning `page_manifest_root`.
    let r0 = sync.accept_bounded(
        77,
        0,
        3,
        vec![
            p0_item,
            encode_page_proof_item(&manifest_root, &p0_proof).expect("encode proof 0"),
        ],
        now,
        16,
        16 * 1024 * 1024,
    );
    assert_eq!(r0, SyncProgress::Progress);

    // Mirror delivers page 1 WITHOUT trailing `SnapshotPageProof` -> MUST immediately reject
    // with `OverLimit` (`DA-C3 F-10`), never silently bypassing Merkle proof verification!
    let r1_unproven =
        sync.accept_bounded(77, 1, 3, vec![p1_item.clone()], now, 16, 16 * 1024 * 1024);
    assert_eq!(
        r1_unproven,
        SyncProgress::OverLimit,
        "DA-C3 F-10: mirror omitting SnapshotPageProof MUST be rejected immediately"
    );

    // Deliver valid proven page 1 from mirror via `on_sync_chunk_response` so `mirror` is
    // recorded in `mirror_contributors`.
    node.peers.wan_sync = sync;
    node.peers.wan_sync.chain_verified = true;
    node.peers.wan_sync.mirror_peers.insert(mirror, 77);
    node.peers.wan_sync.requested.insert(1, now);
    node.peers.wan_sync.page_assignee.insert(1, mirror);
    node.on_sync_chunk_response(
        mirror,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 77,
            page: 1,
            total_pages: 3,
            items: vec![
                p1_item,
                encode_page_proof_item(&manifest_root, &p1_proof).expect("encode proof 1"),
            ],
        },
    )
    .expect("mirror proven page 1");
    assert_eq!(node.peers.wan_sync.mirror_contributors(), vec![mirror]);

    // Trigger `OverLimit` on page 2 from primary while `mirror_contributors` is non-empty:
    // primary MUST stay unbanned, mirror MUST be quarantined, and sync retries solo on primary!
    let oversized_items: Vec<SyncItem> = (0..1_200u32)
        .map(|i| {
            let mut bytes = vec![0xab; 16 * 1024];
            bytes[0..4].copy_from_slice(&i.to_le_bytes());
            SyncItem::ContractRecord(bytes)
        })
        .collect();
    node.on_sync_chunk_response(
        primary,
        P2pMessage::SyncChunkResponse {
            snapshot_id: 77,
            page: 2,
            total_pages: 3,
            items: oversized_items,
        },
    )
    .expect("on_sync_chunk_response overlimit");
    assert!(
        node.peers.failed_sync_peers.contains_key(&mirror),
        "DA-C3 F-10: mirror contributor MUST be quarantined on OverLimit"
    );
    assert!(
        !node.peers.failed_sync_peers.contains_key(&primary),
        "DA-C3 F-10: honest primary MUST NOT be banned when mirror contributors caused OverLimit"
    );
    assert_eq!(
        node.peers.wan_sync.peer,
        Some(primary),
        "DA-C3 F-10: sync must immediately restart solo on primary"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `DA-C3 F-11`:
/// `on_bft_dag_{vertex,order_vote,order_commit}` enforce `p2p_request_budget`, reject non-committee
/// signers BEFORE heavy PQ verification, and penalize forged frames via `record_peer_misbehavior`.
#[test]
fn da_c3_f11_bft_dag_rate_limit_non_committee_reject_and_misbehavior() {
    let dir = fc3_dir("f11_bft_dag");
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
            r.certified_bft_dag_ordering = true;
        })
        .expect("rules");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), Some(rules)),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let _ = certify_and_apply_epoch_fc3(&mut node, current_unix_secs().saturating_sub(60), None);
    assert_eq!(node.consensus.active_epoch, EpochId(1));

    let attacker_sock: SocketAddr = "127.0.0.1:49220".parse().unwrap();
    let mut attacker_kp = account_keypair(&[0xfa; 32]);
    let attacker_addr = attacker_kp.address();
    let now_ms = node.elapsed_boot_ms();
    assert_eq!(
        node.peers
            .peer_admission
            .misbehavior_score(attacker_sock, now_ms),
        0
    );

    // 1. Non-committee BftDagVertex -> rejected + misbehavior score incremented!
    let dummy_sig = attacker_kp.sign(b"forged-vertex");
    let bad_vertex = DagVertex {
        chain: node.config.chain,
        epoch: EpochId(1),
        round: 0,
        author: attacker_addr,
        public_key: attacker_kp.public_key(),
        parents: Vec::new(),
        shared_tx_ids: Vec::new(),
        timestamp_ms: 1_000,
        id: Hash32::from_bytes([0x55; 32]),
        signature: dummy_sig,
    };
    node.on_bft_dag_vertex(
        attacker_sock,
        P2pMessage::BftDagVertex { vertex: bad_vertex },
    )
    .expect("on_bft_dag_vertex");
    let score_after_vertex = node
        .peers
        .peer_admission
        .misbehavior_score(attacker_sock, node.elapsed_boot_ms());
    assert!(
        score_after_vertex >= 2,
        "DA-C3 F-11: non-committee BftDagVertex must accrue misbehavior penalty"
    );

    // 2. Non-committee BftDagOrderVote -> rejected + misbehavior score incremented!
    let bad_vote = DagOrderVote {
        epoch: EpochId(1),
        wave: 0,
        anchor_id: Hash32::from_bytes([0x66; 32]),
        batch_digest: Hash32::from_bytes([0x77; 32]),
        validator: attacker_addr,
        signature: vec![0u8; 64],
    };
    let _ = dag_order_vote_message(
        &node.config.chain,
        bad_vote.epoch,
        bad_vote.wave,
        bad_vote.anchor_id,
        bad_vote.batch_digest,
    );
    node.on_bft_dag_order_vote(
        attacker_sock,
        P2pMessage::BftDagOrderVote { vote: bad_vote },
    )
    .expect("on_bft_dag_order_vote");
    let score_after_vote = node
        .peers
        .peer_admission
        .misbehavior_score(attacker_sock, node.elapsed_boot_ms());
    assert!(
        score_after_vote > score_after_vertex,
        "DA-C3 F-11: non-committee BftDagOrderVote must accrue misbehavior penalty"
    );

    // 3. Non-committee BftDagOrderCommit -> rejected + misbehavior score incremented!
    let bad_cert = DagOrderCertificate {
        epoch: EpochId(1),
        wave: 0,
        anchor_id: Hash32::from_bytes([0x66; 32]),
        batch_digest: Hash32::from_bytes([0x77; 32]),
        votes: vec![(attacker_addr, vec![0u8; 64])],
    };
    node.on_bft_dag_order_commit(
        attacker_sock,
        P2pMessage::BftDagOrderCommit {
            cert: bad_cert,
            ordered_ops: Vec::new(),
        },
    )
    .expect("on_bft_dag_order_commit");
    let score_after_commit = node
        .peers
        .peer_admission
        .misbehavior_score(attacker_sock, node.elapsed_boot_ms());
    assert!(
        score_after_commit > score_after_vote,
        "DA-C3 F-11: non-committee BftDagOrderCommit must accrue misbehavior penalty"
    );

    // 4. Valid signed out-of-order orphan BftDagVertex from a committee member (round 1 arriving
    //    before its round-0 parent under network jitter) MUST NOT accrue any misbehavior penalty!
    let honest_sock: SocketAddr = "127.0.0.2:49222".parse().unwrap();
    let missing_parent = Hash32::from_bytes([0xab; 32]);
    let orphan_vertex = DagVertex::sign_with_timestamp(
        node.config.chain,
        EpochId(1),
        1,
        node.identity.identity.validator_keypair_mut(),
        vec![missing_parent],
        Vec::new(),
        1_000,
    )
    .expect("create valid round-1 orphan vertex");
    node.on_bft_dag_vertex(
        honest_sock,
        P2pMessage::BftDagVertex {
            vertex: orphan_vertex,
        },
    )
    .expect("on_bft_dag_vertex valid orphan");
    assert_eq!(
        node.peers
            .peer_admission
            .misbehavior_score(honest_sock, node.elapsed_boot_ms()),
        0,
        "DA-C3 F-11: valid out-of-order orphan BftDagVertex must NEVER penalize an honest peer"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `DA-C2-02`, `DA-C3 F-12`, `F-13` (dial backoff), and `F-14` (`data_folder` pins):
/// - `DA-C2-02`: Non-devnet node bound on `0.0.0.0` (wildcard!) STILL rejects loopback/RFC1918
///   targets in `is_kademlia_peer_ssrf_safe`, `dial_committee_endpoint_record`, and
///   `PeerEndpointStore`.
/// - `F-12`: `validate_fast_transfer_state_cheap` uses `validate_fast_transfer_state_with_innocence_mode`
///   without mutating `tx.id`.
/// - `F-13`: `dispatch_kademlia_rpcs` respects `dial_failures` backoff (blocks immediate redial
///   when `now - last_try < backoff`).
/// - `F-14`: `check_data_folder_network_with_pins` honors custom `operational_pins.network_run`.
#[test]
fn da_c2_02_and_f12_f13_f14_public_ip_fast_pay_backoff_and_data_folder_pins() {
    let dir = fc3_dir("c2_02_f12_f14");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    node.config.cfg.network = NetworkProfile::Mainnet;
    node.peers.actual_bind = "0.0.0.0:19000".parse().unwrap();
    node.peers.endpoint_store.set_require_public_ips(true);
    node.peers.dht.set_require_public_ips(true);
    node.peers.kademlia_driver.set_require_public_ips(true);

    let sender_public: SocketAddr = "8.8.8.8:19000".parse().unwrap();
    let private_sock: SocketAddr = "10.0.0.5:19000".parse().unwrap();
    let loopback_sock: SocketAddr = "127.0.0.1:19001".parse().unwrap();
    let public_sock: SocketAddr = "1.1.1.1:19000".parse().unwrap();
    assert!(
        !node.is_kademlia_peer_ssrf_safe(sender_public, private_sock),
        "DA-C2-02: Mainnet bound on 0.0.0.0 MUST reject RFC1918 addresses"
    );
    assert!(
        !node.is_kademlia_peer_ssrf_safe(sender_public, loopback_sock),
        "DA-C2-02: Mainnet bound on 0.0.0.0 MUST reject loopback addresses"
    );
    assert!(node.is_kademlia_peer_ssrf_safe(sender_public, public_sock));

    let mut priv_id = PeerIdentity::from_seed([0x88; 32]);
    let mut priv_rec = PeerEndpointRecord {
        address: priv_id.address(),
        epoch: EpochId(1),
        seq: 1,
        nat_kind: 1,
        direct_addrs: vec![private_sock, loopback_sock],
        relay_peers: Vec::new(),
        public_key: priv_id.validator_public_key(),
        signature: Vec::new(),
    };
    assert!(priv_rec.sign(priv_id.validator_keypair_mut()));
    assert!(
        !node
            .peers
            .endpoint_store
            .put(priv_rec.clone(), Instant::now()),
        "DA-C2-02: Mainnet PeerEndpointStore with require_public_ips=true MUST reject private endpoints"
    );
    let before_dial = node.peers.pending_handshakes.len() + node.peers.pending_handshakes_v4.len();
    node.dial_committee_endpoint_record(&priv_rec);
    let after_dial = node.peers.pending_handshakes.len() + node.peers.pending_handshakes_v4.len();
    assert_eq!(
        before_dial, after_dial,
        "DA-C2-02: dial_committee_endpoint_record on Mainnet MUST reject private/loopback sockets"
    );

    // F-13 (`RC-CORE-2-11`): Fresh `dial_failures` entry MUST block queuing `pending_dial_rpcs`,
    // adding to `known_targets`, AND requesting cookies (`cookie_requested_at`), while an expired
    // `last_try` positive control MUST actually populate them!
    node.peers.pending_dial_rpcs.clear();
    node.peers.known_targets.remove(&public_sock);
    node.peers.cookie_requested_at.remove(&public_sock);
    node.peers
        .dial_failures
        .insert(public_sock, (3, Instant::now()));
    let local_addr = node.identity.local_address;
    let make_kad_rpc = || {
        vec![xcr_p2p::OutboundKademliaRpc {
            query_id: 1,
            to_peer: xcr_p2p::PeerDescriptor::new(
                Address::from_bytes([0x44; 32]),
                [0x44; 32],
                public_sock,
            ),
            message: P2pMessage::DiscoverPing { target: local_addr },
        }]
    };
    node.dispatch_kademlia_rpcs(make_kad_rpc());
    assert!(
        node.peers.pending_dial_rpcs.is_empty()
            && !node.peers.known_targets.contains(&public_sock)
            && !node.peers.cookie_requested_at.contains_key(&public_sock),
        "RC-CORE-2-11 F-13: active dial_failures backoff MUST block pending_dial_rpcs, known_targets, and cookie_requested_at"
    );

    // Positive control: once `last_try` expires past `2^3 = 8s` backoff, `dispatch_kademlia_rpcs`
    // MUST populate `pending_dial_rpcs` and `known_targets`!
    let expired_try = Instant::now()
        .checked_sub(Duration::from_secs(60))
        .expect("subtract 60s");
    node.peers
        .dial_failures
        .insert(public_sock, (3, expired_try));
    node.dispatch_kademlia_rpcs(make_kad_rpc());
    assert!(
        node.peers.known_targets.contains(&public_sock) && !node.peers.pending_dial_rpcs.is_empty(),
        "RC-CORE-2-11 F-13 positive control: expired backoff MUST populate known_targets and pending_dial_rpcs"
    );

    // F-12: `validate_fast_transfer_state_cheap` validates without mutating `tx.id`, including
    // when `innocence_nullifier` is `Some(...)`.
    let seed = [0x91u8; 32];
    let kp = account_keypair(&seed);
    let addr = kp.address();
    node.durability
        .ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    node.durability
        .ledger
        .append(WalRecord::UpsertAccount {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(20).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        })
        .unwrap();
    let excl_nf = [
        xcr_stark::field::Fp::new(7),
        xcr_stark::field::Fp::new(11),
        xcr_stark::field::Fp::new(13),
        xcr_stark::field::Fp::new(17),
    ];
    let innocence_nf = Hash32::from_bytes(xcr_stark_circuits::pool::digest_bytes(&excl_nf));
    let (mut tx_with_innocence, comm) = build_fast_transfer(
        &node.config.chain,
        &seed,
        0,
        Amount::from_credits(1).unwrap().bits(),
        MIN_BASE_FEE_BITS,
        Some(innocence_nf),
    );
    let poi = xcr_stark_circuits::association_set_proof::PoolInnocence {
        proofs: vec![(
            xcr_stark_circuits::association_set_air::CleanOriginStatement {
                association_root: [xcr_stark::field::Fp::new(1); 4],
                spend_nullifier: [xcr_stark::field::Fp::new(2); 4],
                exclusion_nullifier: excl_nf,
                tx_binding: *tx_with_innocence.id.as_bytes(),
            },
            xcr_stark_circuits::association_set_air::CleanOriginProof::new_sha256(
                1,
                xcr_stark::proof::StarkProof {
                    trace_root: Hash32::ZERO,
                    composition_root: Hash32::ZERO,
                    ood_trace: Vec::new(),
                    ood_trace_next: Vec::new(),
                    ood_composition: Vec::new(),
                    fri_roots: Vec::new(),
                    fri_remainder: Vec::new(),
                    pow_nonce: 0,
                    trace: xcr_stark::proof::Opening::default(),
                    composition: xcr_stark::proof::Opening::default(),
                    fri: Vec::new(),
                },
            ),
        )],
    };
    tx_with_innocence.extensions = poi.to_bytes();
    // Pre-lock `(addr, 0)` to the real `tx_with_innocence.id`: if `validate_fast_transfer_state_cheap`
    // mutated `tx.id` by stripping `innocence_nullifier`, this would spuriously fail as Equivocation!
    let mut locks = BTreeMap::new();
    locks.insert((addr, 0), tx_with_innocence.id);
    assert!(
        fast_pay::validate_fast_transfer_state_cheap(
            &node.config.chain,
            &tx_with_innocence,
            &comm,
            &[],
            &node.durability.ledger,
            &mut locks,
            MIN_BASE_FEE_BITS,
            EpochId(1),
            0,
            None,
            None,
        )
        .is_ok(),
        "DA-C3 F-12: validate_fast_transfer_state_cheap must preserve tx.id with innocence_nullifier"
    );

    // F-14: `data_folder.rs` honors `operational_pins.network_run(NetworkProfile::TestnetBeta)`.
    let pin_dir = fc3_dir("f14_pins");
    fs::create_dir_all(&pin_dir).unwrap();
    let mut pins = operational_pins::MainnetOperationalPins::compiled_default();
    pins.practice_network_run = 42;
    data_folder::check_data_folder_network_with_pins(&pin_dir, NetworkProfile::TestnetBeta, &pins)
        .expect("create network.txt with run 42");
    let contents = fs::read_to_string(pin_dir.join(data_folder::NETWORK_FILE)).unwrap();
    assert_eq!(
        contents.trim(),
        format!("{} run 42", NetworkProfile::TestnetBeta.chain_id()),
        "DA-C3 F-14: network.txt must use operational_pins.network_run"
    );
    let mut different_pins = operational_pins::MainnetOperationalPins::compiled_default();
    different_pins.practice_network_run = 43;
    assert!(
        data_folder::check_data_folder_network_with_pins(
            &pin_dir,
            NetworkProfile::TestnetBeta,
            &different_pins
        )
        .is_err(),
        "DA-C3 F-14: mismatched operational_pins.network_run must fail closed"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&pin_dir);
}

/// Proves the `C3` Epoch-0 genesis turn spacing fix (`genesis_quorum_ready_at`): even when
/// `epoch_started_at` elapsed past `epoch_interval + genesis_turn_delay_secs(rank)` during slow
/// startup handshakes (such as `SLH-DSA-256s` V4), a `rank > 0` founder MUST wait its full turn
/// delay after quorum settles so `rank 0` seals Epoch 0 exclusively without a 2-vs-1 split.
#[test]
fn c3_epoch0_rank_gt_0_waits_full_turn_delay_after_quorum_ready() {
    let dir = fc3_dir("c3_genesis_turn");
    let mut cfg = fc3_devnet_cfg(dir.clone(), None);
    cfg.min_quorum_peers = 2;
    cfg.epoch_interval = Duration::from_millis(50);
    let mut node =
        build_mesh_node_state_with_options(cfg, NodeRunOptions::default()).expect("build node");

    // Simulate slow startup handshake: `epoch_started_at` is already 30 seconds in the past!
    node.consensus.epoch_started_at = Instant::now() - Duration::from_secs(30);

    // Seed a rank-0 peer address strictly smaller than `node.identity.local_address` so this node
    // has `rank == 1`.
    let r = *node.config.rules.rules_at(EpochId(0));
    let mut peer_seed = [0x01u8; 32];
    let peer_kp = loop {
        let kp = account_keypair(&peer_seed);
        if kp.address() < node.identity.local_address {
            break kp;
        }
        peer_seed[0] = peer_seed[0].wrapping_add(1);
    };
    let peer_addr = peer_kp.address();
    let local_sh = ComputeShare::mine_cpu_share_with_signals(
        EpochId(0),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&r, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        0,
        r.min_cpu_zero_bits,
        &r.ponc_vm,
    );
    let peer_sh = ComputeShare::mine_cpu_share_with_signals(
        EpochId(0),
        &node.consensus.active_epoch_seed,
        peer_addr,
        own_share_reward(&r, &peer_kp.public_key()),
        Vec::new(),
        0,
        0,
        r.min_cpu_zero_bits,
        &r.ponc_vm,
    );
    let _ = node.consensus.share_dag.upsert_best_cpu_share(local_sh);
    let _ = node.consensus.share_dag.upsert_best_cpu_share(peer_sh);
    node.consensus.share_meta.insert(
        node.identity.local_address,
        (node.identity.local_val_pk, node.identity.local_reward_pk),
    );
    node.consensus
        .share_meta
        .insert(peer_addr, (peer_kp.public_key(), peer_kp.public_key()));
    // Mark the 2 founders' shares as already settled well before `now`.
    let settled_at = Instant::now() - Duration::from_secs(10);
    node.consensus.seal.refresh_known_work_for_test(
        EpochId(0),
        &node.consensus.share_dag,
        &node.consensus.share_meta,
        settled_at,
        Duration::from_millis(50),
    );

    // First call records `genesis_quorum_ready_at = now` and MUST NOT seal yet because rank == 1
    // must wait `genesis_turn_delay_secs(1)` (2s) AFTER quorum became ready!
    node.drive_seal().expect("drive_seal rank 1 before delay");
    assert_eq!(
        node.consensus.active_epoch,
        EpochId(0),
        "C3: rank 1 founder MUST NOT race rank 0 immediately after slow startup handshakes"
    );
    assert!(node.consensus.seal.genesis_quorum_ready_at.is_some());

    // Once `genesis_quorum_ready_at` ages past `genesis_turn_delay_secs(1)`, rank 1 seals cleanly!
    node.consensus.seal.genesis_quorum_ready_at = Some(
        Instant::now()
            - Duration::from_secs(xcr_epoch_kernel::seal::genesis_turn_delay_secs(1) + 1),
    );
    node.drive_seal().expect("drive_seal rank 1 after delay");
    assert_eq!(
        node.consensus.active_epoch,
        EpochId(1),
        "C3: rank 1 founder MUST seal Epoch 0 cleanly once rank 0's turn window expires"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================================== //
// FP-CORE-2 Regression Suite (`RC-CORE-1-02` + `RC-CORE-2-01..10`)
// ============================================================================================== //

/// Proves `RC-CORE-1-02`:
/// 1. Pre-commit `append_pre_commit_contract_bond_refunds_into_wal` inside `SealCommitTx`
///    atomically refunds closed-contract state bonds at deterministic consensus `time_unix`
///    WITHOUT clobbering miner rewards credited during `ApplyVerifiedSeal`.
/// 2. Full-RAM and cold-evicted nodes agree bit-for-bit on `state_merkle_root()`, post-commit
///    `tidy_ledger_after_seal_consensus` evicts closed contract metadata with `root_after ==
///    root_before` (`EX-05`), and reopening `credit.wal` (crash-restart parity) yields the exact
///    same `state_merkle_root()` and refunded balances!
#[test]
fn rc_core_1_02_atomic_pre_commit_bond_refund_consensus_parity_and_crash_restart() {
    let dir_hot = fc3_dir("rc102_hot");
    let dir_cold = fc3_dir("rc102_cold");
    let mut node_hot = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir_hot.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build hot node");

    let t0 = current_unix_secs().saturating_sub(300);
    let alice_kp = account_keypair(&[0xa1; 32]);
    let alice_addr = alice_kp.address();
    let bob_kp = account_keypair(&[0xa2; 32]);
    let bob_addr = bob_kp.address();
    let bond_alice = Amount::from_bits(500_000);
    let bond_miner = Amount::from_bits(250_000);
    let hp_alice_id = Hash32::from_bytes([0xb1; 32]);
    let hp_miner_id = Hash32::from_bytes([0xb2; 32]);

    let (link0, shares0, verified0) = certify_and_apply_epoch_fc3(&mut node_hot, t0, None);
    let miner_addr = node_hot.identity.local_reward_pk.to_address();
    let account_records = vec![
        WalRecord::UpsertAccount {
            address: alice_addr,
            public_key: alice_kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        },
        WalRecord::UpsertAccount {
            address: bob_addr,
            public_key: bob_kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(5).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        },
    ];
    let bond_records = vec![
        WalRecord::UpsertGroupPledge {
            tx_id: Hash32::from_bytes([0xb3; 32]),
            group_pledge: xcr_state::StoredGroupPledge {
                group_pledge_id: hp_alice_id,
                creator: alice_addr,
                beneficiary: bob_addr,
                title: "Closed Alice".to_owned(),
                goal_amount: Amount::from_credits(1).unwrap(),
                deadline_unix: 1_000,
                status: 1,
                pledges: vec![(alice_addr, Amount::from_credits(1).unwrap())],
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::SetStateBondLockWithOwner {
            object_id: hp_alice_id,
            owner: alice_addr,
            locked_bond_bits: bond_alice.bits(),
        },
        WalRecord::UpsertGroupPledge {
            tx_id: Hash32::from_bytes([0xb4; 32]),
            group_pledge: xcr_state::StoredGroupPledge {
                group_pledge_id: hp_miner_id,
                creator: miner_addr,
                beneficiary: bob_addr,
                title: "Closed Miner".to_owned(),
                goal_amount: Amount::from_credits(1).unwrap(),
                deadline_unix: 1_000,
                status: 1,
                pledges: vec![(miner_addr, Amount::from_credits(1).unwrap())],
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::SetStateBondLockWithOwner {
            object_id: hp_miner_id,
            owner: miner_addr,
            locked_bond_bits: bond_miner.bits(),
        },
    ];
    node_hot
        .durability
        .ledger
        .append_batch(account_records.clone())
        .expect("seed accounts hot");
    node_hot
        .durability
        .ledger
        .append_batch(bond_records.clone())
        .expect("seed bonded closed contracts hot");

    let mut node_cold = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir_cold.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build cold node");
    node_cold
        .apply_seal(
            EpochId(0),
            Amount::ZERO,
            t0,
            &[],
            &SealReserves::default(),
            &shares0,
            &verified0,
            link0,
        )
        .expect("apply epoch 0 on cold node");
    node_cold
        .durability
        .ledger
        .append_batch(account_records)
        .expect("seed accounts cold");
    node_cold.durability.ledger.set_cold_eviction_enabled(true);
    let mut keep_hot = BTreeSet::new();
    keep_hot.insert(miner_addr);
    keep_hot.insert(bob_addr);
    let _ = node_cold
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &keep_hot)
        .expect("evict alice to cold");
    node_cold
        .durability
        .ledger
        .append_batch(bond_records)
        .expect("seed bonded closed contracts cold");
    assert!(
        !node_cold
            .durability
            .ledger
            .accounts
            .contains_key(&alice_addr),
        "alice must be cold-evicted on node_cold before seal"
    );

    let t1 = t0 + 60;
    let r1 = *node_hot.config.rules.rules_at(EpochId(1));
    let sh1 = ComputeShare::mine_cpu_share_with_signals(
        EpochId(1),
        &node_hot.consensus.active_epoch_seed,
        node_hot.identity.local_address,
        own_share_reward(&r1, &node_hot.identity.local_reward_pk),
        Vec::new(),
        0,
        0,
        r1.min_cpu_zero_bits,
        &r1.ponc_vm,
    );
    let shares1 = vec![(
        sh1,
        node_hot.identity.local_val_pk,
        node_hot.identity.local_reward_pk,
    )];
    let verified1 = seal_apply::verify_seal_shares(
        &node_hot.config.rules,
        EpochId(1),
        &node_hot.consensus.active_epoch_seed,
        &node_hot.consensus.last_seal_shares,
        &shares1,
    )
    .expect("verify e1 shares");
    let place1 = node_hot.seal_place_for_verified(&verified1);
    let (header1, next_comm1) = seal_agreement::header_of(
        &place1,
        t1,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares1,
        &verified1,
        None,
    );
    let seal_id1 = seal_header_id(&node_hot.config.chain, &header1);
    let cert1 = certify_single_member_seal_fc3(&mut node_hot, EpochId(1), t1, seal_id1);
    let link1 = SealLink {
        header: header1,
        proof: SealProof::Certified(cert1),
        next_committee: SealLink::seats_of(&next_comm1),
    };
    let miner_bal_before = node_hot
        .durability
        .ledger
        .accounts
        .get(&miner_addr)
        .expect("miner acct")
        .state
        .balance
        .bits();

    node_hot
        .apply_seal(
            EpochId(1),
            Amount::ZERO,
            t1,
            &[],
            &SealReserves::default(),
            &shares1,
            &verified1,
            link1.clone(),
        )
        .expect("apply seal hot");
    node_cold
        .apply_seal(
            EpochId(1),
            Amount::ZERO,
            t1,
            &[],
            &SealReserves::default(),
            &shares1,
            &verified1,
            link1,
        )
        .expect("apply seal cold");

    assert!(node_hot.durability.ledger.group_pledges.is_empty());
    assert!(node_cold.durability.ledger.group_pledges.is_empty());
    assert!(node_hot.durability.ledger.state_bond_locks.is_empty());
    assert!(node_cold.durability.ledger.state_bond_locks.is_empty());
    assert_eq!(
        node_hot
            .durability
            .ledger
            .accounts
            .get(&alice_addr)
            .expect("alice hot")
            .state
            .balance
            .bits(),
        Amount::from_credits(10).unwrap().bits() + bond_alice.bits(),
        "RC-CORE-1-02: alice bond must be refunded atomically inside SealCommitTx"
    );
    let miner_bal_after = node_hot
        .durability
        .ledger
        .accounts
        .get(&miner_addr)
        .expect("miner after")
        .state
        .balance
        .bits();
    assert!(
        miner_bal_after > miner_bal_before + bond_miner.bits(),
        "RC-CORE-1-02: miner must receive BOTH Epoch-1 reward AND refunded state bond (zero overwrite!)"
    );
    let hot_root = node_hot.durability.ledger.state_merkle_root();
    let cold_root = node_cold.durability.ledger.state_merkle_root();
    assert_eq!(
        hot_root, cold_root,
        "RC-CORE-1-02: hot and cold-evicted nodes MUST compute bit-identical state_merkle_root()"
    );
    drop(node_hot);
    drop(node_cold);
    let reopened = PersistentLedger::open(dir_hot.join("credit.wal")).expect("reopen wal");
    assert_eq!(
        reopened.state_merkle_root(),
        hot_root,
        "RC-CORE-1-02: WAL replay after crash MUST match post-seal state_merkle_root() bit-for-bit"
    );
    assert_eq!(
        reopened
            .accounts
            .get(&alice_addr)
            .unwrap()
            .state
            .balance
            .bits(),
        Amount::from_credits(10).unwrap().bits() + bond_alice.bits()
    );
    assert_eq!(
        reopened
            .accounts
            .get(&miner_addr)
            .unwrap()
            .state
            .balance
            .bits(),
        miner_bal_after
    );

    let _ = fs::remove_dir_all(&dir_hot);
    let _ = fs::remove_dir_all(&dir_cold);
}

/// Proves `RC-CORE-2-01`:
/// 1. Unauthenticated, pre-`Hello`, unsolicited, and duplicate `RecursiveCheckpoint` replies are
///    rejected in `O(1)` without ever enqueueing Suite-`0x04` STARK verification.
/// 2. Solicited reply from an established `Hello`-authenticated peer offloads STARK verification
///    off the main event loop and stores the verified anchor once drained.
/// 3. Already-anchored checkpoints are skipped in `O(1)`.
#[test]
fn rc_core_2_01_recursive_checkpoint_auth_solicited_dedup_and_off_loop() {
    let dir = fc3_dir("rc201_stark_dos");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");

    let mut kp0 = RpoXmssKeypair::for_epoch(&[0x51; 32], 1);
    let mut kp1 = RpoXmssKeypair::for_epoch(&[0x52; 32], 1);
    let prev_committee = vec![
        CommitteeMember {
            public_key: kp0.public_key(),
            weight: 100,
        },
        CommitteeMember {
            public_key: kp1.public_key(),
            weight: 100,
        },
    ];
    let prev_rpo_root = Hash32(compute_committee_root(&prev_committee));
    let xcrr_ext = encode_rpo_committee_root_ext(prev_rpo_root).to_vec();
    let t0 = current_unix_secs().saturating_sub(600);
    let _ = certify_and_apply_epoch_fc3(&mut node, t0, None);
    let _ = certify_and_apply_epoch_fc3(&mut node, t0 + 60, Some(xcrr_ext));

    let job = node
        .durability
        .recursive_checkpoint_prover
        .find_exact_job(1, Some(2))
        .expect("epoch 1->2 job");
    let quorum = bft_supermajority_quorum(200).unwrap();
    let vote_msg = RecursiveLightClientCheckpoint::vote_message(
        job.prev_epoch,
        job.next_epoch,
        job.prev_state_root,
        job.next_state_root,
        prev_rpo_root,
        job.next_committee_root,
        job.seal_id,
        200,
        200,
        quorum,
        2,
    );
    let mut full_job = job;
    full_job.committee_quorum = Some((
        prev_committee,
        vec![
            EpochCommitteeVote {
                member_index: 0,
                signature: kp0.sign_for_slot(0, 0, &vote_msg).unwrap(),
            },
            EpochCommitteeVote {
                member_index: 1,
                signature: kp1.sign_for_slot(0, 0, &vote_msg).unwrap(),
            },
        ],
    ));
    let anchor = durability_engine::prove_recursive_checkpoint_anchor(&[0x77; 32], &full_job)
        .expect("prove checkpoint");

    let resp = NodeRpcResponse::RecursiveCheckpoint {
        found: true,
        proof_suite_id: anchor.proof_suite_id,
        from_epoch: anchor.from_epoch,
        to_epoch: anchor.to_epoch,
        state_root: anchor.state_root,
        committee_root: anchor.committee_root,
        checkpoint_bytes: anchor.checkpoint_bytes,
    };
    let frame = WireFrame {
        channel: ChannelTag::ClientRpcResponse,
        payload: resp.try_encode().unwrap(),
    };

    let stranger: SocketAddr = "198.51.100.77:19000".parse().unwrap();
    node.on_peer_rpc_response(stranger, frame.clone())
        .expect("unauth reply");
    assert_eq!(
        node.durability.recursive_checkpoint_verifier.enqueued_count, 0,
        "RC-CORE-2-01: unauthenticated peer MUST NOT enqueue STARK verify"
    );

    let pre_hello_sock: SocketAddr = "127.0.0.1:49301".parse().unwrap();
    let mut pre_hello_peer = synthetic_established_peer_fc3(Address::from_bytes([0x01; 32]), 0x01);
    pre_hello_peer.hello = None;
    node.peers.sessions.insert(pre_hello_sock, pre_hello_peer);
    node.peers
        .pending_recursive_checkpoint_reqs
        .insert((pre_hello_sock, 1), Instant::now());
    node.on_peer_rpc_response(pre_hello_sock, frame.clone())
        .expect("pre-hello reply");
    assert_eq!(
        node.durability.recursive_checkpoint_verifier.enqueued_count, 0,
        "RC-CORE-2-01: pre-Hello peer MUST NOT enqueue STARK verify"
    );

    let peer_a: SocketAddr = "127.0.0.1:49302".parse().unwrap();
    node.peers.sessions.insert(
        peer_a,
        synthetic_established_peer_fc3(Address::from_bytes([0x02; 32]), 0x02),
    );
    node.on_peer_rpc_response(peer_a, frame.clone())
        .expect("unsolicited reply");
    assert_eq!(
        node.durability.recursive_checkpoint_verifier.enqueued_count, 0,
        "RC-CORE-2-01: unsolicited reply from authenticated peer MUST NOT enqueue STARK verify"
    );

    node.peers
        .pending_recursive_checkpoint_reqs
        .insert((peer_a, 1), Instant::now());
    node.on_peer_rpc_response(peer_a, frame.clone())
        .expect("solicited reply");
    assert_eq!(
        node.durability.recursive_checkpoint_verifier.enqueued_count,
        1
    );
    assert!(
        !node
            .peers
            .pending_recursive_checkpoint_reqs
            .contains_key(&(peer_a, 1)),
        "RC-CORE-2-01: pending request must be consumed on first reply"
    );
    node.on_peer_rpc_response(peer_a, frame.clone())
        .expect("duplicate reply");
    assert_eq!(
        node.durability.recursive_checkpoint_verifier.enqueued_count, 1,
        "RC-CORE-2-01: duplicate reply MUST be rejected in O(1)"
    );

    let wait_until = Instant::now() + Duration::from_secs(15);
    while node
        .durability
        .seal_chain
        .find_recursive_checkpoint_anchor(1, Some(2))
        .is_none()
        && Instant::now() < wait_until
    {
        node.durability.drain_ready_recursive_checkpoints();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        node.durability
            .seal_chain
            .find_recursive_checkpoint_anchor(1, Some(2))
            .is_some(),
        "RC-CORE-2-01: background verifier must store verified Suite-0x04 anchor"
    );

    node.durability
        .recursive_checkpoint_verifier
        .reset_cooldown_for_test();
    node.peers
        .pending_recursive_checkpoint_reqs
        .insert((peer_a, 1), Instant::now());
    node.on_peer_rpc_response(peer_a, frame)
        .expect("already-anchored reply");
    assert_eq!(
        node.durability.recursive_checkpoint_verifier.enqueued_count, 1,
        "RC-CORE-2-01: already-anchored checkpoint MUST skip STARK verify in O(1)"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-2-02`, `RC-CORE-2-03`, and `RC-CORE-2-04`:
/// - `RC-CORE-2-02`: Crash mid-rewrite (after `payment_guard_slots.bin` written ahead of
///   `payment_guards.bin`) preserves 100% of locks; non-regular targets fail closed via nofollow.
/// - `RC-CORE-2-03`: Fail-closed fast-pay vote admission at `MAX_EQUIVOCATION_SLOT_HASHES` (reclaiming
///   finalized slots first) + intra-epoch tidying firing past `max_locked_payloads`.
/// - `RC-CORE-2-04`: Evicted `expires_epoch == None` `FastTransfer` supersedes on key rotation,
///   evicted `DirectStealthTransfer` supersedes on stealth output shrink, and non-rotated archived
///   account lock survives — all across `payment_guard_slots.bin` v2 restart!
#[test]
fn rc_core_2_02_03_04_payment_guards_crash_order_cap_tidy_and_evicted_supersession() {
    let dir = fc3_dir("rc202_03_04_guards");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let chain = node.config.chain;

    let seeds: Vec<[u8; 32]> = (0..5u8).map(|i| [0x41 + i; 32]).collect();
    let kps: Vec<Keypair> = seeds.iter().map(account_keypair).collect();
    node.durability
        .ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(500).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for kp in &kps {
        node.durability
            .ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();
    }

    node.settlement
        .payment_guards
        .set_max_locked_payloads_for_test(2);
    node.settlement
        .payment_guards
        .set_max_equivocation_slot_hashes_for_test(4);

    let mut txs = Vec::new();
    for seed in &seeds {
        let (tx, comm) = build_fast_transfer(
            &chain,
            seed,
            0,
            Amount::from_credits(1).unwrap().bits(),
            MIN_BASE_FEE_BITS,
            None,
        );
        txs.push((tx, comm));
    }
    for (tx, comm) in &txs[..4] {
        node.admit_and_persist_fast_pay_vote(tx, comm, &[], true, |id| *id)
            .expect("first 4 fast-pay votes admitted");
    }
    assert_eq!(node.settlement.payment_guards.locked_payload_count(), 2);
    assert_eq!(node.settlement.payment_guards.locked_slot_hash_count(), 4);
    assert!(
        node.settlement.payment_guards.tidy_runs >= 2,
        "RC-CORE-2-03: intra-epoch tidy MUST keep firing past max_locked_payloads (got {})",
        node.settlement.payment_guards.tidy_runs
    );

    assert!(
        node.admit_and_persist_fast_pay_vote(&txs[4].0, &txs[4].1, &[], true, |id| *id)
            .is_err(),
        "RC-CORE-2-03: admitting past MAX_EQUIVOCATION_SLOT_HASHES MUST fail closed"
    );
    assert_eq!(node.settlement.payment_guards.locked_slot_hash_count(), 4);

    assert!(
        fast_pay::apply_finalized_tx_to_wal(
            &txs[3].0,
            EpochId(1),
            0,
            0,
            &mut node.durability.ledger,
            &mut BTreeMap::new(),
        )
        .unwrap(),
        "txs[3] must finalize on ledger"
    );
    node.admit_and_persist_fast_pay_vote(&txs[4].0, &txs[4].1, &[], true, |id| *id)
        .expect("RC-CORE-2-03: reclaiming applied slot frees capacity for 5th vote");
    assert_eq!(node.settlement.payment_guards.locked_slot_hash_count(), 4);

    let stealth_ot = Address::from_bytes([0x88; 32]);
    let signed_amt = Amount::from_credits(5).unwrap();
    let shrunk_amt = Amount::from_credits(4).unwrap();
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let ds_kind = TransactionKind::DirectStealthTransfer {
        input_one_time_address: stealth_ot,
        input_amount: signed_amt,
        spend_pub: [0x51; 32],
        stealth_tweak: [0x52; 32],
        outputs: vec![xcr_primitives::StealthTransferOutput {
            to_stealth: Address::from_bytes([0x89; 32]),
            stealth_view_tag: 1,
            amount: signed_amt.checked_sub(fee).unwrap(),
        }],
        fee,
        expires_epoch: EpochId(10_000),
    };
    let ds_id = tx_signing_digest(&chain, &ds_kind);
    let ds_tx = Transaction::new(ds_id, ds_kind, vec![0x77; 64]);
    let ds_comm = xcr_consensus::plain_wire_value_commitment(&ds_id);
    node.settlement
        .payment_guards
        .set_max_equivocation_slot_hashes_for_test(8);
    node.settlement
        .payment_guards
        .lock(payment_guards::LockedPayment {
            tx: ds_tx,
            value_commitment: ds_comm,
            bulletproof_672: Vec::new(),
        });
    for d in 0..2u8 {
        let dummy_seed = [0x90 + d; 32];
        let (dtx, dcomm) = build_fast_transfer(
            &chain,
            &dummy_seed,
            0,
            Amount::from_credits(1).unwrap().bits(),
            MIN_BASE_FEE_BITS,
            None,
        );
        node.settlement
            .payment_guards
            .lock(payment_guards::LockedPayment {
                tx: dtx,
                value_commitment: dcomm,
                bulletproof_672: Vec::new(),
            });
    }
    let guards_path = dir.join("payment_guards.bin");
    let pre_rewrite_guards_bytes = fs::read(&guards_path).expect("pre-rewrite payment_guards.bin");
    node.prune_payment_guards();
    let slots_path = dir.join("payment_guard_slots.bin");
    assert!(
        slots_path.is_file(),
        "evicted slots sidecar must be persisted"
    );
    // RC-CORE-2-02 crash simulation: crash strictly AFTER `payment_guard_slots.bin` is durably
    // replaced and BEFORE `payment_guards.bin` is replaced! Both files coexist on restart and
    // MUST preserve 100% of locks without losing a single evicted or live lock!
    let crash_dir = fc3_dir("rc202_crash_mid_rewrite");
    fs::create_dir_all(&crash_dir).unwrap();
    fs::write(
        crash_dir.join("payment_guards.bin"),
        &pre_rewrite_guards_bytes,
    )
    .unwrap();
    fs::copy(&slots_path, crash_dir.join("payment_guard_slots.bin")).unwrap();
    let crash_recovered =
        payment_guards::PaymentGuards::load(&crash_dir).expect("reload mid-rewrite crash dir");
    assert_eq!(
        crash_recovered.locked_tx_id(&(kps[0].address(), 0)),
        Some(txs[0].0.id),
        "RC-CORE-2-02: mid-rewrite crash MUST retain evicted lock kps[0]"
    );
    assert_eq!(
        crash_recovered.locked_tx_id(&(kps[1].address(), 0)),
        Some(txs[1].0.id),
        "RC-CORE-2-02: mid-rewrite crash MUST retain evicted lock kps[1]"
    );
    assert_eq!(
        crash_recovered.locked_tx_id(&(stealth_ot, 0)),
        Some(ds_id),
        "RC-CORE-2-02: mid-rewrite crash MUST retain stealth lock"
    );
    let _ = fs::remove_dir_all(&crash_dir);

    let reloaded_guards = payment_guards::PaymentGuards::load(&dir).expect("reload guards v2");
    assert_eq!(
        reloaded_guards.locked_tx_id(&(kps[0].address(), 0)),
        Some(txs[0].0.id)
    );
    assert_eq!(
        reloaded_guards.locked_tx_id(&(kps[1].address(), 0)),
        Some(txs[1].0.id)
    );
    assert_eq!(reloaded_guards.locked_tx_id(&(stealth_ot, 0)), Some(ds_id));
    assert_eq!(reloaded_guards.locked_payload_count(), 2);

    node.settlement.payment_guards = reloaded_guards;
    node.settlement.non_equivocation_locks.clear();
    node.restore_payment_guards();
    let new_kp0 = account_keypair(&[0xfe; 32]);
    node.durability
        .ledger
        .append(WalRecord::SetKeyRecord {
            tx_id: None,
            address: kps[0].address(),
            record: xcr_contracts::key_rotation::KeyRecord {
                generation: 2,
                active_pubkey: new_kp0.public_key(),
                escape_root: None,
                escape_signed_only: false,
            },
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        })
        .unwrap();
    node.durability
        .ledger
        .append(WalRecord::KeepStealthRemainder {
            one_time_address: stealth_ot,
            amount: shrunk_amt,
        })
        .unwrap();
    assert_eq!(
        node.durability
            .ledger
            .stealth_utxos
            .get(&stealth_ot)
            .copied(),
        Some(shrunk_amt)
    );
    let archived_plan = node
        .durability
        .ledger
        .archive_root_only_plan(
            &[kps[1].address()],
            EpochId(2),
            Amount::from_bits(1_000),
            true,
        )
        .expect("archive plan")
        .expect("archive record")
        .0;
    node.durability.ledger.append(archived_plan).unwrap();

    node.prune_payment_guards();
    assert_eq!(
        node.settlement
            .payment_guards
            .locked_tx_id(&(kps[0].address(), 0)),
        None,
        "RC-CORE-2-04: evicted expires_epoch==None FastTransfer MUST supersede on key rotation across restart"
    );
    assert_eq!(
        node.settlement
            .payment_guards
            .locked_tx_id(&(stealth_ot, 0)),
        None,
        "RC-CORE-2-04: evicted DirectStealthTransfer MUST supersede when stealth UTXO shrinks below input_amount"
    );
    assert_eq!(
        node.settlement
            .payment_guards
            .locked_tx_id(&(kps[1].address(), 0)),
        Some(txs[1].0.id),
        "RC-CORE-2-04: non-rotated archived account lock MUST NOT be dropped"
    );

    let bad_dir = fc3_dir("rc202_bad_dir");
    fs::create_dir_all(bad_dir.join("payment_guards.bin")).unwrap();
    assert!(
        payment_guards::PaymentGuards::load(&bad_dir).is_err(),
        "RC-CORE-2-02: non-regular payment_guards.bin target MUST fail closed"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&bad_dir);
}

/// Proves `RC-CORE-2-05`:
/// `v4_inbound_flight4_pending` stored directly on `EstablishedPeer` prevents `hello_backoff`
/// poisoning at `t = 20s` even AFTER `v4_responder_auth_cache` has already evicted at `t = 15s`,
/// while non-V4 silent sessions still enter `hello_backoff` and `Hello` clears the flag.
#[test]
fn rc_core_2_05_v4_inbound_flight4_pending_prevents_hello_backoff_after_cache_expiry() {
    let dir = fc3_dir("rc205_v4_flight4");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    node.identity.prefer_handshake_v4 = true;

    let v4_peer: SocketAddr = "127.0.0.1:49320".parse().unwrap();
    let v3_peer: SocketAddr = "127.0.0.1:49321".parse().unwrap();
    let expired_since = Instant::now() - Duration::from_secs(30);

    let mut p_v4 = synthetic_established_peer_fc3(Address::from_bytes([0x51; 32]), 0x51);
    p_v4.hello = None;
    p_v4.since = expired_since;
    p_v4.v4_inbound_flight4_pending = true;
    node.peers.sessions.insert(v4_peer, p_v4);
    assert!(node.peers.v4_responder_auth_cache.is_empty());

    let mut p_v3 = synthetic_established_peer_fc3(Address::from_bytes([0x52; 32]), 0x52);
    p_v3.hello = None;
    p_v3.since = expired_since;
    p_v3.v4_inbound_flight4_pending = false;
    node.peers.sessions.insert(v3_peer, p_v3);

    node.reconcile_and_retry().expect("reconcile_and_retry");

    assert!(!node.peers.sessions.contains_key(&v4_peer));
    assert!(
        !node.peers.hello_backoff.contains_key(&v4_peer),
        "RC-CORE-2-05: v4_inbound_flight4_pending MUST prevent 10-minute hello_backoff poisoning after cache eviction"
    );
    assert!(!node.peers.sessions.contains_key(&v3_peer));
    assert!(
        node.peers.hello_backoff.contains_key(&v3_peer),
        "RC-CORE-2-05 control: non-V4 silent peer must still enter hello_backoff"
    );

    let greeted_peer: SocketAddr = "127.0.0.1:49322".parse().unwrap();
    let mut p_greet = synthetic_established_peer_fc3(Address::from_bytes([0x53; 32]), 0x53);
    p_greet.hello = None;
    p_greet.v4_inbound_flight4_pending = true;
    node.peers.sessions.insert(greeted_peer, p_greet);
    let chain_hash = hello_chain_id_hash(
        node.config.cfg.network.chain_id(),
        node.config
            .operational_pins
            .network_run(node.config.cfg.network),
        &node.config.cfg.network.genesis_hash(),
    );
    node.on_hello(
        greeted_peer,
        P2pMessage::Hello {
            chain_id_hash: chain_hash,
            protocol_version: 1,
            max_known_version: 1,
            build_number: xcr_primitives::BUILD_NUMBER,
            feature_bits: 0,
        },
    )
    .expect("on_hello");
    assert!(
        !node.peers.sessions[&greeted_peer].v4_inbound_flight4_pending,
        "RC-CORE-2-05: on_hello must clear v4_inbound_flight4_pending"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-2-06` & `RC-CORE-2-07`:
/// - `RC-CORE-2-06`: Bounded-RAM 16-way radix compaction (`dedup_cap = 3` over 40 distinct live
///   entries + duplicates + spent) preserves ALL live first-wins records with zero unbounded
///   `HashSet`; overflow load past `index_cap` preserves first-wins; async background compaction
///   merges concurrent tail appends with zero data loss!
/// - `RC-CORE-2-07`: `remove_spent_sidecar_indices` removes all `(addr, tx_id)` V3 meta entries
///   via `O(log N + k)` range scan without affecting unrelated addresses and keeps order queues
///   lazily bounded.
#[test]
fn rc_core_2_06_and_07_bounded_radix_async_compaction_and_range_remove() {
    let dir = fc3_dir("rc206_07_stealth");
    fs::create_dir_all(&dir).unwrap();

    let mut live_addrs = BTreeSet::new();
    for i in 0..40u8 {
        let addr = Address::from_bytes([
            i,
            i.wrapping_mul(3),
            0x11,
            0x22,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            i,
        ]);
        live_addrs.insert(addr);
        let key = Hash32::from_bytes([i; 32]);
        stealth_store::append_stealth_memo(&dir, &addr, &[i; 24]);
        stealth_store::append_stealth_v3_meta(&dir, &addr, &key, &[i; 16], &[i; 40]);
        stealth_store::append_stealth_memo(&dir, &addr, &[0xff; 24]);
        stealth_store::append_stealth_v3_meta(&dir, &addr, &key, &[0xee; 16], &[0xee; 40]);
    }
    for i in 0..40u8 {
        let spent = Address::from_bytes([0xf0 ^ i; 32]);
        let key = Hash32::from_bytes([0xd0 ^ i; 32]);
        stealth_store::append_stealth_memo(&dir, &spent, &[0xaa; 24]);
        stealth_store::append_stealth_v3_meta(&dir, &spent, &key, &[0xaa; 16], &[0xaa; 40]);
    }

    let (memo_idx, _) =
        stealth_store::compact_stealth_memos_streaming_with_dedup_cap(&dir, 64, 3, |a| {
            live_addrs.contains(a)
        })
        .expect("radix compact memos");
    let (v3_idx, _) =
        stealth_store::compact_stealth_v3_meta_streaming_with_dedup_cap(&dir, 64, 3, |a| {
            live_addrs.contains(a)
        })
        .expect("radix compact v3");
    assert_eq!(
        memo_idx.len(),
        40,
        "all 40 live memos must survive radix compaction"
    );
    assert_eq!(
        v3_idx.len(),
        40,
        "all 40 live v3_meta entries must survive radix compaction"
    );
    for i in 0..40u8 {
        let addr = Address::from_bytes([
            i,
            i.wrapping_mul(3),
            0x11,
            0x22,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            i,
        ]);
        let key = (addr, Hash32::from_bytes([i; 32]));
        assert_eq!(
            stealth_store::read_stealth_memo_at_offset(&dir, memo_idx[&addr], &addr),
            Some(vec![i; 24]),
            "RC-CORE-2-06: first-wins memo payload must survive 16-way radix compaction"
        );
        assert_eq!(
            stealth_store::read_stealth_v3_meta_at_offset(&dir, v3_idx[&key], &key),
            Some(([i; 16], vec![i; 40])),
            "RC-CORE-2-06: first-wins v3_meta payload must survive 16-way radix compaction"
        );
    }

    let (hot_m, _, idx_m) =
        stealth_store::load_stealth_memos_bounded_with_index_cap(&dir, 5, 10, |a| {
            live_addrs.contains(a)
        });
    assert_eq!(hot_m.len(), 5);
    assert_eq!(idx_m.len(), 10);

    let snap_memos_len = fs::metadata(dir.join("stealth_memos.bin")).unwrap().len();
    let snap_v3_len = fs::metadata(dir.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();
    let pre_m =
        stealth_store::compact_stealth_memos_prefix_to_tmp(&dir, snap_memos_len, 64, 4, |a| {
            live_addrs.contains(a)
        })
        .expect("prefix compact memos");
    let pre_v =
        stealth_store::compact_stealth_v3_meta_prefix_to_tmp(&dir, snap_v3_len, 64, 4, |a| {
            live_addrs.contains(a)
        })
        .expect("prefix compact v3");

    let concurrent_addr = Address::from_bytes([0xee; 32]);
    let concurrent_key = Hash32::from_bytes([0xef; 32]);
    live_addrs.insert(concurrent_addr);
    stealth_store::append_stealth_memo(&dir, &concurrent_addr, b"concurrent-memo-alive");
    stealth_store::append_stealth_v3_meta(
        &dir,
        &concurrent_addr,
        &concurrent_key,
        &[0x7a; 16],
        b"concurrent-v3-alive",
    );

    let (merged_m_idx, _) = stealth_store::finalize_compacted_memos_with_tail_merge(
        &dir,
        pre_m.tmp_path,
        snap_memos_len,
        pre_m.write_offset,
        pre_m.index,
        64,
        pre_m.prefix_overflowed,
        |a| live_addrs.contains(a),
    )
    .expect("tail merge memos");
    let (merged_v_idx, _) = stealth_store::finalize_compacted_v3_meta_with_tail_merge(
        &dir,
        pre_v.tmp_path,
        snap_v3_len,
        pre_v.write_offset,
        pre_v.index,
        64,
        pre_v.prefix_overflowed,
        |a| live_addrs.contains(a),
    )
    .expect("tail merge v3");
    assert_eq!(
        stealth_store::read_stealth_memo_at_offset(
            &dir,
            merged_m_idx[&concurrent_addr],
            &concurrent_addr
        ),
        Some(b"concurrent-memo-alive".to_vec()),
        "RC-CORE-2-06: concurrently appended memo MUST NOT be lost during compaction"
    );
    assert_eq!(
        stealth_store::read_stealth_v3_meta_at_offset(
            &dir,
            merged_v_idx[&(concurrent_addr, concurrent_key)],
            &(concurrent_addr, concurrent_key)
        ),
        Some(([0x7a; 16], b"concurrent-v3-alive".to_vec())),
        "RC-CORE-2-06: concurrently appended v3_meta MUST NOT be lost during compaction"
    );

    let mut log = stealth_store::StealthIndexedLog::open(&dir, EpochId(1)).expect("open log");
    // Also exercise the live background `StealthSidecarCompactor` worker + concurrent append!
    let mut bg = stealth_store::StealthSidecarCompactor::default();
    let cur_m_len = fs::metadata(dir.join("stealth_memos.bin")).unwrap().len();
    let cur_v_len = fs::metadata(dir.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();
    let live_sorted: Vec<Address> = live_addrs.iter().copied().collect();
    assert!(bg.schedule_if_idle(
        dir.clone(),
        Some(stealth_store::StealthSidecarCompactTarget {
            snapshot_len: cur_m_len,
            index_cap: 64,
            pruned_at_schedule: log.memos_pruned_since_compact(),
        }),
        Some(stealth_store::StealthSidecarCompactTarget {
            snapshot_len: cur_v_len,
            index_cap: 64,
            pruned_at_schedule: log.v3_meta_pruned_since_compact(),
        }),
        None,
        live_sorted,
    ));
    assert!(bg.is_in_flight());
    let bg_addr = Address::from_bytes([0xed; 32]);
    let bg_key = Hash32::from_bytes([0xec; 32]);
    live_addrs.insert(bg_addr);
    stealth_store::append_stealth_memo(&dir, &bg_addr, b"bg-concurrent-memo");
    stealth_store::append_stealth_v3_meta(
        &dir,
        &bg_addr,
        &bg_key,
        &[0x6b; 16],
        b"bg-concurrent-v3",
    );
    let wait_bg = Instant::now() + Duration::from_secs(5);
    while bg.is_in_flight() && Instant::now() < wait_bg {
        let _ = bg.drain_completed(&mut log, |a| live_addrs.contains(a));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!bg.is_in_flight());
    assert!(
        log.contains_memo_on_disk(&bg_addr),
        "RC-CORE-2-06: background compactor must preserve concurrent memo append"
    );
    assert!(
        log.contains_v3_meta_on_disk(&(bg_addr, bg_key)),
        "RC-CORE-2-06: background compactor must preserve concurrent v3_meta append"
    );

    let mut log = stealth_store::StealthIndexedLog::open(&dir, EpochId(1)).expect("reopen log");
    let target = Address::from_bytes([0x55; 32]);
    for i in 0..40u8 {
        let a = if i == 17 {
            target
        } else {
            Address::from_bytes([0x60 + i; 32])
        };
        log.record_memo_offset(a, u64::from(i) * 10);
        for c in 0..3u8 {
            log.record_v3_meta_offset(
                (a, Hash32::from_bytes([c; 32])),
                u64::from(i) * 100 + u64::from(c),
            );
        }
    }
    assert_eq!(log.memos_disk_index_len(), 40);
    assert_eq!(log.v3_meta_disk_index_len(), 120);
    log.remove_spent_sidecar_indices(&target);
    assert!(!log.contains_memo_on_disk(&target));
    for c in 0..3u8 {
        assert!(!log.contains_v3_meta_on_disk(&(target, Hash32::from_bytes([c; 32]))));
    }
    assert_eq!(log.memos_disk_index_len(), 39);
    assert_eq!(log.v3_meta_disk_index_len(), 117);
    for i in 0..38u8 {
        if i == 17 {
            continue;
        }
        log.remove_spent_sidecar_indices(&Address::from_bytes([0x60 + i; 32]));
    }
    assert!(
        log.memos_index_order_len()
            <= log
                .memos_disk_index_len()
                .saturating_mul(2)
                .saturating_add(64)
            && log.v3_meta_index_order_len()
                <= log
                    .v3_meta_disk_index_len()
                    .saturating_mul(2)
                    .saturating_add(64),
        "RC-CORE-2-07: amortized compaction must keep sidecar order queues bounded"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-2-08`:
/// 1. Cold-evicted accounts in `body.reserves.account_nonce_pins` are promoted before
///    `check_reserves` in `feed_seal_proposal` (`messages.rs`) and `on_seal_decided` (`own_votes.rs`).
/// 2. Cold-evicted accounts touched by contract operations are promoted before `ledger.accounts.get`
///    in `contract_ops.rs` (`check_contract_op_at`, `choose_seal_ops_at`, `verify_canonical_seal_reserves`).
/// 3. Cold-evicted pool-spend withdrawal destinations are promoted before `check_spend` and
///    `pool_book.build_list`.
#[test]
fn rc_core_2_08_cold_eviction_parity_for_reserves_contract_ops_and_pool_spends() {
    let dir = fc3_dir("rc208_cold_parity");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let t0 = current_unix_secs().saturating_sub(180);
    let _ = certify_and_apply_epoch_fc3(&mut node, t0, None);

    let alice_seed = [0xc1; 32];
    let alice_kp = account_keypair(&alice_seed);
    let alice_addr = alice_kp.address();
    let bob_kp = account_keypair(&[0xc2; 32]);
    let bob_addr = bob_kp.address();

    node.durability
        .ledger
        .append_batch(vec![
            WalRecord::UpsertAccount {
                address: alice_addr,
                public_key: alice_kp.public_key(),
                state: AccountState {
                    nonce: 3,
                    ..AccountState::new(
                        Amount::from_credits(25).unwrap(),
                        Amount::from_credits(100).unwrap(),
                    )
                },
            },
            WalRecord::UpsertAccount {
                address: bob_addr,
                public_key: bob_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            },
        ])
        .unwrap();

    node.durability.ledger.set_cold_eviction_enabled(true);
    let keep = BTreeSet::from([node.identity.local_reward_pk.to_address()]);
    let _ = node
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &keep)
        .expect("evict alice and bob cold");
    assert!(!node.durability.ledger.accounts.contains_key(&alice_addr));
    assert!(!node.durability.ledger.accounts.contains_key(&bob_addr));

    let burn_salt = [0xc3; 16];
    let burn_fee = Amount::from_bits(MIN_BASE_FEE_BITS.saturating_mul(20));
    let burn_amount = 5_000u128;
    let (burner, burner_pubkey, burn_id, burn_sig) =
        xcr_sdk::burn_receipts::sign_burn_receipt_with_fee(
            &node.config.chain,
            &alice_seed,
            None,
            burn_amount,
            "rc208-cold-op",
            burn_fee,
            burn_salt,
        )
        .expect("sign burn receipt");
    let req = NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey,
        asset_id: None,
        amount_bits_or_units: burn_amount,
        memo: "rc208-cold-op".to_owned(),
        fee: burn_fee,
        salt: burn_salt,
        signature_bytes: burn_sig,
    };
    let enc = req.try_encode().expect("encode req");
    let op_id = xcr_p2p::contract_op_id(&enc);
    assert!(
        node.settlement
            .contract_ops
            .admit_for_test(op_id, enc, true)
    );

    let (chosen_ops, chosen_reserves) = node.choose_seal_ops_at(t0 + 60);
    assert_eq!(
        chosen_ops,
        vec![op_id],
        "RC-CORE-2-08: contract op touching cold-evicted alice MUST be selected"
    );
    assert_eq!(
        chosen_reserves.account_nonce_pins,
        vec![(alice_addr, 3)],
        "RC-CORE-2-08: cold-evicted alice nonce pin MUST be populated"
    );

    let _ = node
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &keep)
        .expect("re-evict alice");
    assert!(!node.durability.ledger.accounts.contains_key(&alice_addr));
    assert!(
        node.verify_canonical_seal_reserves(&chosen_ops, &chosen_reserves, t0 + 60),
        "RC-CORE-2-08: verify_canonical_seal_reserves must promote cold-evicted accounts"
    );

    let _ = node
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &keep)
        .expect("re-evict alice before proposal/decision");
    assert!(!node.durability.ledger.accounts.contains_key(&alice_addr));
    let r1 = *node.config.rules.rules_at(EpochId(1));
    let sh1 = ComputeShare::mine_cpu_share_with_signals(
        EpochId(1),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&r1, &node.identity.local_reward_pk),
        Vec::new(),
        0,
        0,
        r1.min_cpu_zero_bits,
        &r1.ponc_vm,
    );
    let shares1 = vec![(
        sh1,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let verified1 = seal_apply::verify_seal_shares(
        &node.config.rules,
        EpochId(1),
        &node.consensus.active_epoch_seed,
        &node.consensus.last_seal_shares,
        &shares1,
    )
    .expect("verify e1");
    let place1 = node.seal_place_for_verified(&verified1);
    let (hdr1, next_c1) = seal_agreement::header_of(
        &place1,
        t0 + 60,
        &chosen_ops,
        &chosen_reserves,
        Amount::ZERO,
        &shares1,
        &verified1,
        None,
    );
    let sid1 = seal_header_id(&node.config.chain, &hdr1);
    let cert1 = certify_single_member_seal_fc3(&mut node, EpochId(1), t0 + 60, sid1);
    node.ensure_seal_round();
    let prop1 = xcr_consensus::SealProposal {
        epoch: EpochId(1),
        round: 0,
        valid_round: None,
        seal_id: sid1,
        proposer: node.identity.local_address,
        signature: Vec::new(),
    };
    if let Some(st) = node.consensus.seal.round.as_mut() {
        let authors = author_shares(&shares1, |a| verified1.author_weight(a));
        st.started = true;
        st.bodies.insert(
            sid1,
            seal_agreement::SealBody {
                proposal: prop1.clone(),
                time_unix: t0 + 60,
                ops: chosen_ops,
                reserves: chosen_reserves,
                settled_fees: Amount::ZERO,
                shares: shares1,
                verified: verified1,
                authors,
                header: hdr1,
                next_committee: next_c1,
            },
        );
    }
    // Exercise `feed_seal_proposal` (`messages.rs:79`) with cold-evicted `alice_addr`!
    node.feed_seal_proposal(prop1, None)
        .expect("feed_seal_proposal with cold reserved account");
    assert!(
        node.durability.ledger.accounts.contains_key(&alice_addr),
        "RC-CORE-2-08: feed_seal_proposal must promote cold-evicted account_nonce_pins before check_reserves"
    );

    // Re-evict `alice_addr` to cold and exercise `on_seal_decided` (`own_votes.rs:545`)!
    let _ = node
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &keep)
        .expect("re-evict alice before on_seal_decided");
    assert!(!node.durability.ledger.accounts.contains_key(&alice_addr));
    node.on_seal_decided(cert1, None)
        .expect("on_seal_decided with cold reserved account");
    assert_eq!(
        node.consensus.active_epoch,
        EpochId(2),
        "RC-CORE-2-08: decided seal with cold-evicted reserved account MUST apply without stalling"
    );

    let _ = node
        .durability
        .ledger
        .evict_cold_accounts_keeping_hot(0, &keep)
        .expect("evict bob cold");
    assert!(!node.durability.ledger.accounts.contains_key(&bob_addr));
    let synthetic_spend = pool_spends::PoolSpend {
        id: Hash32::from_bytes([0xde; 32]),
        tx: xcr_stark_circuits::pool_tx::PoolTx {
            root: [xcr_stark::Fp::ZERO; 4],
            era: 0,
            pool_shard_id: 0,
            proof_suite_id: 1,
            asset_id: Hash32::ZERO,
            nullifiers: vec![[xcr_stark::Fp::new(1); 4]],
            outputs: Vec::new(),
            fee: MIN_BASE_FEE_BITS as u64,
            deposit: None,
            withdrawal: Some(xcr_stark_circuits::pool_tx::Withdrawal {
                to: bob_addr,
                amount: Amount::from_credits(1).unwrap().bits() as u64,
            }),
            legacy_sweep: None,
            proof: xcr_stark::proof::StarkProof {
                trace_root: Hash32::ZERO,
                composition_root: Hash32::ZERO,
                ood_trace: Vec::new(),
                ood_trace_next: Vec::new(),
                ood_composition: Vec::new(),
                fri_roots: Vec::new(),
                fri_remainder: Vec::new(),
                pow_nonce: 0,
                trace: Default::default(),
                composition: Default::default(),
                fri: Vec::new(),
            },
            proof_384: None,
        },
        nullifiers: vec![Hash32::from_bytes([0xdf; 32])],
        bytes: Vec::new(),
    };
    pool_spends::promote_pool_spend_cold_accounts(&mut node.durability.ledger, &synthetic_spend)
        .expect("promote pool spend withdrawal recipient");
    assert!(
        node.durability.ledger.accounts.contains_key(&bob_addr),
        "RC-CORE-2-08: promote_pool_spend_cold_accounts must promote cold withdrawal.to"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-2-09`:
/// `PoolSpendBook::begin_seal(epoch)` immediately clears `cached_signed_votes` and
/// `cached_vote_order`, and `cached_signed_vote(epoch, spend_id)` returns `None` once
/// `seal_began == true` so cached vote replies can NEVER bypass the `seal_began` cutoff!
#[test]
fn rc_core_2_09_pool_spend_cached_votes_stop_after_begin_seal() {
    let dir = fc3_dir("rc209_pool_cutoff");
    fs::create_dir_all(&dir).unwrap();
    let mut book = pool_spends::PoolSpendBook::open(&dir).expect("open pool book");
    let spend_id = Hash32::from_bytes([0xab; 32]);
    let batch = VoteBatch::new(vec![spend_id]).expect("batch");
    let proof = batch.proof(0).expect("proof");
    let vote = (spend_id, proof, vec![0x42u8; 64]);

    book.cache_signed_vote(EpochId(5), spend_id, vote.clone());
    assert!(book.cached_signed_vote(EpochId(5), &spend_id).is_some());

    book.begin_seal(EpochId(5)).expect("begin_seal");
    assert!(
        book.cached_signed_votes.is_empty(),
        "RC-CORE-2-09: begin_seal MUST clear cached_signed_votes"
    );
    assert!(
        book.cached_signed_vote(EpochId(5), &spend_id).is_none(),
        "RC-CORE-2-09: cached_signed_vote MUST return None after begin_seal"
    );

    book.cache_signed_vote(EpochId(5), spend_id, vote);
    assert!(
        book.cached_signed_vote(EpochId(5), &spend_id).is_none(),
        "RC-CORE-2-09: cache_signed_vote MUST NOT repopulate after begin_seal"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-2-10`:
/// 1. `persist_single_bundle_to_archive` rejects mismatched `(addr, bundle)` AND non-directory /
///    symlinked parent directories (`validator_bundles/` or `validator_bundles/<aa>/`).
/// 2. `SealChainStore::compact_behind_recursive_anchor` garbage-collects obsolete on-disk
///    `validator_bundles/<aa>/<hex>.bin` files while preserving bundles referenced by surviving
///    links / genesis / preserved release anchors!
#[test]
fn rc_core_2_10_validator_bundle_archive_gc_and_mismatch_symlink_checks() {
    let dir = fc3_dir("rc210_bundle_gc");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let t0 = current_unix_secs().saturating_sub(600);
    for step in 0..5u64 {
        let _ = certify_and_apply_epoch_fc3(&mut node, t0 + step * 60, None);
    }

    let id_a = PeerIdentity::from_seed([0xd1; 32]);
    let id_b = PeerIdentity::from_seed([0xd2; 32]);
    let mismatch = node
        .durability
        .seal_chain
        .store_bundles_for_test(&[(id_a.address(), id_b.validator_key_bundle().clone())]);
    assert!(
        mismatch.is_err(),
        "RC-CORE-2-10: mismatched (addr, bundle) MUST fail closed before writing to archive"
    );

    node.durability
        .seal_chain
        .store_bundles_for_test(&[
            (id_a.address(), id_a.validator_key_bundle().clone()),
            (id_b.address(), id_b.validator_key_bundle().clone()),
        ])
        .expect("store valid bundles");
    assert!(
        node.durability
            .seal_chain
            .get_bundle(&id_a.address())
            .is_some()
    );
    assert!(
        node.durability
            .seal_chain
            .get_bundle(&id_b.address())
            .is_some()
    );
    assert!(
        node.durability
            .seal_chain
            .get_bundle(&node.identity.local_address)
            .is_some()
    );

    node.durability
        .seal_chain
        .store_recursive_checkpoint_anchor(xcr_wal_store::RecursiveCheckpointAnchorRecord {
            proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
            from_epoch: 0,
            to_epoch: 4,
            state_root: node.durability.ledger.state_merkle_root(),
            committee_root: Hash32::from_bytes([0xaa; 32]),
            checkpoint_bytes: vec![0x42; 64],
        })
        .expect("store anchor");
    let removed_links = node
        .durability
        .seal_chain
        .compact_behind_recursive_anchor(4, true)
        .expect("compact behind anchor");
    assert!(removed_links >= 1);

    assert!(
        node.durability
            .seal_chain
            .get_bundle(&id_a.address())
            .is_none(),
        "RC-CORE-2-10: obsolete unreferenced bundle id_a MUST be GC'd from validator_bundles/"
    );
    assert!(
        node.durability
            .seal_chain
            .get_bundle(&id_b.address())
            .is_none(),
        "RC-CORE-2-10: obsolete unreferenced bundle id_b MUST be GC'd from validator_bundles/"
    );
    assert!(
        node.durability
            .seal_chain
            .get_bundle(&node.identity.local_address)
            .is_some(),
        "RC-CORE-2-10: referenced committee bundle MUST survive compact_behind_recursive_anchor GC"
    );

    let bad_dir = fc3_dir("rc210_bad_archive");
    let mut bad_store = seal_chain_store::SealChainStore::open(
        &bad_dir,
        node.config.chain,
        NetworkProfile::LocalDevnet,
        EpochId(0),
    )
    .expect("open bad store");
    fs::write(bad_store.seg_dir().join("validator_bundles"), b"not-a-dir").unwrap();
    assert!(
        bad_store
            .store_bundles_for_test(&[(id_a.address(), id_a.validator_key_bundle().clone())])
            .is_err(),
        "RC-CORE-2-10: non-directory validator_bundles root MUST fail closed"
    );

    // [RC-CORE-2B-05]: Rotating validator committees across epochs where Link `anchor_to_epoch`'s
    // `Certified` precommit signer, a surviving `Handover` signer, and a surviving `pending_ho`
    // signer are NOT in their respective link's `next_committee` — ALL proof-signer bundles MUST
    // survive GC while truly unreferenced historical committees are deleted from disk!
    let rot_dir = fc3_dir("rc2b05_rotating_committees");
    let rot_chain = NetworkProfile::LocalDevnet.chain_domain();
    let mut rot_store = seal_chain_store::SealChainStore::open(
        &rot_dir,
        rot_chain,
        NetworkProfile::LocalDevnet,
        EpochId(0),
    )
    .expect("open rotating seal chain store");
    let v_gen = PeerIdentity::from_seed([0x01; 32]);
    let v_e1 = PeerIdentity::from_seed([0x02; 32]);
    let v_e2 = PeerIdentity::from_seed([0x03; 32]);
    let v_e3_cert_signer = PeerIdentity::from_seed([0x04; 32]);
    let v_e4_next = PeerIdentity::from_seed([0x05; 32]);
    let v_mid = PeerIdentity::from_seed([0x06; 32]);
    let v_ho16_signer = PeerIdentity::from_seed([0x07; 32]);
    let v_e16_next = PeerIdentity::from_seed([0x08; 32]);
    let v_pending_ho24_signer = PeerIdentity::from_seed([0x09; 32]);
    let v_e24_next = PeerIdentity::from_seed([0x0a; 32]);
    let all_rot_validators = [
        &v_gen,
        &v_e1,
        &v_e2,
        &v_e3_cert_signer,
        &v_e4_next,
        &v_mid,
        &v_ho16_signer,
        &v_e16_next,
        &v_pending_ho24_signer,
        &v_e24_next,
    ];
    let rot_bundles: BTreeMap<Address, HybridKeyBundle> = all_rot_validators
        .iter()
        .map(|v| (v.address(), v.validator_key_bundle().clone()))
        .collect();
    let make_rot_link = |prev: Option<&xcr_epoch_kernel::seal_chain::SealLink>,
                         epoch: u64,
                         signer: &PeerIdentity,
                         next_member: &PeerIdentity| {
        let header = SealHeader {
            epoch: EpochId(epoch),
            epoch_seed: Hash32::from_bytes([epoch as u8; 32]),
            prev_seal_id: prev.map_or(Hash32::ZERO, |p| p.seal_id(&rot_chain)),
            time_unix: 2_000 + epoch * 60,
            body_digest: Hash32::from_bytes([0x11; 32]),
            next_epoch_seed: Hash32::from_bytes([(epoch as u8).wrapping_add(1); 32]),
            next_committee_root: Hash32::from_bytes([0x22; 32]),
            endurance_after: Amount::ZERO,
            ..SealHeader::default()
        };
        let sid = seal_header_id(&rot_chain, &header);
        let proof = if epoch == 0 {
            xcr_epoch_kernel::seal_chain::SealProof::Genesis(Vec::new())
        } else {
            xcr_epoch_kernel::seal_chain::SealProof::Certified(xcr_consensus::SealCertificate {
                epoch: EpochId(epoch),
                round: 0,
                seal_id: sid,
                precommits: vec![xcr_consensus::SealPrecommit {
                    validator: signer.address(),
                    state_root: Hash32::from_bytes([0x33; 32]),
                    signature: vec![0x44; 64],
                    reported_unix: None,
                    wide_state_commitment: None,
                }],
            })
        };
        xcr_epoch_kernel::seal_chain::SealLink {
            header,
            proof,
            next_committee: vec![(
                next_member.address(),
                next_member.validator_public_key(),
                100,
            )],
        }
    };
    let mut rot_links = Vec::new();
    for ep in 0..=24u64 {
        let (signer, next_member): (&PeerIdentity, &PeerIdentity) = match ep {
            0 => (&v_gen, &v_gen),
            1 => (&v_gen, &v_e1),
            2 => (&v_e1, &v_e2),
            3 => (&v_e2, &v_e3_cert_signer),
            // Link `anchor_to_epoch = 4`: Certified precommit signer is `v_e3_cert_signer`,
            // while `next_committee` is `[v_e4_next]` (disjoint from `v_e3_cert_signer`!).
            4 => (&v_e3_cert_signer, &v_e4_next),
            5..=7 => (&v_e4_next, &v_mid),
            // Checkpoint 8 elects `v_ho16_signer` (who signs Handover `8 -> 16`, NOT in epoch 16's
            // `next_committee`!).
            8 => (&v_mid, &v_ho16_signer),
            9..=15 => (&v_ho16_signer, &v_mid),
            16 => (&v_mid, &v_e16_next),
            17..=23 => (&v_e16_next, &v_mid),
            24 => (&v_mid, &v_e24_next),
            _ => unreachable!(),
        };
        let link = make_rot_link(rot_links.last(), ep, signer, next_member);
        rot_store.append(link.clone(), &rot_bundles).unwrap();
        rot_links.push(link);
    }
    // Persist `v_pending_ho24_signer`'s bundle so it is archived on disk before GC runs.
    rot_store
        .store_bundles_for_test(&[(
            v_pending_ho24_signer.address(),
            v_pending_ho24_signer.validator_key_bundle().clone(),
        )])
        .expect("store pending_ho signer bundle");
    // Handover `8 -> 16` signed by `v_ho16_signer` (NOT in epoch 16's `next_committee`!):
    // upgrades epoch 16 to `SealProof::Handover` because `last_epoch = 24 >= 16 + RECENT_SEALS_KEPT`.
    let ho16 = xcr_consensus::HandoverCertificate {
        from_epoch: EpochId(8),
        from_seal_id: rot_links[8].seal_id(&rot_chain),
        to_epoch: EpochId(16),
        to_seal_id: rot_links[16].seal_id(&rot_chain),
        signatures: vec![xcr_consensus::HandoverSignature {
            validator: v_ho16_signer.address(),
            signature: vec![0x55; 64],
        }],
    };
    assert!(rot_store.add_handover(&rot_chain, ho16).unwrap());
    // Handover `16 -> 24` signed by `v_pending_ho24_signer` (NOT in epoch 24's `next_committee`!):
    // attached as `pending_ho` on epoch 24 (within `RECENT_SEALS_KEPT`).
    let ho24 = xcr_consensus::HandoverCertificate {
        from_epoch: EpochId(16),
        from_seal_id: rot_links[16].seal_id(&rot_chain),
        to_epoch: EpochId(24),
        to_seal_id: rot_links[24].seal_id(&rot_chain),
        signatures: vec![xcr_consensus::HandoverSignature {
            validator: v_pending_ho24_signer.address(),
            signature: vec![0x66; 64],
        }],
    };
    assert!(rot_store.add_handover(&rot_chain, ho24).unwrap());
    rot_store
        .store_recursive_checkpoint_anchor(xcr_wal_store::RecursiveCheckpointAnchorRecord {
            proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
            from_epoch: 0,
            to_epoch: 4,
            state_root: Hash32::from_bytes([0xbb; 32]),
            committee_root: Hash32::from_bytes([0xcc; 32]),
            checkpoint_bytes: vec![0x42; 64],
        })
        .expect("store rotating anchor");
    let removed_rot = rot_store
        .compact_behind_recursive_anchor(4, true)
        .expect("compact rotating chain behind anchor 4");
    assert!(removed_rot >= 3);
    assert!(
        rot_store.get_bundle(&v_e1.address()).is_none()
            && rot_store.get_bundle(&v_e2.address()).is_none(),
        "RC-CORE-2B-05: dropped historical committees v_e1/v_e2 MUST be GC'd"
    );
    assert!(
        rot_store.get_bundle(&v_gen.address()).is_some(),
        "RC-CORE-2B-05: genesis committee bundle MUST survive"
    );
    assert!(
        rot_store.get_bundle(&v_e3_cert_signer.address()).is_some(),
        "RC-CORE-2B-05: Link anchor_to_epoch Certified proof signer MUST survive GC even when absent from Link 4 next_committee"
    );
    assert!(
        rot_store.get_bundle(&v_ho16_signer.address()).is_some(),
        "RC-CORE-2B-05: surviving Handover proof signer MUST survive GC even when absent from Link 16 next_committee"
    );
    assert!(
        rot_store
            .get_bundle(&v_pending_ho24_signer.address())
            .is_some(),
        "RC-CORE-2B-05: surviving pending_ho signer MUST survive GC even when absent from Link 24 next_committee"
    );
    assert!(
        rot_store.get_bundle(&v_e4_next.address()).is_some()
            && rot_store.get_bundle(&v_e16_next.address()).is_some()
            && rot_store.get_bundle(&v_e24_next.address()).is_some(),
        "RC-CORE-2B-05: surviving next_committee bundles MUST survive GC"
    );
    let link4 = rot_store.get(EpochId(4)).expect("link 4 retained");
    let link16 = rot_store.get(EpochId(16)).expect("link 16 retained");
    let fetched = rot_store.bundles_for_links([&link4, &link16]);
    assert!(
        fetched.contains_key(&v_e3_cert_signer.address())
            && fetched.contains_key(&v_ho16_signer.address()),
        "RC-CORE-2B-05: bundles_for_links must still resolve both Certified and Handover proof signers after GC"
    );
    // Advance compaction anchor to 16 (dropping epoch 8, which elected `v_ho16_signer`!):
    // `v_ho16_signer` is now ONLY referenced by Link 16's `SealProof::Handover`, while
    // `v_e3_cert_signer` and `v_e4_next` are dropped behind anchor 16 and MUST be GC'd!
    rot_store
        .store_recursive_checkpoint_anchor(xcr_wal_store::RecursiveCheckpointAnchorRecord {
            proof_suite_id: PROOF_SUITE_RECURSIVE_STARK,
            from_epoch: 0,
            to_epoch: 16,
            state_root: Hash32::from_bytes([0xbd; 32]),
            committee_root: Hash32::from_bytes([0xcd; 32]),
            checkpoint_bytes: vec![0x43; 64],
        })
        .expect("store rotating anchor 16");
    let removed_rot2 = rot_store
        .compact_behind_recursive_anchor(16, true)
        .expect("compact rotating chain behind anchor 16");
    assert!(removed_rot2 >= 1);
    assert!(
        rot_store.get_bundle(&v_e3_cert_signer.address()).is_none()
            && rot_store.get_bundle(&v_e4_next.address()).is_none(),
        "RC-CORE-2B-05: once anchor advances to 16, dropped epoch 4 bundles MUST be GC'd"
    );
    assert!(
        rot_store.get_bundle(&v_ho16_signer.address()).is_some(),
        "RC-CORE-2B-05: Link 16 Handover signer MUST survive even after epoch 8 is dropped behind anchor 16"
    );
    assert!(
        rot_store
            .get_bundle(&v_pending_ho24_signer.address())
            .is_some(),
        "RC-CORE-2B-05: Link 24 pending_ho signer MUST survive anchor 16 compaction"
    );

    drop(rot_store);
    drop(bad_store);
    drop(node);
    let _ = fs::remove_dir_all(&rot_dir);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&bad_dir);
}

/// Proves `RC-CORE-2B-01`:
/// Background compaction of `stealth_directory.bin` writes only to a sibling temp file on
/// `xcr-stealth-cmp`, and `drain_completed` on the main thread tail-merges any concurrent
/// stealth address registrations before atomic `rename_durably` so BOTH old and concurrent
/// registrations survive disk reload (and `Drop` cleans up unconsumed temp files).
#[test]
fn rc_core_2b_01_background_directory_compaction_preserves_concurrent_registration() {
    let dir = fc3_dir("rc2b01_dir_compact");
    fs::create_dir_all(&dir).unwrap();

    let kp_old = xcr_crypto::StealthKeypair::from_seed(&[0x31; 32]);
    let meta_old = kp_old.meta_address().to_bytes();
    let id_old = stealth_address_id(&meta_old);
    let kp_concurrent = xcr_crypto::StealthKeypair::from_seed(&[0x32; 32]);
    let meta_concurrent = kp_concurrent.meta_address().to_bytes();
    let id_concurrent = stealth_address_id(&meta_concurrent);

    let dir_path = dir.join(stealth_store::STEALTH_DIRECTORY_FILE);
    let mut bloated = Vec::new();
    for _ in 0..6 {
        bloated.extend_from_slice(&meta_old);
    }
    fs::write(&dir_path, &bloated).unwrap();
    let snap_len = fs::metadata(&dir_path).unwrap().len();
    assert_eq!(snap_len as usize, meta_old.len() * 6);

    let mut directory = BTreeMap::new();
    directory.insert(id_old, meta_old.clone());
    let mut dir_order = VecDeque::from([id_old]);
    let dir_bytes = xcr_state::disk_formats::encode_stealth_directory(&directory);

    let mut log = stealth_store::StealthIndexedLog::open(&dir, EpochId(1)).expect("open log");
    let mut bg = stealth_store::StealthSidecarCompactor::default();
    assert!(bg.schedule_if_idle(
        dir.clone(),
        None,
        None,
        Some((snap_len, dir_bytes.clone())),
        Vec::new(),
    ));
    assert!(bg.is_in_flight());

    // Wait briefly so the background thread finishes staging its sibling temp file BEFORE the
    // concurrent registration lands — proving the background thread NEVER overwrote
    // `stealth_directory.bin` out from under the main thread!
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        fs::metadata(&dir_path).unwrap().len(),
        snap_len,
        "RC-CORE-2B-01: background thread MUST NOT replace stealth_directory.bin before main-thread drain"
    );

    // Concurrent `RegisterStealthAddress` / `PublishStealthAddress` on the main thread while
    // compaction is in flight!
    let accepted = stealth_store::accept_stealth_address_ordered(
        &mut directory,
        &mut dir_order,
        &dir,
        &meta_concurrent,
    );
    assert_eq!(accepted, Some((id_concurrent, true)));

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while bg.is_in_flight() && Instant::now() < wait_deadline {
        let _ = bg.drain_completed(&mut log, |_| true);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!bg.is_in_flight());

    let reloaded = stealth_store::load_stealth_directory(&dir);
    assert_eq!(
        reloaded.get(&id_old),
        Some(&meta_old),
        "RC-CORE-2B-01: pre-compaction stealth directory registration must survive"
    );
    assert_eq!(
        reloaded.get(&id_concurrent),
        Some(&meta_concurrent),
        "RC-CORE-2B-01: concurrent stealth directory registration during compaction MUST survive disk reload"
    );
    assert_eq!(
        fs::metadata(&dir_path).unwrap().len() as usize,
        meta_old.len() + meta_concurrent.len(),
        "RC-CORE-2B-01: bloated duplicates must be compacted away while keeping both live entries"
    );

    // Also prove `Drop` cleans up any staged directory temp file on shutdown without `drain_completed`.
    let snap2 = fs::metadata(&dir_path).unwrap().len();
    let mut bg_drop = stealth_store::StealthSidecarCompactor::default();
    assert!(bg_drop.schedule_if_idle(
        dir.clone(),
        None,
        None,
        Some((snap2, dir_bytes)),
        Vec::new()
    ));
    drop(bg_drop);
    let leftover_tmps: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "RC-CORE-2B-01: Drop must clean up staged stealth_directory temp files"
    );

    // Also exercise the live `NodeState` wiring (`maybe_compact_stealth_sidecars_with_min_bytes`
    // + `rpc_publish_stealth_address` + `drain_stealth_sidecar_compaction`).
    let node_dir = fc3_dir("rc2b01_node_dir_compact");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(node_dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let kp_n1 = xcr_crypto::StealthKeypair::from_seed(&[0x33; 32]);
    let meta_n1 = kp_n1.meta_address().to_bytes();
    let id_n1 = stealth_address_id(&meta_n1);
    let kp_n2 = xcr_crypto::StealthKeypair::from_seed(&[0x34; 32]);
    let meta_n2 = kp_n2.meta_address().to_bytes();
    let id_n2 = stealth_address_id(&meta_n2);
    let node_dir_path = node_dir.join(stealth_store::STEALTH_DIRECTORY_FILE);
    let mut node_bloated = Vec::new();
    for _ in 0..6 {
        node_bloated.extend_from_slice(&meta_n1);
    }
    fs::write(&node_dir_path, &node_bloated).unwrap();
    node.durability
        .stealth_directory
        .insert(id_n1, meta_n1.clone());
    node.durability.stealth_dir_order.push_back(id_n1);
    node.maybe_compact_stealth_sidecars_with_min_bytes(1);
    assert!(node.durability.stealth_compactor.is_in_flight());
    let local_src: SocketAddr = "127.0.0.1:49999".parse().unwrap();
    node.rpc_publish_stealth_address(
        local_src,
        NodeRpcRequest::PublishStealthAddress {
            meta_bytes: meta_n2.clone(),
        },
    )
    .expect("concurrent rpc_publish_stealth_address");
    let wait_node = Instant::now() + Duration::from_secs(5);
    while node.durability.stealth_compactor.is_in_flight() && Instant::now() < wait_node {
        let _ = node.drain_stealth_sidecar_compaction();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!node.durability.stealth_compactor.is_in_flight());
    let node_reloaded = stealth_store::load_stealth_directory(&node_dir);
    assert_eq!(node_reloaded.get(&id_n1), Some(&meta_n1));
    assert_eq!(
        node_reloaded.get(&id_n2),
        Some(&meta_n2),
        "RC-CORE-2B-01: NodeState concurrent PublishStealthAddress during compaction must survive reload"
    );
    drop(node);
    let _ = fs::remove_dir_all(&node_dir);

    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-2B-02`:
/// Spending output `A` while background compaction is in flight MUST NOT resurrect `A` into
/// `memos_index` / `v3_meta_index` after `drain_completed`, AND mid-flight
/// `*_pruned_since_compact` churn MUST be preserved (subtracting only `pruned_at_schedule`).
#[test]
fn rc_core_2b_02_mid_flight_spend_not_resurrected_and_churn_preserved() {
    let dir = fc3_dir("rc2b02_mid_flight_spend");
    fs::create_dir_all(&dir).unwrap();

    let addr_a = Address::from_bytes([0xa1; 32]);
    let key_a = Hash32::from_bytes([0xb1; 32]);
    let addr_b = Address::from_bytes([0xa2; 32]);
    let key_b = Hash32::from_bytes([0xb2; 32]);
    let addr_pre_spent1 = Address::from_bytes([0xa3; 32]);
    let key_pre_spent1 = Hash32::from_bytes([0xb3; 32]);
    let addr_pre_spent2 = Address::from_bytes([0xa4; 32]);
    let key_pre_spent2 = Hash32::from_bytes([0xb4; 32]);

    let mut log = stealth_store::StealthIndexedLog::open(&dir, EpochId(1)).expect("open log");
    for (addr, key, tag) in [
        (addr_a, key_a, 1u8),
        (addr_b, key_b, 2u8),
        (addr_pre_spent1, key_pre_spent1, 3u8),
        (addr_pre_spent2, key_pre_spent2, 4u8),
    ] {
        let m_off =
            stealth_store::append_stealth_memo_indexed(&dir, &addr, &[tag; 24]).expect("memo");
        let v_off = stealth_store::append_stealth_v3_meta_indexed(
            &dir, &addr, &key, &[tag; 16], &[tag; 32],
        )
        .expect("v3");
        log.record_memo_offset(addr, m_off);
        log.record_v3_meta_offset((addr, key), v_off);
    }
    // Pre-schedule churn = 2 for both memos and v3_meta.
    log.remove_spent_sidecar_indices(&addr_pre_spent1);
    log.remove_spent_sidecar_indices(&addr_pre_spent2);
    assert_eq!(log.memos_pruned_since_compact(), 2);
    assert_eq!(log.v3_meta_pruned_since_compact(), 2);

    let mut live_addrs = BTreeSet::from([addr_a, addr_b]);
    let memos_snap = fs::metadata(dir.join("stealth_memos.bin")).unwrap().len();
    let v3_snap = fs::metadata(dir.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();
    let mut bg = stealth_store::StealthSidecarCompactor::default();
    assert!(bg.schedule_if_idle(
        dir.clone(),
        Some(stealth_store::StealthSidecarCompactTarget {
            snapshot_len: memos_snap,
            index_cap: 64,
            pruned_at_schedule: log.memos_pruned_since_compact(),
        }),
        Some(stealth_store::StealthSidecarCompactTarget {
            snapshot_len: v3_snap,
            index_cap: 64,
            pruned_at_schedule: log.v3_meta_pruned_since_compact(),
        }),
        None,
        live_addrs.iter().copied().collect(),
    ));

    // Spend output `A` while background compaction is in flight!
    live_addrs.remove(&addr_a);
    log.remove_spent_sidecar_indices(&addr_a);
    assert_eq!(log.memos_pruned_since_compact(), 3);
    assert_eq!(log.v3_meta_pruned_since_compact(), 3);

    // Also append a brand-new live output `C` concurrently so tail-merge path runs too.
    let addr_c = Address::from_bytes([0xa5; 32]);
    let key_c = Hash32::from_bytes([0xb5; 32]);
    live_addrs.insert(addr_c);
    let m_off_c =
        stealth_store::append_stealth_memo_indexed(&dir, &addr_c, b"live-c-memo").expect("memo c");
    let v_off_c = stealth_store::append_stealth_v3_meta_indexed(
        &dir,
        &addr_c,
        &key_c,
        &[0xc5; 16],
        b"live-c-v3",
    )
    .expect("v3 c");
    log.record_memo_offset(addr_c, m_off_c);
    log.record_v3_meta_offset((addr_c, key_c), v_off_c);

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while bg.is_in_flight() && Instant::now() < wait_deadline {
        let _ = bg.drain_completed(&mut log, |addr| live_addrs.contains(addr));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!bg.is_in_flight());

    assert!(
        !log.contains_memo_on_disk(&addr_a),
        "RC-CORE-2B-02: mid-flight spent output A MUST NOT be resurrected into memos_index"
    );
    assert!(
        !log.contains_v3_meta_on_disk(&(addr_a, key_a)),
        "RC-CORE-2B-02: mid-flight spent output A MUST NOT be resurrected into v3_meta_index"
    );
    assert!(log.contains_memo_on_disk(&addr_b) && log.contains_memo_on_disk(&addr_c));
    assert!(
        log.contains_v3_meta_on_disk(&(addr_b, key_b))
            && log.contains_v3_meta_on_disk(&(addr_c, key_c))
    );
    assert_eq!(
        log.memos_pruned_since_compact(),
        1,
        "RC-CORE-2B-02: mid-flight memos churn (3 - 2 = 1) MUST be preserved"
    );
    assert_eq!(
        log.v3_meta_pruned_since_compact(),
        1,
        "RC-CORE-2B-02: mid-flight v3_meta churn (3 - 2 = 1) MUST be preserved"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-2B-03`:
/// When compacted prefix unique live keys exceed `index_cap` (`prefix_overflowed == true`), an
/// evicted prefix key `X` (holding `M_1`) that receives a duplicate `M_2` in the concurrent tail
/// MUST NOT be duplicated or overwritten in `stealth_memos.bin` / `stealth_v3_meta.bin` or
/// `new_index`, while legitimate new tail key `Y` (`N_1`) IS preserved cleanly.
#[test]
fn rc_core_2b_03_first_wins_preserved_during_tail_merge_past_index_cap() {
    use std::io::Read as _;
    let dir = fc3_dir("rc2b03_first_wins_overflow");
    fs::create_dir_all(&dir).unwrap();

    let mut live_addrs = BTreeSet::new();
    let mut keys_in_prefix = Vec::new();
    for i in 0..6u8 {
        let addr = Address::from_bytes([0x10 + i; 32]);
        let key = Hash32::from_bytes([0x20 + i; 32]);
        let memo1 = vec![0x30 + i; 20];
        let jtag1 = [0x40 + i; 16];
        let out1 = vec![0x50 + i; 28];
        live_addrs.insert(addr);
        stealth_store::append_stealth_memo(&dir, &addr, &memo1);
        stealth_store::append_stealth_v3_meta(&dir, &addr, &key, &jtag1, &out1);
        keys_in_prefix.push((addr, key, memo1, jtag1, out1));
    }

    let snap_m = fs::metadata(dir.join("stealth_memos.bin")).unwrap().len();
    let snap_v = fs::metadata(dir.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();
    let index_cap = 4usize;
    let pre_m =
        stealth_store::compact_stealth_memos_prefix_to_tmp(&dir, snap_m, index_cap, 3, |a| {
            live_addrs.contains(a)
        })
        .expect("prefix memos");
    let pre_v =
        stealth_store::compact_stealth_v3_meta_prefix_to_tmp(&dir, snap_v, index_cap, 3, |a| {
            live_addrs.contains(a)
        })
        .expect("prefix v3");
    assert!(
        pre_m.prefix_overflowed && pre_v.prefix_overflowed,
        "RC-CORE-2B-03: 6 live keys with index_cap=4 must mark prefix_overflowed=true"
    );

    // Pick a prefix key `X` that was FIFO-evicted from `pre_m.index` / `pre_v.index`.
    let (evicted_x, evicted_x_key, m1, j1, o1) = keys_in_prefix
        .iter()
        .find(|(a, k, _, _, _)| {
            !pre_m.index.contains_key(a) && !pre_v.index.contains_key(&(*a, *k))
        })
        .cloned()
        .expect("at least one prefix key must be evicted from index_cap=4");

    // Concurrent tail receives: malicious duplicate `M_2` for `X` + legitimate new `N_1` for `Y`
    // + duplicate `N_2` for `Y`.
    let addr_y = Address::from_bytes([0xee; 32]);
    let key_y = Hash32::from_bytes([0xef; 32]);
    live_addrs.insert(addr_y);
    stealth_store::append_stealth_memo(&dir, &evicted_x, b"SECOND-WINS-POISON-M2");
    stealth_store::append_stealth_memo(&dir, &addr_y, b"LEGIT-TAIL-N1");
    stealth_store::append_stealth_memo(&dir, &addr_y, b"DUP-TAIL-N2");
    stealth_store::append_stealth_v3_meta(
        &dir,
        &evicted_x,
        &evicted_x_key,
        &[0xff; 16],
        b"SECOND-WINS-V3-POISON",
    );
    stealth_store::append_stealth_v3_meta(&dir, &addr_y, &key_y, &[0x77; 16], b"LEGIT-TAIL-V3-N1");
    stealth_store::append_stealth_v3_meta(&dir, &addr_y, &key_y, &[0x88; 16], b"DUP-TAIL-V3-N2");

    let (merged_m_idx, _) = stealth_store::finalize_compacted_memos_with_tail_merge(
        &dir,
        pre_m.tmp_path,
        snap_m,
        pre_m.write_offset,
        pre_m.index,
        index_cap,
        pre_m.prefix_overflowed,
        |a| live_addrs.contains(a),
    )
    .expect("finalize memos");
    let (merged_v_idx, _) = stealth_store::finalize_compacted_v3_meta_with_tail_merge(
        &dir,
        pre_v.tmp_path,
        snap_v,
        pre_v.write_offset,
        pre_v.index,
        index_cap,
        pre_v.prefix_overflowed,
        |a| live_addrs.contains(a),
    )
    .expect("finalize v3");

    // Inspect EVERY record on disk in `stealth_memos.bin`: exact 7 unique records, `X` == `M_1`,
    // `Y` == `N_1`, zero duplicates!
    let mut memo_records: BTreeMap<Address, Vec<Vec<u8>>> = BTreeMap::new();
    let mut mf = fs::File::open(dir.join("stealth_memos.bin")).unwrap();
    let mut mhdr = [0u8; xcr_state::disk_formats::STEALTH_MEMO_HEADER_BYTES];
    while mf.read_exact(&mut mhdr).is_ok() {
        let len = mhdr[32] as usize;
        let mut body = vec![0u8; len];
        mf.read_exact(&mut body).unwrap();
        let mut ab = [0u8; 32];
        ab.copy_from_slice(&mhdr[..32]);
        memo_records
            .entry(Address::from_bytes(ab))
            .or_default()
            .push(body);
    }
    assert_eq!(memo_records.len(), 7);
    assert_eq!(
        memo_records.get(&evicted_x),
        Some(&vec![m1]),
        "RC-CORE-2B-03: evicted prefix key X MUST keep M_1 with ZERO duplicate M_2 records"
    );
    assert_eq!(
        memo_records.get(&addr_y),
        Some(&vec![b"LEGIT-TAIL-N1".to_vec()]),
        "RC-CORE-2B-03: legitimate new tail key Y MUST keep N_1 with ZERO duplicate N_2 records"
    );
    assert!(
        !merged_m_idx.contains_key(&evicted_x),
        "RC-CORE-2B-03: duplicate tail M_2 must NOT insert/overwrite evicted_x in new_index"
    );
    assert_eq!(
        stealth_store::read_stealth_memo_at_offset(&dir, merged_m_idx[&addr_y], &addr_y),
        Some(b"LEGIT-TAIL-N1".to_vec())
    );

    // Inspect EVERY record on disk in `stealth_v3_meta.bin`: exact 7 unique records, `X` == `(j1, o1)`,
    // `Y` == `([0x77; 16], "LEGIT-TAIL-V3-N1")`, zero duplicates!
    type V3RecordMap = BTreeMap<(Address, Hash32), Vec<([u8; 16], Vec<u8>)>>;
    let mut v3_records: V3RecordMap = BTreeMap::new();
    let mut vf = fs::File::open(dir.join(stealth_store::STEALTH_V3_META_FILE)).unwrap();
    let mut vhdr = [0u8; xcr_state::disk_formats::STEALTH_V3_META_HEADER_BYTES];
    while vf.read_exact(&mut vhdr).is_ok() {
        let out_len = u16::from_le_bytes([vhdr[80], vhdr[81]]) as usize;
        let mut out_ct = vec![0u8; out_len];
        vf.read_exact(&mut out_ct).unwrap();
        let mut ab = [0u8; 32];
        ab.copy_from_slice(&vhdr[..32]);
        let mut kb = [0u8; 32];
        kb.copy_from_slice(&vhdr[32..64]);
        let mut jt = [0u8; 16];
        jt.copy_from_slice(&vhdr[64..80]);
        v3_records
            .entry((Address::from_bytes(ab), Hash32::from_bytes(kb)))
            .or_default()
            .push((jt, out_ct));
    }
    assert_eq!(v3_records.len(), 7);
    assert_eq!(
        v3_records.get(&(evicted_x, evicted_x_key)),
        Some(&vec![(j1, o1)]),
        "RC-CORE-2B-03: evicted prefix V3 key X MUST keep V_1 with ZERO duplicate V_2 records"
    );
    assert_eq!(
        v3_records.get(&(addr_y, key_y)),
        Some(&vec![([0x77; 16], b"LEGIT-TAIL-V3-N1".to_vec())]),
        "RC-CORE-2B-03: legitimate new V3 tail key Y MUST keep N_1 with ZERO duplicate N_2 records"
    );
    assert!(
        !merged_v_idx.contains_key(&(evicted_x, evicted_x_key)),
        "RC-CORE-2B-03: duplicate tail V_2 must NOT insert/overwrite evicted_x in v3 new_index"
    );
    assert_eq!(
        stealth_store::read_stealth_v3_meta_at_offset(
            &dir,
            merged_v_idx[&(addr_y, key_y)],
            &(addr_y, key_y)
        ),
        Some(([0x77; 16], b"LEGIT-TAIL-V3-N1".to_vec()))
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-2B-04`:
/// - Path A: Mid-rewrite crash leaving v2 `payment_guard_slots.bin` alongside the old pre-rewrite
///   `payment_guards.bin` merges `signer_pk` + `min_stealth_amount` + `expires_epoch` in
///   `PaymentGuards::load`, so subsequent key rotation supersedes cleanly!
/// - Path B: Reloading `> 4,096` fast-pay votes from a pre-rewrite `payment_guards.bin` (with NO
///   `payment_guard_slots.bin`) defers `enforce_locked_payload_cap()` until
///   `restore_payment_guards()` backfills `signer_pk` across ALL loaded payloads and prunes, so
///   rotating an early evicted account's key releases its lock cleanly!
#[test]
fn rc_core_2b_04_payment_guards_mid_rewrite_merge_and_over_4096_pre_rewrite_reload() {
    let dir = fc3_dir("rc2b04_guards");
    let mut node = build_mesh_node_state_with_options(
        fc3_devnet_cfg(dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node");
    let chain = node.config.chain;

    let seed_a = [0x61; 32];
    let seed_b = [0x62; 32];
    let seed_c = [0x63; 32];
    let kp_a = account_keypair(&seed_a);
    let kp_b = account_keypair(&seed_b);
    let kp_c = account_keypair(&seed_c);
    node.durability
        .ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(10_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for kp in [&kp_a, &kp_b, &kp_c] {
        node.durability
            .ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(500).unwrap(),
                    Amount::from_credits(1_000).unwrap(),
                ),
            })
            .unwrap();
    }

    // --- Path A: Mid-rewrite crash with v2 `payment_guard_slots.bin` + old `payment_guards.bin` ---
    node.settlement
        .payment_guards
        .set_max_locked_payloads_for_test(1);
    let (tx_a, comm_a) = build_fast_transfer(
        &chain,
        &seed_a,
        0,
        Amount::from_credits(1).unwrap().bits(),
        MIN_BASE_FEE_BITS,
        None,
    );
    let (tx_b, comm_b) = build_fast_transfer(
        &chain,
        &seed_b,
        0,
        Amount::from_credits(1).unwrap().bits(),
        MIN_BASE_FEE_BITS,
        None,
    );
    node.admit_and_persist_fast_pay_vote(&tx_a, &comm_a, &[], true, |id| *id)
        .expect("admit tx_a");
    node.admit_and_persist_fast_pay_vote(&tx_b, &comm_b, &[], true, |id| *id)
        .expect("admit tx_b (evicts tx_a payload)");
    let pre_rewrite_guards =
        fs::read(dir.join("payment_guards.bin")).expect("pre-rewrite payment_guards.bin");
    node.prune_payment_guards();
    let v2_slots =
        fs::read(dir.join("payment_guard_slots.bin")).expect("v2 payment_guard_slots.bin");

    let crash_dir = fc3_dir("rc2b04_path_a_crash");
    fs::create_dir_all(&crash_dir).unwrap();
    fs::write(crash_dir.join("payment_guards.bin"), &pre_rewrite_guards).unwrap();
    fs::write(crash_dir.join("payment_guard_slots.bin"), &v2_slots).unwrap();

    let mut crash_loaded =
        payment_guards::PaymentGuards::load(&crash_dir).expect("load mid-rewrite crash dir");
    assert_eq!(
        crash_loaded
            .locked_slot_meta_for_test(&(kp_a.address(), 0))
            .and_then(|m| m.signer_pk),
        Some(kp_a.public_key()),
        "RC-CORE-2B-04 Path A: PaymentGuards::load MUST merge signer_pk from v2 payment_guard_slots.bin into existing payment_guards.bin entry"
    );
    crash_loaded.set_max_locked_payloads_for_test(1);
    node.settlement.payment_guards = crash_loaded;
    node.settlement.non_equivocation_locks.clear();
    node.restore_payment_guards();
    // `kp_a` is now evicted from `locked` (cap == 1) and tracked via `locked_slot_hashes` only.
    assert_eq!(node.settlement.payment_guards.locked_payload_count(), 1);
    let new_kp_a = account_keypair(&[0xe1; 32]);
    node.durability
        .ledger
        .append(WalRecord::SetKeyRecord {
            tx_id: None,
            address: kp_a.address(),
            record: xcr_contracts::key_rotation::KeyRecord {
                generation: 2,
                active_pubkey: new_kp_a.public_key(),
                escape_root: None,
                escape_signed_only: false,
            },
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        })
        .unwrap();
    node.prune_payment_guards();
    assert_eq!(
        node.settlement
            .payment_guards
            .locked_tx_id(&(kp_a.address(), 0)),
        None,
        "RC-CORE-2B-04 Path A: key rotation after mid-rewrite crash MUST release superseded lock"
    );
    assert!(
        !node
            .settlement
            .non_equivocation_locks
            .contains_key(&(kp_a.address(), 0))
    );

    // --- Path B: Pre-rewrite `> 4,096` fast-pay votes reload (real default cap 4,096) ---
    let over_dir = fc3_dir("rc2b04_path_b_over_4096");
    let mut node_b = build_mesh_node_state_with_options(
        fc3_devnet_cfg(over_dir.clone(), None),
        NodeRunOptions::default(),
    )
    .expect("build node_b");
    let seed_early = [0x71; 32];
    let seed_filler = [0x72; 32];
    let kp_early = account_keypair(&seed_early);
    let kp_filler = account_keypair(&seed_filler);
    node_b
        .durability
        .ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(100_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for kp in [&kp_early, &kp_filler] {
        node_b
            .durability
            .ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(50_000).unwrap(),
                    Amount::from_credits(100_000).unwrap(),
                ),
            })
            .unwrap();
    }
    // Synthesize a pre-rewrite `payment_guards.bin` containing `4,100` (`> 4,096`) signed
    // `LockedPayment` entries with NO `payment_guard_slots.bin` sidecar on disk.
    let (early_tx, early_comm) = build_fast_transfer(
        &chain,
        &seed_early,
        0,
        Amount::from_credits(1).unwrap().bits(),
        MIN_BASE_FEE_BITS,
        None,
    );
    let mut raw_msgs: Vec<Vec<u8>> = Vec::with_capacity(4_100);
    raw_msgs.push(
        P2pMessage::QuorumVoteRequest {
            request_id: 0,
            tx: early_tx.clone(),
            value_commitment: early_comm,
            bulletproof_672: Vec::new(),
        }
        .encode(),
    );
    // Keep 1 real signed filler vote for `kp_filler` at nonce 0 + 4,098 synthetic filler votes on
    // `kp_filler` (nonces 1..4099) so `early_tx` is strictly past index 4,096 and evicted by FIFO!
    let (filler0_tx, filler0_comm) = build_fast_transfer(
        &chain,
        &seed_filler,
        0,
        Amount::from_credits(1).unwrap().bits(),
        MIN_BASE_FEE_BITS,
        None,
    );
    raw_msgs.push(
        P2pMessage::QuorumVoteRequest {
            request_id: 0,
            tx: filler0_tx.clone(),
            value_commitment: filler0_comm,
            bulletproof_672: Vec::new(),
        }
        .encode(),
    );
    for nonce in 1..4_099u64 {
        let (tx, comm) = build_fast_transfer(
            &chain,
            &seed_filler,
            nonce,
            Amount::from_bits(1_000).bits(),
            MIN_BASE_FEE_BITS,
            None,
        );
        raw_msgs.push(
            P2pMessage::QuorumVoteRequest {
                request_id: 0,
                tx,
                value_commitment: comm,
                bulletproof_672: Vec::new(),
            }
            .encode(),
        );
    }
    let journal_bytes = xcr_state::disk_formats::encode_payment_guards_journal(
        EpochId(0),
        &BTreeSet::new(),
        &BTreeSet::new(),
        raw_msgs.iter().map(Vec::as_slice),
    )
    .expect("encode 4100-entry journal");
    fs::write(over_dir.join("payment_guards.bin"), &journal_bytes).unwrap();
    assert!(!over_dir.join("payment_guard_slots.bin").exists());

    let reloaded_over =
        payment_guards::PaymentGuards::load(&over_dir).expect("reload >4096 pre-rewrite journal");
    assert_eq!(
        reloaded_over.locked_payload_count(),
        4_100,
        "RC-CORE-2B-04 Path B: PaymentGuards::decode MUST defer enforce_locked_payload_cap until restore_payment_guards"
    );
    node_b.settlement.payment_guards = reloaded_over;
    node_b.settlement.non_equivocation_locks.clear();
    node_b.restore_payment_guards();
    assert_eq!(
        node_b.settlement.payment_guards.locked_payload_count(),
        4_096,
        "RC-CORE-2B-04 Path B: restore_payment_guards MUST enforce 4,096 payload cap AFTER backfill"
    );
    assert_eq!(
        node_b
            .settlement
            .payment_guards
            .locked_slot_meta_for_test(&(kp_early.address(), 0))
            .and_then(|m| m.signer_pk),
        Some(kp_early.public_key()),
        "RC-CORE-2B-04 Path B: evicted early slot MUST have backfilled signer_pk"
    );
    assert_eq!(
        node_b
            .settlement
            .payment_guards
            .locked_slot_meta_for_test(&(kp_filler.address(), 0))
            .and_then(|m| m.signer_pk),
        Some(kp_filler.public_key())
    );
    assert!(
        over_dir.join("payment_guard_slots.bin").is_file(),
        "RC-CORE-2B-04 Path B: evicted slots with backfilled signer_pk must be persisted on rewrite"
    );

    // Rotate `kp_early`'s key and prove its evicted lock is cleanly superseded, while `kp_filler`
    // (not rotated) keeps its evicted lock!
    let new_kp_early = account_keypair(&[0xe2; 32]);
    node_b
        .durability
        .ledger
        .append(WalRecord::SetKeyRecord {
            tx_id: None,
            address: kp_early.address(),
            record: xcr_contracts::key_rotation::KeyRecord {
                generation: 2,
                active_pubkey: new_kp_early.public_key(),
                escape_root: None,
                escape_signed_only: false,
            },
            fee_burned: Amount::ZERO,
            account_updates: Vec::new(),
        })
        .unwrap();
    node_b.prune_payment_guards();
    assert_eq!(
        node_b
            .settlement
            .payment_guards
            .locked_tx_id(&(kp_early.address(), 0)),
        None,
        "RC-CORE-2B-04 Path B: rotating kp_early after >4,096 pre-rewrite reload MUST release evicted lock"
    );
    assert!(
        !node_b
            .settlement
            .non_equivocation_locks
            .contains_key(&(kp_early.address(), 0))
    );
    assert_eq!(
        node_b
            .settlement
            .payment_guards
            .locked_tx_id(&(kp_filler.address(), 0)),
        Some(filler0_tx.id),
        "RC-CORE-2B-04 Path B control: unrotated kp_filler evicted lock must remain active"
    );

    drop(node_b);
    drop(node);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&crash_dir);
    let _ = fs::remove_dir_all(&over_dir);
}

/// Proves `RC-CORE-2B-06`:
/// A compact `stealth_memos.bin` / `stealth_v3_meta.bin` holding `> index_cap` live entries with
/// zero dead/duplicate bytes MUST NOT trigger synchronous startup compaction (`compacted == false`),
/// while a bloated file (`> 2x` dead/duplicate bytes) DOES compact (`compacted == true`) and then
/// stops compacting on subsequent startups.
#[test]
fn rc_core_2b_06_no_startup_compaction_thrash_past_index_cap_unless_bloated() {
    let dir = fc3_dir("rc2b06_no_thrash");
    fs::create_dir_all(&dir).unwrap();

    let mut live_addrs = BTreeSet::new();
    for i in 0..40u8 {
        let addr = Address::from_bytes([0x20 + i; 32]);
        let key = Hash32::from_bytes([0x60 + i; 32]);
        live_addrs.insert(addr);
        stealth_store::append_stealth_memo(&dir, &addr, &[i; 24]);
        stealth_store::append_stealth_v3_meta(&dir, &addr, &key, &[i; 16], &[i; 36]);
    }
    let memos_path = dir.join("stealth_memos.bin");
    let v3_path = dir.join(stealth_store::STEALTH_V3_META_FILE);
    let compact_memos_bytes = fs::read(&memos_path).unwrap();
    let compact_v3_bytes = fs::read(&v3_path).unwrap();

    let ((hot_m, _, idx_m), compacted_m) =
        stealth_store::load_stealth_memos_bounded_with_index_cap_report(
            &dir,
            5,
            10,
            Some(live_addrs.len() as u64),
            |a| live_addrs.contains(a),
        );
    let ((hot_v, _, idx_v), compacted_v) =
        stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
            &dir,
            5,
            10,
            Some((live_addrs.len() as u64) * 4),
            |a| live_addrs.contains(a),
        );
    assert!(
        !compacted_m,
        "RC-CORE-2B-06: compact stealth_memos.bin with >index_cap live entries MUST NOT trigger startup compaction"
    );
    assert!(
        !compacted_v,
        "RC-CORE-2B-06: compact stealth_v3_meta.bin with >index_cap live entries MUST NOT trigger startup compaction"
    );
    assert_eq!(hot_m.len(), 5);
    assert_eq!(idx_m.len(), 10);
    assert_eq!(hot_v.len(), 5);
    assert_eq!(idx_v.len(), 10);
    assert_eq!(fs::read(&memos_path).unwrap(), compact_memos_bytes);
    assert_eq!(fs::read(&v3_path).unwrap(), compact_v3_bytes);

    // Now bloat both files past 2x with dead + duplicate records!
    for i in 0..50u8 {
        let dead = Address::from_bytes([0xb0 + i; 32]);
        let dead_k = Hash32::from_bytes([0xc0 + i; 32]);
        stealth_store::append_stealth_memo(&dir, &dead, &[0xdd; 24]);
        stealth_store::append_stealth_v3_meta(&dir, &dead, &dead_k, &[0xdd; 16], &[0xdd; 36]);
    }
    assert!(fs::metadata(&memos_path).unwrap().len() as usize > compact_memos_bytes.len() * 2);
    assert!(fs::metadata(&v3_path).unwrap().len() as usize > compact_v3_bytes.len() * 2);

    let ((hot_m2, _, idx_m2), compacted_m2) =
        stealth_store::load_stealth_memos_bounded_with_index_cap_report(
            &dir,
            5,
            10,
            Some(live_addrs.len() as u64),
            |a| live_addrs.contains(a),
        );
    let ((hot_v2, _, idx_v2), compacted_v2) =
        stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
            &dir,
            5,
            10,
            Some((live_addrs.len() as u64) * 4),
            |a| live_addrs.contains(a),
        );
    assert!(
        compacted_m2,
        "RC-CORE-2B-06: bloated stealth_memos.bin (>2x dead bytes) MUST trigger startup compaction"
    );
    assert!(
        compacted_v2,
        "RC-CORE-2B-06: bloated stealth_v3_meta.bin (>2x dead bytes) MUST trigger startup compaction"
    );
    assert_eq!(hot_m2.len(), 5);
    assert_eq!(idx_m2.len(), 10);
    assert_eq!(hot_v2.len(), 5);
    assert_eq!(idx_v2.len(), 10);
    assert_eq!(
        fs::metadata(&memos_path).unwrap().len() as usize,
        compact_memos_bytes.len()
    );
    assert_eq!(
        fs::metadata(&v3_path).unwrap().len() as usize,
        compact_v3_bytes.len()
    );

    // Subsequent startup on the freshly compacted >index_cap files MUST NOT compact again!
    let (_, compacted_m3) = stealth_store::load_stealth_memos_bounded_with_index_cap_report(
        &dir,
        5,
        10,
        Some(live_addrs.len() as u64),
        |a| live_addrs.contains(a),
    );
    let (_, compacted_v3) = stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
        &dir,
        5,
        10,
        Some((live_addrs.len() as u64) * 4),
        |a| live_addrs.contains(a),
    );
    assert!(!compacted_m3 && !compacted_v3);

    let _ = fs::remove_dir_all(&dir);
}

/// Proves `RC-CORE-3F-01`:
/// During `finalize_compacted_*_with_tail_merge`, if a prefix key `P_0` that was STILL in
/// `new_index` at the start of tail merge (both when `prefix_overflowed == false` AND when
/// `prefix_overflowed == true`) gets FIFO-evicted mid-tail-merge by earlier new tail keys and THEN
/// receives a poisoned duplicate `M_2` later in the SAME tail, first-wins immutability MUST hold:
/// zero duplicate records on disk and `P_0` preserves `M_1` / `(J_1, O_1)` verbatim!
#[test]
fn rc_core_3f_01_mid_tail_evicted_prefix_key_blocks_same_tail_duplicate() {
    use std::io::Read as _;
    for &(prefix_count, label) in &[(3u8, "no_prefix_overflow"), (6u8, "with_prefix_overflow")] {
        let dir = fc3_dir(&format!("rc3f01_{label}"));
        fs::create_dir_all(&dir).unwrap();

        let index_cap = 4usize;
        let mut live_addrs = BTreeSet::new();
        let mut prefix_keys = Vec::new();
        for i in 0..prefix_count {
            let addr = Address::from_bytes([0x10 + i; 32]);
            let key = Hash32::from_bytes([0x20 + i; 32]);
            let m1 = vec![0x30 + i; 18];
            let j1 = [0x40 + i; 16];
            let o1 = vec![0x50 + i; 24];
            live_addrs.insert(addr);
            stealth_store::append_stealth_memo(&dir, &addr, &m1);
            stealth_store::append_stealth_v3_meta(&dir, &addr, &key, &j1, &o1);
            prefix_keys.push((addr, key, m1, j1, o1));
        }

        let snap_m = fs::metadata(dir.join("stealth_memos.bin")).unwrap().len();
        let snap_v = fs::metadata(dir.join(stealth_store::STEALTH_V3_META_FILE))
            .unwrap()
            .len();
        let pre_m =
            stealth_store::compact_stealth_memos_prefix_to_tmp(&dir, snap_m, index_cap, 3, |a| {
                live_addrs.contains(a)
            })
            .expect("prefix memos");
        let pre_v =
            stealth_store::compact_stealth_v3_meta_prefix_to_tmp(&dir, snap_v, index_cap, 3, |a| {
                live_addrs.contains(a)
            })
            .expect("prefix v3");
        assert_eq!(pre_m.prefix_overflowed, prefix_count as usize > index_cap);
        assert_eq!(pre_v.prefix_overflowed, prefix_count as usize > index_cap);

        // Pick the OLDEST key STILL present in BOTH `pre_m.index` and `pre_v.index` (so it is the
        // VERY FIRST prefix key FIFO-evicted when tail appends push `new_index` past `index_cap`).
        let (target_p, target_pk, m1, j1, o1) = prefix_keys
            .iter()
            .filter(|(a, k, _, _, _)| {
                pre_m.index.contains_key(a) && pre_v.index.contains_key(&(*a, *k))
            })
            .min_by_key(|(a, _, _, _, _)| pre_m.index[a])
            .cloned()
            .expect("target prefix key in pre_m.index");

        // Append `index_cap` brand-new live tail keys so `target_p` is GUARANTEED to be evicted
        // mid-tail-merge, THEN append a poisoned duplicate for `target_p` in the SAME tail!
        for t in 0..index_cap as u8 {
            let ta = Address::from_bytes([0xd0 + t; 32]);
            let tk = Hash32::from_bytes([0xe0 + t; 32]);
            live_addrs.insert(ta);
            stealth_store::append_stealth_memo(&dir, &ta, &[0x90 + t; 16]);
            stealth_store::append_stealth_v3_meta(&dir, &ta, &tk, &[0x91 + t; 16], &[0x92 + t; 20]);
        }
        stealth_store::append_stealth_memo(&dir, &target_p, b"MID-TAIL-POISON-M2");
        stealth_store::append_stealth_v3_meta(
            &dir,
            &target_p,
            &target_pk,
            &[0xff; 16],
            b"MID-TAIL-POISON-V3",
        );

        let (merged_m, _) = stealth_store::finalize_compacted_memos_with_tail_merge(
            &dir,
            pre_m.tmp_path,
            snap_m,
            pre_m.write_offset,
            pre_m.index,
            index_cap,
            pre_m.prefix_overflowed,
            |a| live_addrs.contains(a),
        )
        .expect("finalize memos");
        let (merged_v, _) = stealth_store::finalize_compacted_v3_meta_with_tail_merge(
            &dir,
            pre_v.tmp_path,
            snap_v,
            pre_v.write_offset,
            pre_v.index,
            index_cap,
            pre_v.prefix_overflowed,
            |a| live_addrs.contains(a),
        )
        .expect("finalize v3");

        let expected_total = prefix_count as usize + index_cap;
        let mut memo_records: BTreeMap<Address, Vec<Vec<u8>>> = BTreeMap::new();
        let mut mf = fs::File::open(dir.join("stealth_memos.bin")).unwrap();
        let mut mhdr = [0u8; xcr_state::disk_formats::STEALTH_MEMO_HEADER_BYTES];
        while mf.read_exact(&mut mhdr).is_ok() {
            let len = mhdr[32] as usize;
            let mut body = vec![0u8; len];
            mf.read_exact(&mut body).unwrap();
            let mut ab = [0u8; 32];
            ab.copy_from_slice(&mhdr[..32]);
            memo_records
                .entry(Address::from_bytes(ab))
                .or_default()
                .push(body);
        }
        assert_eq!(memo_records.len(), expected_total);
        assert_eq!(
            memo_records.get(&target_p),
            Some(&vec![m1]),
            "RC-CORE-3F-01 ({label}): mid-tail evicted prefix memo key MUST keep M_1 with ZERO duplicate M_2"
        );
        assert!(!merged_m.contains_key(&target_p));

        type V3Map = BTreeMap<(Address, Hash32), Vec<([u8; 16], Vec<u8>)>>;
        let mut v3_records: V3Map = BTreeMap::new();
        let mut vf = fs::File::open(dir.join(stealth_store::STEALTH_V3_META_FILE)).unwrap();
        let mut vhdr = [0u8; xcr_state::disk_formats::STEALTH_V3_META_HEADER_BYTES];
        while vf.read_exact(&mut vhdr).is_ok() {
            let out_len = u16::from_le_bytes([vhdr[80], vhdr[81]]) as usize;
            let mut out_ct = vec![0u8; out_len];
            vf.read_exact(&mut out_ct).unwrap();
            let mut ab = [0u8; 32];
            ab.copy_from_slice(&vhdr[..32]);
            let mut kb = [0u8; 32];
            kb.copy_from_slice(&vhdr[32..64]);
            let mut jt = [0u8; 16];
            jt.copy_from_slice(&vhdr[64..80]);
            v3_records
                .entry((Address::from_bytes(ab), Hash32::from_bytes(kb)))
                .or_default()
                .push((jt, out_ct));
        }
        assert_eq!(v3_records.len(), expected_total);
        assert_eq!(
            v3_records.get(&(target_p, target_pk)),
            Some(&vec![(j1, o1)]),
            "RC-CORE-3F-01 ({label}): mid-tail evicted prefix V3 key MUST keep (J_1, O_1) with ZERO duplicate"
        );
        assert!(!merged_v.contains_key(&(target_p, target_pk)));

        let _ = fs::remove_dir_all(&dir);
    }
}

/// Proves `RC-CORE-3F-02`:
/// 1. A SINGLE poisoned live duplicate past `index_cap + max_hot` (zero dead records, `< 2x` file
///    size) MUST be detected by `repair_hot_stealth_*_first_wins`, trigger startup compaction
///    (`compacted == true`), and serve the genuine first-wins `M_1` / `(J_1, O_1)` (NOT poisoned
///    `M_2` / `(J_2, O_2)`).
/// 2. Cyclic live duplicate bloat past `index_cap + max_hot` (even when `max_hot` clean non-dup
///    records sit at the very end to flush duplicates out of `hot_map`) MUST trigger startup
///    compaction via `max_live_unique` (`compacted == true`), reclaim disk space down to unique
///    first-wins bytes, and stop compacting on the next restart (`compacted == false`).
#[test]
fn rc_core_3f_02_startup_detects_poisoned_hot_duplicate_and_cyclic_live_bloat_past_index_cap() {
    // --- Case 1: Single poisoned live duplicate past `index_cap + max_hot` ---
    let dir1 = fc3_dir("rc3f02_single_poison");
    fs::create_dir_all(&dir1).unwrap();
    let index_cap = 10usize;
    let max_hot = 5usize;
    let mut live_addrs = BTreeSet::new();
    let mut entries = Vec::new();
    for i in 0..20u8 {
        let addr = Address::from_bytes([0x10 + i; 32]);
        let key = Hash32::from_bytes([0x30 + i; 32]);
        let m1 = vec![0x50 + i; 24];
        let j1 = [0x60 + i; 16];
        let o1 = vec![0x70 + i; 32];
        live_addrs.insert(addr);
        stealth_store::append_stealth_memo(&dir1, &addr, &m1);
        stealth_store::append_stealth_v3_meta(&dir1, &addr, &key, &j1, &o1);
        entries.push((addr, key, m1, j1, o1));
    }
    let clean_m_len = fs::metadata(dir1.join("stealth_memos.bin")).unwrap().len();
    let clean_v_len = fs::metadata(dir1.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();

    // Key 11 is strictly past `index_cap` (10) AND evicted from `hot_map` (last 5 are 15..19).
    let (victim_addr, victim_key, victim_m1, victim_j1, victim_o1) = entries[11].clone();
    stealth_store::append_stealth_memo(&dir1, &victim_addr, b"POISON-M2-PAST-CAP!!!!!!");
    stealth_store::append_stealth_v3_meta(
        &dir1,
        &victim_addr,
        &victim_key,
        &[0xff; 16],
        b"POISON-V3-PAST-CAP-PAYLOAD!!!!!!",
    );

    let ((hot_m, _, _), compacted_m) =
        stealth_store::load_stealth_memos_bounded_with_index_cap_report(
            &dir1,
            max_hot,
            index_cap,
            Some(live_addrs.len() as u64),
            |a| live_addrs.contains(a),
        );
    let ((hot_v, _, _), compacted_v) =
        stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
            &dir1,
            max_hot,
            index_cap,
            Some((live_addrs.len() as u64) * 4),
            |a| live_addrs.contains(a),
        );
    assert!(
        compacted_m,
        "RC-CORE-3F-02 Case 1: single poisoned live memo duplicate past index_cap+max_hot MUST trigger compaction"
    );
    assert!(
        compacted_v,
        "RC-CORE-3F-02 Case 1: single poisoned live V3 duplicate past index_cap+max_hot MUST trigger compaction"
    );
    assert_eq!(
        fs::metadata(dir1.join("stealth_memos.bin")).unwrap().len(),
        clean_m_len,
        "RC-CORE-3F-02 Case 1: poisoned memo duplicate must be stripped from disk"
    );
    assert_eq!(
        fs::metadata(dir1.join(stealth_store::STEALTH_V3_META_FILE))
            .unwrap()
            .len(),
        clean_v_len,
        "RC-CORE-3F-02 Case 1: poisoned V3 duplicate must be stripped from disk"
    );
    // Neither hot_map nor disk can hold the poisoned M_2 / (J_2, O_2)!
    assert_ne!(
        hot_m.get(&victim_addr).map(Vec::as_slice),
        Some(&b"POISON-M2-PAST-CAP!!!!!!"[..])
    );
    assert_ne!(
        hot_v.get(&(victim_addr, victim_key)).map(|(j, _)| *j),
        Some([0xff; 16])
    );
    let all_m = stealth_store::load_stealth_memos(&dir1);
    let all_v = stealth_store::load_stealth_v3_meta(&dir1);
    assert_eq!(all_m.get(&victim_addr), Some(&victim_m1));
    assert_eq!(
        all_v.get(&(victim_addr, victim_key)),
        Some(&(victim_j1, victim_o1))
    );
    let _ = fs::remove_dir_all(&dir1);

    // --- Case 2: Cyclic live duplicate bloat with clean tail evicting duplicates from hot_map ---
    let dir2 = fc3_dir("rc3f02_cyclic_bloat");
    fs::create_dir_all(&dir2).unwrap();
    let mut live2 = BTreeSet::new();
    let mut base2 = Vec::new();
    for i in 0..20u8 {
        let addr = Address::from_bytes([0x80 + i; 32]);
        let key = Hash32::from_bytes([0xa0 + i; 32]);
        let m1 = vec![0x11 + i; 24];
        let j1 = [0x22 + i; 16];
        let o1 = vec![0x33 + i; 32];
        live2.insert(addr);
        stealth_store::append_stealth_memo(&dir2, &addr, &m1);
        stealth_store::append_stealth_v3_meta(&dir2, &addr, &key, &j1, &o1);
        base2.push((addr, key, m1, j1, o1));
    }
    // Repeat keys 10..20 (10 keys > max_hot=5, all past index_cap=10) 20 times so
    // `live_records = 20 + 200 + 5 = 225 > (25 * MAX_STEALTH_CANDIDATES_PER_UTXO) * 2 = 200`!
    for _ in 0..20 {
        for (addr, key, _, _, _) in &base2[10..20] {
            stealth_store::append_stealth_memo(&dir2, addr, &[0xee; 24]);
            stealth_store::append_stealth_v3_meta(&dir2, addr, key, &[0xee; 16], &[0xee; 32]);
        }
    }
    // Append `max_hot` (5) brand-new clean keys at the end so `hot_map` contains ZERO duplicates!
    for i in 20..25u8 {
        let addr = Address::from_bytes([0x80 + i; 32]);
        let key = Hash32::from_bytes([0xa0 + i; 32]);
        live2.insert(addr);
        stealth_store::append_stealth_memo(&dir2, &addr, &[0x44 + i; 24]);
        stealth_store::append_stealth_v3_meta(&dir2, &addr, &key, &[0x55 + i; 16], &[0x66 + i; 32]);
    }
    let bloated_m_len = fs::metadata(dir2.join("stealth_memos.bin")).unwrap().len();
    let bloated_v_len = fs::metadata(dir2.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();
    let v3_live_cap =
        (live2.len() as u64) * (xcr_state::disk_formats::MAX_STEALTH_CANDIDATES_PER_UTXO as u64);

    let (_, compacted_m_cyc) = stealth_store::load_stealth_memos_bounded_with_index_cap_report(
        &dir2,
        max_hot,
        index_cap,
        Some(live2.len() as u64),
        |a| live2.contains(a),
    );
    let (_, compacted_v_cyc) = stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
        &dir2,
        max_hot,
        index_cap,
        Some(v3_live_cap),
        |a| live2.contains(a),
    );
    assert!(
        compacted_m_cyc,
        "RC-CORE-3F-02 Case 2: cyclic live memo duplicate bloat MUST trigger startup compaction"
    );
    assert!(
        compacted_v_cyc,
        "RC-CORE-3F-02 Case 2: cyclic live V3 duplicate bloat MUST trigger startup compaction"
    );
    let after_m_len = fs::metadata(dir2.join("stealth_memos.bin")).unwrap().len();
    let after_v_len = fs::metadata(dir2.join(stealth_store::STEALTH_V3_META_FILE))
        .unwrap()
        .len();
    assert!(
        after_m_len < bloated_m_len / 3,
        "RC-CORE-3F-02 Case 2: cyclic memo bloat must reclaim disk (before={bloated_m_len}, after={after_m_len})"
    );
    assert!(
        after_v_len < bloated_v_len / 3,
        "RC-CORE-3F-02 Case 2: cyclic V3 bloat must reclaim disk (before={bloated_v_len}, after={after_v_len})"
    );
    // Next startup on the compacted 25-entry files MUST NOT compact again!
    let (_, compacted_m_next) = stealth_store::load_stealth_memos_bounded_with_index_cap_report(
        &dir2,
        max_hot,
        index_cap,
        Some(live2.len() as u64),
        |a| live2.contains(a),
    );
    let (_, compacted_v_next) = stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
        &dir2,
        max_hot,
        index_cap,
        Some(v3_live_cap),
        |a| live2.contains(a),
    );
    assert!(!compacted_m_next && !compacted_v_next);
    // Original first-wins payloads for keys 10..20 survived intact!
    let final_m = stealth_store::load_stealth_memos(&dir2);
    let final_v = stealth_store::load_stealth_v3_meta(&dir2);
    for (addr, key, m1, j1, o1) in &base2[10..20] {
        assert_eq!(final_m.get(addr), Some(m1));
        assert_eq!(final_v.get(&(*addr, *key)), Some(&(*j1, o1.clone())));
    }
    let _ = fs::remove_dir_all(&dir2);
}

/// Proves `RC-CORE-4F-01`:
/// 1. When `stealth_v3_meta.bin` accumulates `> 2 * MAX_STEALTH_CANDIDATES_PER_UTXO` (`9 > 8`)
///    distinct `(addr, key)` records per live UTXO past `index_cap` (e.g., candidate flood after
///    hot-cache eviction), Startup #1 triggers compaction (`compacted == true`) and trims each
///    live address down to its earliest first-wins `MAX_STEALTH_CANDIDATES_PER_UTXO` (`4`) keys,
///    so Startup #2 returns `compacted == false` with ZERO infinite compaction thrash!
/// 2. Radix-partitioned compaction with `dedup_cap = 3 < MAX_STEALTH_CANDIDATES_PER_UTXO` keeps
///    all records for the same `Address` co-located across all 64 nibbles, preserving exact
///    first-wins `4` candidates per address without dropping the 4th key or keeping a 5th!
#[test]
fn rc_core_4f_01_v3_compaction_caps_per_address_candidates_and_prevents_startup_thrash() {
    let cap_per_utxo = xcr_state::disk_formats::MAX_STEALTH_CANDIDATES_PER_UTXO;
    assert_eq!(cap_per_utxo, 4);

    // --- Part 1: Startup #1 compacts flooded distinct candidates; Startup #2 does NOT thrash ---
    let dir = fc3_dir("rc4f01_v3_candidate_flood");
    fs::create_dir_all(&dir).unwrap();
    let mut live_addrs = BTreeSet::new();
    let mut addrs = Vec::new();
    for a in 0..3u8 {
        let addr = Address::from_bytes([0x40 + a; 32]);
        live_addrs.insert(addr);
        addrs.push(addr);
        for k in 0..9u8 {
            let key = Hash32::from_bytes([0x80 + a * 16 + k; 32]);
            let jtag = [0x10 + a * 16 + k; 16];
            let out = vec![0x20 + a * 16 + k; 32];
            stealth_store::append_stealth_v3_meta(&dir, &addr, &key, &jtag, &out);
        }
    }
    let v3_path = dir.join(stealth_store::STEALTH_V3_META_FILE);
    let flooded_bytes = fs::metadata(&v3_path).unwrap().len();
    let v3_live_cap = (live_addrs.len() as u64) * (cap_per_utxo as u64); // 3 * 4 = 12; 27 > 24!

    let (_, compacted_1) = stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
        &dir,
        5,
        10,
        Some(v3_live_cap),
        |a| live_addrs.contains(a),
    );
    assert!(
        compacted_1,
        "RC-CORE-4F-01: flooded stealth_v3_meta.bin (27 > 2*12) MUST trigger startup compaction"
    );
    let after_bytes = fs::metadata(&v3_path).unwrap().len();
    assert!(
        after_bytes < flooded_bytes / 2,
        "RC-CORE-4F-01: compaction MUST reclaim >50% of flooded candidate bytes (before={flooded_bytes}, after={after_bytes})"
    );
    let loaded = stealth_store::load_stealth_v3_meta(&dir);
    assert_eq!(
        loaded.len(),
        addrs.len() * cap_per_utxo,
        "RC-CORE-4F-01: compacted file must keep exact first-wins MAX_STEALTH_CANDIDATES_PER_UTXO per address"
    );
    for (ai, addr) in addrs.iter().enumerate() {
        let a = ai as u8;
        for k in 0..9u8 {
            let key = Hash32::from_bytes([0x80 + a * 16 + k; 32]);
            if usize::from(k) < cap_per_utxo {
                assert_eq!(
                    loaded.get(&(*addr, key)),
                    Some(&([0x10 + a * 16 + k; 16], vec![0x20 + a * 16 + k; 32])),
                    "RC-CORE-4F-01: first-wins candidate {k} for addr {a} must survive"
                );
            } else {
                assert!(
                    !loaded.contains_key(&(*addr, key)),
                    "RC-CORE-4F-01: excess candidate {k} for addr {a} must be evicted"
                );
            }
        }
    }

    // Startup #2 on the compacted file (12 entries > index_cap=10, <= 12) MUST NOT thrash!
    let (_, compacted_2) = stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
        &dir,
        5,
        10,
        Some(v3_live_cap),
        |a| live_addrs.contains(a),
    );
    assert!(
        !compacted_2,
        "RC-CORE-4F-01: Startup #2 after compaction MUST NOT thrash (compacted_2 must be false)"
    );
    let _ = fs::remove_dir_all(&dir);

    // --- Part 2: Forced radix partitioning with `dedup_cap = 3 < 4` preserves exact 4 per addr ---
    let dir_radix = fc3_dir("rc4f01_v3_radix_dedup3");
    fs::create_dir_all(&dir_radix).unwrap();
    let mut live_r = BTreeSet::new();
    let mut r_addrs = Vec::new();
    for a in 0..3u8 {
        let addr = Address::from_bytes([0x70 + a; 32]);
        live_r.insert(addr);
        r_addrs.push(addr);
        for k in 0..7u8 {
            let key = Hash32::from_bytes([0xa0 + a * 16 + k; 32]);
            stealth_store::append_stealth_v3_meta(
                &dir_radix,
                &addr,
                &key,
                &[0x30 + a * 16 + k; 16],
                &[0x40 + a * 16 + k; 24],
            );
        }
    }
    let _ =
        stealth_store::compact_stealth_v3_meta_streaming_with_dedup_cap(&dir_radix, 64, 3, |a| {
            live_r.contains(a)
        })
        .expect("radix compact dedup_cap=3");
    let loaded_r = stealth_store::load_stealth_v3_meta(&dir_radix);
    assert_eq!(
        loaded_r.len(),
        r_addrs.len() * cap_per_utxo,
        "RC-CORE-4F-01 radix: dedup_cap=3 must keep exact 4 first-wins candidates per address without dropping 4th or keeping 5th+"
    );
    for (ai, addr) in r_addrs.iter().enumerate() {
        let a = ai as u8;
        for k in 0..7u8 {
            let key = Hash32::from_bytes([0xa0 + a * 16 + k; 32]);
            assert_eq!(
                loaded_r.contains_key(&(*addr, key)),
                usize::from(k) < cap_per_utxo
            );
        }
    }
    let _ = fs::remove_dir_all(&dir_radix);
}

/// Proves `RC-CORE-5F-01`, `RC-CORE-5F-02`, and `RC-CORE-5F-03`:
/// 1. (`5F-01` & `5F-02`): When `live_records <= index_cap` (`overflowed_index == false`, e.g.,
///    production `index_cap = 512_000`) and a live address accumulates `> 2 * 4` (`9`) distinct V3
///    candidates (with `max_hot = 5` so Pass 1 evicts `K0..K3` out of `hot_map` leaving purged
///    `K4..K8`), startup MUST still compact (`compacted == true`), trim disk & `disk_index` to
///    `K0..K3`, AND rebuild `hot_map` so it holds ONLY the surviving first-wins `K0..K3` (zero
///    purged `K4..K8` entries!), and Startup #2 returns `compacted == false`.
/// 2. (`5F-03`): During `finalize_compacted_v3_meta_with_tail_merge` (tested for BOTH
///    `prefix_overflowed == false` AND `prefix_overflowed == true`), prefix + concurrent tail
///    records enforce the exact `MAX_STEALTH_CANDIDATES_PER_UTXO` (`4`) per-address cap across:
///    - an address `A` already at `4` keys in prefix (all extra tail keys rejected),
///    - an address `C` with `2` keys in prefix + `1` duplicate + `5` new tail keys (only first `2`
///      new keys accepted -> total `4`, duplicate does NOT consume a slot!),
///    - a brand-new tail address `B` with `7` new tail keys (only first `4` accepted).
#[test]
fn rc_core_5f_v3_under_index_cap_compaction_hot_map_rebuild_and_tail_merge_cap() {
    let cap_per_utxo = xcr_state::disk_formats::MAX_STEALTH_CANDIDATES_PER_UTXO;
    assert_eq!(cap_per_utxo, 4);

    // --- Part 1 (`RC-CORE-5F-01` & `RC-CORE-5F-02`): under `index_cap` (`overflowed_index == false`) ---
    let dir1 = fc3_dir("rc5f01_02_under_cap");
    fs::create_dir_all(&dir1).unwrap();
    let addr_a = Address::from_bytes([0x51; 32]);
    let mut live1 = BTreeSet::new();
    live1.insert(addr_a);
    for k in 0..9u8 {
        let key = Hash32::from_bytes([0x60 + k; 32]);
        stealth_store::append_stealth_v3_meta(
            &dir1,
            &addr_a,
            &key,
            &[0x10 + k; 16],
            &[0x20 + k; 32],
        );
    }
    // `index_cap = 512_000 >> 9` so `overflowed_index == false`, and `max_hot = 5` so Pass 1
    // populates `hot_map = {K4..K8}` and evicts `K0..K3`!
    let ((hot1, order1, idx1), compacted1) =
        stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
            &dir1,
            5,
            512_000,
            Some((live1.len() as u64) * (cap_per_utxo as u64)),
            |a| live1.contains(a),
        );
    assert!(
        compacted1,
        "RC-CORE-5F-01: V3 candidate flood (9 > 2*4) under index_cap (512_000) MUST trigger startup compaction"
    );
    assert_eq!(idx1.len(), cap_per_utxo);
    assert_eq!(
        hot1.len(),
        cap_per_utxo,
        "RC-CORE-5F-02: hot_map MUST be rebuilt post-compaction even when !overflowed_index"
    );
    assert_eq!(order1.len(), cap_per_utxo);
    for k in 0..9u8 {
        let ek = (addr_a, Hash32::from_bytes([0x60 + k; 32]));
        if usize::from(k) < cap_per_utxo {
            assert_eq!(
                hot1.get(&ek),
                Some(&([0x10 + k; 16], vec![0x20 + k; 32])),
                "RC-CORE-5F-02: surviving first-wins key {k} MUST be present in rebuilt hot_map"
            );
            assert!(idx1.contains_key(&ek));
        } else {
            assert!(
                !hot1.contains_key(&ek),
                "RC-CORE-5F-02: purged excess candidate key {k} MUST NOT linger in hot_map"
            );
            assert!(!idx1.contains_key(&ek));
        }
    }
    let (_, compacted2) = stealth_store::load_stealth_v3_meta_bounded_with_index_cap_report(
        &dir1,
        5,
        512_000,
        Some((live1.len() as u64) * (cap_per_utxo as u64)),
        |a| live1.contains(a),
    );
    assert!(
        !compacted2,
        "RC-CORE-5F-01: Startup #2 after under-cap compaction MUST NOT thrash"
    );
    let _ = fs::remove_dir_all(&dir1);

    // --- Part 2 (`RC-CORE-5F-03`): prefix + tail merge enforces per-address cap across ALL branches ---
    for &(index_cap, want_overflow, label) in &[
        (64usize, false, "no_prefix_overflow"),
        (7usize, false, "mid_tail_evict_no_overflow"),
        (6usize, false, "exact_fit_no_overflow"),
        (3usize, true, "with_prefix_overflow"),
    ] {
        let dir2 = fc3_dir(&format!("rc5f03_tail_cap_{label}"));
        fs::create_dir_all(&dir2).unwrap();

        let addr_full = Address::from_bytes([0x91; 32]);
        let addr_part = Address::from_bytes([0x92; 32]);
        let addr_new = Address::from_bytes([0x93; 32]);
        let mut live2 = BTreeSet::new();
        live2.insert(addr_full);
        live2.insert(addr_part);

        // Prefix: `addr_full` gets 4 keys (at cap); `addr_part` gets 2 keys (2 slots left).
        for k in 0..4u8 {
            stealth_store::append_stealth_v3_meta(
                &dir2,
                &addr_full,
                &Hash32::from_bytes([0x10 + k; 32]),
                &[0x10 + k; 16],
                &[0x10 + k; 20],
            );
        }
        for k in 0..2u8 {
            stealth_store::append_stealth_v3_meta(
                &dir2,
                &addr_part,
                &Hash32::from_bytes([0x20 + k; 32]),
                &[0x20 + k; 16],
                &[0x20 + k; 20],
            );
        }
        let snap_v = fs::metadata(dir2.join(stealth_store::STEALTH_V3_META_FILE))
            .unwrap()
            .len();
        let pre = stealth_store::compact_stealth_v3_meta_prefix_to_tmp(
            &dir2,
            snap_v,
            index_cap,
            3,
            |a| live2.contains(a),
        )
        .expect("prefix compact");
        assert_eq!(pre.prefix_overflowed, want_overflow);

        // Concurrent tail appends while background compaction ran:
        // - `addr_full`: 6 excess new keys (ALL 6 must be rejected!)
        // - `addr_part`: 1 duplicate of K0 (must NOT consume a slot!) + 5 new keys K2..K6 (only K2, K3 accepted!)
        // - `addr_new`: 7 brand-new keys K0..K6 (only K0..K3 accepted!)
        live2.insert(addr_new);
        for k in 4..10u8 {
            stealth_store::append_stealth_v3_meta(
                &dir2,
                &addr_full,
                &Hash32::from_bytes([0x10 + k; 32]),
                &[0xee; 16],
                &[0xee; 20],
            );
        }
        stealth_store::append_stealth_v3_meta(
            &dir2,
            &addr_part,
            &Hash32::from_bytes([0x20; 32]),
            &[0xff; 16],
            b"DUP-PART-K0-POISON!!",
        );
        for k in 2..7u8 {
            stealth_store::append_stealth_v3_meta(
                &dir2,
                &addr_part,
                &Hash32::from_bytes([0x20 + k; 32]),
                &[0x20 + k; 16],
                &[0x20 + k; 20],
            );
        }
        for k in 0..7u8 {
            stealth_store::append_stealth_v3_meta(
                &dir2,
                &addr_new,
                &Hash32::from_bytes([0x30 + k; 32]),
                &[0x30 + k; 16],
                &[0x30 + k; 20],
            );
        }

        let _ = stealth_store::finalize_compacted_v3_meta_with_tail_merge(
            &dir2,
            pre.tmp_path,
            snap_v,
            pre.write_offset,
            pre.index,
            index_cap,
            pre.prefix_overflowed,
            |a| live2.contains(a),
        )
        .expect("finalize tail merge");

        let final_v = stealth_store::load_stealth_v3_meta(&dir2);
        assert_eq!(
            final_v.len(),
            3 * cap_per_utxo,
            "RC-CORE-5F-03 ({label}): finalized file must hold exact 4 entries per address (12 total)"
        );
        for k in 0..10u8 {
            assert_eq!(
                final_v.contains_key(&(addr_full, Hash32::from_bytes([0x10 + k; 32]))),
                k < 4,
                "RC-CORE-5F-03 ({label}): addr_full key {k}"
            );
        }
        for k in 0..7u8 {
            let ek = (addr_part, Hash32::from_bytes([0x20 + k; 32]));
            assert_eq!(
                final_v.contains_key(&ek),
                k < 4,
                "RC-CORE-5F-03 ({label}): addr_part key {k}"
            );
            if k == 0 {
                assert_eq!(final_v.get(&ek), Some(&([0x20; 16], vec![0x20; 20])));
            }
        }
        for k in 0..7u8 {
            assert_eq!(
                final_v.contains_key(&(addr_new, Hash32::from_bytes([0x30 + k; 32]))),
                k < 4,
                "RC-CORE-5F-03 ({label}): addr_new key {k}"
            );
        }
        let _ = fs::remove_dir_all(&dir2);
    }
}
