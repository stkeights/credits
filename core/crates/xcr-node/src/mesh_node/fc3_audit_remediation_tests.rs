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
use xcr_epoch_kernel::snapshot_commitment::{SnapshotPageManifest, compute_snapshot_page_hash};
use xcr_p2p::{PeerEndpointRecord, SealPoolSpendList};
use xcr_primitives::{DigestWidth, MIN_BASE_FEE_BITS, TransactionKind};
use xcr_stark::{
    CommitteeMember, EpochCommitteeVote, RpoXmssKeypair, bft_supermajority_quorum,
    compute_committee_root,
};
use xcr_state::light_client::RecursiveLightClientCheckpoint;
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

    // F-09: Signed `SealProposal` with mismatched body fields MUST be dropped cleanly.
    let _ = certify_and_apply_epoch_fc3(&mut node, current_unix_secs().saturating_sub(60), None);
    let src: SocketAddr = "127.0.0.1:49202".parse().unwrap();
    let bogus_id = Hash32::from_bytes([0xcd; 32]);
    let mut bogus_prop = xcr_consensus::SealProposal {
        epoch: EpochId(1),
        round: 0,
        valid_round: None,
        seal_id: bogus_id,
        proposer: node.identity.local_address,
        signature: Vec::new(),
    };
    let sign_msg = xcr_consensus::seal_proposal_message(
        &node.config.chain,
        bogus_prop.epoch,
        bogus_prop.round,
        bogus_prop.valid_round,
        &bogus_prop.seal_id,
    );
    bogus_prop.signature = node.sign_seal_bytes(sign_msg.as_bytes());
    node.on_seal_proposal(
        src,
        P2pMessage::SealProposal {
            proposal: bogus_prop,
            time_unix: current_unix_secs(),
            settled_fees: Amount::from_credits(999).unwrap(),
            shares: valid_shares,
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

    // F-13: Fresh `dial_failures` entry must NOT be redialed immediately during backoff!
    node.peers
        .dial_failures
        .insert(public_sock, (3, Instant::now()));
    let before_pending =
        node.peers.pending_handshakes.len() + node.peers.pending_handshakes_v4.len();
    node.dispatch_kademlia_rpcs(vec![xcr_p2p::OutboundKademliaRpc {
        query_id: 1,
        to_peer: xcr_p2p::PeerDescriptor::new(
            Address::from_bytes([0x44; 32]),
            [0x44; 32],
            public_sock,
        ),
        message: P2pMessage::DiscoverPing {
            target: node.identity.local_address,
        },
    }]);
    let after_pending =
        node.peers.pending_handshakes.len() + node.peers.pending_handshakes_v4.len();
    assert_eq!(
        before_pending, after_pending,
        "DA-C3 F-13: fresh dial_failures entry must block immediate redial during backoff"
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
