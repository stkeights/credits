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

//! Proves CLAIM-SAFE-05.
//!
//! End-to-end node wiring for the dynamic 1-bit fee floor (`LaneFeeMarket` across `fast_pay`,
//! `contract_seal`, and `shielded_pool`), epoch-rollover re-voting (`reconcile_and_retry`),
//! per-room congestion isolation, `elastic_fee_rooms = false` pinning, and the `GetFeeMarket` RPC.

use super::*;
use xcr_consensus::{SealCertificate, SealPrecommit, SealVoteKind, seal_vote_signing_bytes};
use xcr_contracts::cancellable_sends::sign_cancellable_send;
use xcr_epoch_kernel::seal::seal_header_id;
use xcr_p2p::{ChannelTag, WireFrame};
use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note};
use xcr_stark_circuits::pool_air::SpendInput;
use xcr_stark_circuits::pool_tx::{Deposit, build_pool_tx, note_from_bytes};

fn temp_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("xcr_fee_floor_wiring_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_test_node(dir: PathBuf, elastic_fee_rooms: bool) -> NodeState {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), move |r| {
            r.elastic_fee_rooms = elastic_fee_rooms;
            r.fast_pool_spends = true;
            r.shielded_pool_deposits = true;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .unwrap();
    build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir,
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: Some(rules),
        },
        None,
    )
    .unwrap()
}

fn rpc_round_trip(node: &mut NodeState, req: &NodeRpcRequest) -> NodeRpcResponse {
    let mut client = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0x7270_0099,
        Duration::from_secs(2),
    )
    .unwrap();
    let client_addr = client.local_addr();
    let frame = WireFrame {
        channel: ChannelTag::ClientRpcRequest,
        payload: req.encode(),
    };
    node.on_client_rpc(client_addr, frame).unwrap();
    let (_, pkt) = client.recv_packet().expect("rpc reply datagram");
    NodeRpcResponse::decode(&pkt.frame.payload).expect("valid rpc response")
}

/// Seals `node`'s current epoch via the real `NodeState::apply_seal` path (Genesis for Epoch 0,
/// certified single-validator quorum for Epoch >= 1).
fn seal_one_epoch(node: &mut NodeState, time_unix: u64) {
    let epoch = node.consensus.active_epoch;
    let r = *node.config.rules.rules_at(epoch);
    let share = ComputeShare::mine_cpu_share_with_signals(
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
        share,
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
    .unwrap();
    let reserves = SealReserves::default();
    let settled_fees = Amount::from_bits(node.settlement.unsettled_fee_bits.max(0) as u128);
    let (header, next_committee) = seal_agreement::header_of(
        &node.seal_place(),
        time_unix,
        &[],
        &reserves,
        settled_fees,
        &shares,
        &verified,
        None,
    );
    let seal_id = seal_header_id(&node.config.chain, &header);
    let proof = if epoch == EpochId(0) {
        SealProof::Genesis(shares.clone())
    } else {
        let state_root = node.durability.seal_chain.last_root();
        let reported_unix = r.median_seal_clock.then_some(time_unix);
        let vote_msg = seal_vote_signing_bytes(
            &node.config.chain,
            epoch,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            state_root,
            reported_unix,
            None,
        );
        let sig = node
            .identity
            .identity
            .validator_keypair_mut()
            .sign(&vote_msg)
            .to_bytes();
        SealProof::Certified(SealCertificate {
            epoch,
            round: 0,
            seal_id,
            precommits: vec![SealPrecommit {
                validator: node.identity.local_address,
                state_root,
                signature: sig,
                reported_unix,
                wide_state_commitment: None,
            }],
        })
    };
    let link = SealLink {
        header,
        proof,
        next_committee: SealLink::seats_of(&next_committee),
    };
    node.apply_seal(
        epoch,
        settled_fees,
        time_unix,
        &[],
        &reserves,
        &shares,
        &verified,
        link,
    )
    .unwrap();
}

fn signed_fast_transfer(
    chain: &ChainDomain,
    sender_kp: &mut Keypair,
    amount_bits: u128,
    fee_bits: u128,
    nonce: u64,
) -> (Transaction, [u8; 32], Vec<u8>) {
    let blind = xcr_crypto::Scalar::hash_from_parts("XCR.TEST.FEE_FLOOR.BP", &[&[0x42; 32]]);
    let (commitment_pt, proof_obj) =
        BulletproofRange64::prove(Amount::from_bits(amount_bits), blind, 64, &[0x42u8; 32])
            .unwrap();
    let vc = commitment_pt.to_bytes();
    let proof = proof_obj.to_bytes();
    let kind = TransactionKind::FastTransfer {
        from: sender_kp.address(),
        to_stealth: Address::from_bytes([0x99; 32]),
        stealth_view_tag: 7,
        amount: Amount::from_bits(amount_bits),
        fee: Amount::from_bits(fee_bits),
        nonce,
        commitment: domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&vc]),
        innocence_nullifier: None,
    };
    let id = tx_signing_digest(chain, &kind);
    let sig = sender_kp
        .sign_publishing_key_bundle(id.as_bytes())
        .unwrap()
        .to_bytes();
    (Transaction::new(id, kind, sig), vc, proof)
}

/// Proves CLAIM-SAFE-05.
#[test]
fn elastic_fee_rooms_drop_to_one_bit_accept_rollover_and_isolate_congestion() {
    let dir = temp_dir("elastic");
    let mut node = build_test_node(dir.clone(), true);
    let chain = node.config.chain;
    let base_time = 1_800_000_000u64;

    // Prepare Alice & Bob keys, a 1-bit fast transfer, and a contract op paying 1 bit/weight-unit
    // (`SR-19`: non-safety contract ops scale `contract_min_fee_bits()` by `operation_weight_units`).
    let elastic_floor = xcr_primitives::ELASTIC_FEE_FLOOR_BITS;
    let elastic_floor_u64 = u64::try_from(elastic_floor).unwrap();
    let alice_seed = [0xA5u8; 32];
    let mut alice_kp = xcr_contracts::keys::account_keypair(&alice_seed);
    let bob_kp = xcr_contracts::keys::account_keypair(&[0xB5u8; 32]);
    let (tx_1bit, vc_1bit, bp_1bit) = signed_fast_transfer(
        &chain,
        &mut alice_kp,
        1_000 * elastic_floor,
        elastic_floor,
        0,
    );
    let make_contract_op = |fee_bits: u128, salt_byte: u8| -> (NodeRpcRequest, usize) {
        let send = sign_cancellable_send(
            &chain,
            &alice_seed,
            &bob_kp.address(),
            Amount::from_bits(5_000 * elastic_floor),
            base_time + 7_200,
            Amount::from_bits(fee_bits),
            [salt_byte; 16],
        )
        .unwrap();
        let req = NodeRpcRequest::CreateCancellableSend {
            send_id: send.send_id,
            sender: send.sender,
            sender_pubkey: send.sender_pubkey,
            recipient: send.recipient,
            amount: send.amount,
            cancel_until_unix: send.cancel_until_unix,
            fee: send.fee,
            salt: send.salt,
            sig: send.sig,
        };
        let len = req.encode().len();
        (req, len)
    };
    let (op_probe, op_probe_len) = make_contract_op(elastic_floor, 0x20);
    let contract_weight_units =
        xcr_state_transition::operation_weight_units(&op_probe, op_probe_len);
    let (op_1bit, op_1bit_len) =
        make_contract_op(u128::from(contract_weight_units) * elastic_floor, 0x21);
    assert_eq!(op_1bit_len, op_probe_len);

    // 1. Epoch 0 starts at MIN_BASE_FEE_BITS across all 3 rooms, rejecting 1-bit txs.
    let base_fee = xcr_primitives::MIN_BASE_FEE_BITS;
    let base_fee_u64 = u64::try_from(base_fee).unwrap();
    assert_eq!(node.fast_pay_min_fee_bits(), base_fee);
    assert_eq!(node.contract_min_fee_bits(), base_fee);
    assert_eq!(node.pool_room_min_fee_bits(), base_fee);
    assert_eq!(
        rpc_round_trip(&mut node, &NodeRpcRequest::GetFeeMarket),
        NodeRpcResponse::FeeMarketInfo {
            epoch: EpochId(0),
            elastic_active: true,
            fast_pay_min_fee_bits: base_fee,
            contract_min_fee_bits: base_fee,
            pool_min_fee_bits: base_fee,
        }
    );
    let mut locks = BTreeMap::new();
    let err = validate_fast_transfer_state(
        &chain,
        &tx_1bit,
        &vc_1bit,
        &bp_1bit,
        &node.durability.ledger,
        &mut locks,
        false,
        node.fast_pay_min_fee_bits(),
        node.consensus.active_epoch,
        base_time / 86_400,
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, PaymentRejection::FeeTooLow), "{err:?}");

    // Verify Epoch 0's 10-bit floor rejects 1-bit contract op on a funded Epoch 0 ledger too
    // (explicitly checking fee rejection, not missing-account rejection).
    let dir_ep0 = temp_dir("ep0_funded");
    let mut ep0_node = build_test_node(dir_ep0.clone(), true);
    ep0_node
        .durability
        .ledger
        .append_batch(vec![
            WalRecord::UpsertAccount {
                address: alice_kp.address(),
                public_key: alice_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(500).unwrap(),
                    Amount::from_credits(500).unwrap(),
                ),
            },
            WalRecord::UpsertAccount {
                address: bob_kp.address(),
                public_key: bob_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            },
        ])
        .unwrap();
    match ep0_node
        .check_contract_op_at(&op_1bit, op_1bit_len, base_time)
        .unwrap()
    {
        contract_ops::OpCheck::Answer(NodeRpcResponse::ContractReceipt {
            accepted,
            message,
            ..
        }) => {
            assert!(
                !accepted && message.to_lowercase().contains("fee"),
                "Epoch 0 10-bit floor must reject 1-bit contract op for fee: {message}"
            );
        }
        _ => panic!("expected Epoch 0 1-bit contract op rejection"),
    }
    drop(ep0_node);
    let _ = fs::remove_dir_all(&dir_ep0);

    // 2. Seal Epoch 0 first (so real Epoch 0 emission settles before funding Accounts on `node`),
    // then fund Alice & Bob and create a shielded-pool deposit for the 1-bit pool spend check.
    seal_one_epoch(&mut node, base_time + 60);
    assert_eq!(node.consensus.active_epoch, EpochId(1));
    let expected_ep1_floor = base_fee - (base_fee / 8).max(1);
    assert_eq!(node.fast_pay_min_fee_bits(), expected_ep1_floor);
    assert_eq!(node.contract_min_fee_bits(), expected_ep1_floor);
    assert_eq!(node.pool_room_min_fee_bits(), expected_ep1_floor);

    node.durability
        .ledger
        .append_batch(vec![
            WalRecord::UpsertAccount {
                address: alice_kp.address(),
                public_key: alice_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(500).unwrap(),
                    Amount::from_credits(500).unwrap(),
                ),
            },
            WalRecord::UpsertAccount {
                address: bob_kp.address(),
                public_key: bob_kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            },
        ])
        .unwrap();

    // Seed a shielded-pool deposit so we can validate a 1-bit shielded pool spend.
    let alice_sk = SpendingKey::from_seed(&[0xC5u8; 32]);
    let mut note_tree = NoteTree::new();
    let dep_fee = base_fee_u64.saturating_mul(256);
    let dep_amount = dep_fee.saturating_add(10_000_000_000u64);
    let dep_note =
        create_note(&alice_sk.address(), dep_amount - dep_fee, b"", &[0x11; 32]).unwrap();
    let mut dep_tx = build_pool_tx(
        &chain,
        note_tree.root(),
        &[],
        &[dep_note],
        dep_fee,
        Some(Deposit {
            from: alice_kp.address(),
            amount: dep_amount,
            public_key: alice_kp.public_key(),
            signature: Vec::new(),
        }),
        None,
        [0x12; 32],
    )
    .unwrap();
    dep_tx.deposit.as_mut().unwrap().signature = alice_kp
        .sign_publishing_key_bundle(dep_tx.tx_id(&chain).as_bytes())
        .unwrap()
        .to_bytes();
    let dep_req = NodeRpcRequest::PqPoolTransact {
        tx_bytes: dep_tx.to_bytes(),
    };
    let (_, applied) = crate::pq_pool::execute_pq_pool_rpc(
        &chain,
        &dep_req,
        &mut node.durability.ledger,
        &mut node.settlement.unsettled_fee_bits,
        node.config.rules.rules_at(EpochId(1)),
    )
    .unwrap()
    .unwrap();
    assert!(applied);
    let note_pos = note_tree.append(dep_tx.outputs[0].cm).unwrap();
    record_seal_anchor(&mut node.durability.ledger).unwrap();

    let enc_note =
        note_from_bytes(&node.durability.ledger.pq_pool_notes[note_pos as usize]).unwrap();
    let decrypted = alice_sk.incoming_viewing_key().decrypt(&enc_note).unwrap();
    let out_probe = create_note(
        &alice_sk.address(),
        decrypted.value - elastic_floor_u64,
        b"",
        &[0x31; 32],
    )
    .unwrap();
    let pool_tx_probe = build_pool_tx(
        &chain,
        note_tree.root(),
        &[SpendInput {
            position: note_pos as u32,
            path: note_tree.path(note_pos).unwrap(),
            ask: alice_sk.ask,
            nk: alice_sk.nk,
            note: decrypted.clone(),
        }],
        &[out_probe],
        elastic_floor_u64,
        None,
        None,
        [0x32; 32],
    )
    .unwrap();
    let pool_floor_fee_u64 =
        u64::try_from(xcr_state_transition::pq_pool::pq_pool_weight_min_fee_bits(
            pool_tx_probe.to_bytes().len().saturating_add(4096),
            elastic_floor,
        ))
        .unwrap();
    let out_1bit = create_note(
        &alice_sk.address(),
        decrypted.value - pool_floor_fee_u64,
        b"",
        &[0x31; 32],
    )
    .unwrap();
    let pool_tx_1bit = build_pool_tx(
        &chain,
        note_tree.root(),
        &[SpendInput {
            position: note_pos as u32,
            path: note_tree.path(note_pos).unwrap(),
            ask: alice_sk.ask,
            nk: alice_sk.nk,
            note: decrypted,
        }],
        &[out_1bit],
        pool_floor_fee_u64,
        None,
        None,
        [0x32; 32],
    )
    .unwrap();
    let pool_spend_1bit = PoolSpend::decode(&chain, &pool_tx_1bit.to_bytes()).unwrap();

    // At Epoch 1 (8-bit floor), 1-bit pool spend is still rejected.
    let anchors = node.durability.ledger.pq_pool_fast.anchors.clone();
    assert!(
        check_spend(
            &chain,
            &pool_spend_1bit,
            &node.durability.ledger,
            node.pool_room_min_fee_bits(),
            &anchors,
            false,
        )
        .is_err(),
        "Epoch 1 8-bit floor must reject 1-bit pool spend"
    );

    // Finish enough quiet seals until all 3 rooms step down to `ELASTIC_FEE_FLOOR_BITS`.
    let mut quiet_epoch = 1u64;
    while node.fast_pay_min_fee_bits() > elastic_floor {
        quiet_epoch += 1;
        seal_one_epoch(&mut node, base_time + quiet_epoch * 60);
        assert!(
            quiet_epoch <= 64,
            "fee floor must reach elastic floor cleanly"
        );
    }
    let floor_epoch = node.consensus.active_epoch;
    let floor_time = base_time + floor_epoch.0 * 60;
    assert_eq!(node.fast_pay_min_fee_bits(), elastic_floor);
    assert_eq!(node.contract_min_fee_bits(), elastic_floor);
    assert_eq!(node.pool_room_min_fee_bits(), elastic_floor);
    assert_eq!(
        rpc_round_trip(&mut node, &NodeRpcRequest::GetFeeMarket),
        NodeRpcResponse::FeeMarketInfo {
            epoch: floor_epoch,
            elastic_active: true,
            fast_pay_min_fee_bits: elastic_floor,
            contract_min_fee_bits: elastic_floor,
            pool_min_fee_bits: elastic_floor,
        }
    );

    // 1-bit fast transfer, 1-bit contract op, and 1-bit pool spend all accepted!
    let mut locks_ok = BTreeMap::new();
    validate_fast_transfer_state(
        &chain,
        &tx_1bit,
        &vc_1bit,
        &bp_1bit,
        &node.durability.ledger,
        &mut locks_ok,
        false,
        node.fast_pay_min_fee_bits(),
        node.consensus.active_epoch,
        floor_time / 86_400,
        None,
        None,
    )
    .expect("1-bit fast transfer accepted at 1-bit floor");

    assert!(
        matches!(
            node.check_contract_op_at(&op_1bit, op_1bit_len, floor_time)
                .unwrap(),
            contract_ops::OpCheck::WouldRun { .. }
        ),
        "1-bit contract op accepted at 1-bit floor"
    );

    let anchors = node.durability.ledger.pq_pool_fast.anchors.clone();
    check_spend(
        &chain,
        &pool_spend_1bit,
        &node.durability.ledger,
        node.pool_room_min_fee_bits(),
        &anchors,
        false,
    )
    .expect("1-bit pool spend accepted at 1-bit floor");

    // 3. Epoch-rollover re-vote path (`fast_path_coordinator.rs::reconcile_and_retry`):
    // A pending 1-bit transfer whose `votes_epoch` belongs to the previous epoch must be re-voted
    // using `self.fast_pay_min_fee_bits()` (1 bit), NOT the sticky 10-bit `min_base_fee_bits`.
    node.settlement.non_equivocation_locks.clear();
    node.settlement.vote_queue.clear();
    node.settlement.pending_votes.insert(
        77,
        PendingQuorumRequest {
            client_addr: "127.0.0.1:0".parse().unwrap(),
            tx: tx_1bit.clone(),
            value_commitment: vc_1bit,
            bulletproof_672: bp_1bit.clone(),
            votes: Vec::new(),
            signed_weight: 0,
            votes_epoch: EpochId(floor_epoch.0 - 1), // stale previous epoch -> triggers re-vote!
            started_at: Instant::now(),
            last_retry: Instant::now() - Duration::from_secs(1),
        },
    );
    node.reconcile_and_retry().unwrap();
    assert!(
        node.settlement
            .vote_queue
            .iter()
            .any(|q| q.request_id == 77 && q.tx_id == tx_1bit.id),
        "epoch-rollover re-vote must admit 1-bit transfer at live 1-bit floor"
    );

    // 4. Congestion in ONE room (`fast_pay` > 50% of 8,672) raises ONLY `fast_pay` above 1 bit
    // and rejects 1-bit fast transfers, while idle `contract_seal` and `shielded_pool` stay at 1 bit!
    node.settlement.fee_rooms.on_epoch_sealed(6_000, 0, 0);
    assert!(node.fast_pay_min_fee_bits() > elastic_floor);
    assert_eq!(node.contract_min_fee_bits(), elastic_floor);
    assert_eq!(node.pool_room_min_fee_bits(), elastic_floor);
    assert_eq!(
        rpc_round_trip(&mut node, &NodeRpcRequest::GetFeeMarket),
        NodeRpcResponse::FeeMarketInfo {
            epoch: floor_epoch,
            elastic_active: true,
            fast_pay_min_fee_bits: node.fast_pay_min_fee_bits(),
            contract_min_fee_bits: elastic_floor,
            pool_min_fee_bits: elastic_floor,
        }
    );
    let mut locks_cong = BTreeMap::new();
    let cong_err = validate_fast_transfer_state(
        &chain,
        &tx_1bit,
        &vc_1bit,
        &bp_1bit,
        &node.durability.ledger,
        &mut locks_cong,
        false,
        node.fast_pay_min_fee_bits(),
        node.consensus.active_epoch,
        floor_time / 86_400,
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(cong_err, PaymentRejection::FeeTooLow));
    assert!(matches!(
        node.check_contract_op_at(&op_1bit, op_1bit_len, floor_time)
            .unwrap(),
        contract_ops::OpCheck::WouldRun { .. }
    ));

    // Congesting `contract_seal` (>50% of 256) raises `contract_min_fee_bits()` above the elastic
    // floor and rejects the floor-priced contract op while keeping idle `shielded_pool` at floor.
    node.settlement.fee_rooms.on_epoch_sealed(0, 200, 0);
    assert!(node.contract_min_fee_bits() > elastic_floor);
    assert_eq!(node.pool_room_min_fee_bits(), elastic_floor);
    match node
        .check_contract_op_at(&op_1bit, op_1bit_len, floor_time)
        .unwrap()
    {
        contract_ops::OpCheck::Answer(NodeRpcResponse::ContractReceipt {
            accepted,
            message,
            ..
        }) => {
            assert!(
                !accepted && message.to_lowercase().contains("fee"),
                "congested contract room must reject 1-bit/unit op: {message}"
            );
        }
        _ => panic!("expected congested contract op rejection"),
    }

    // 5. When `elastic_fee_rooms = false`, rooms stay pinned at 10 bits across quiet seals.
    let dir_fixed = temp_dir("fixed");
    let mut fixed = build_test_node(dir_fixed.clone(), false);
    for i in 0..10u64 {
        seal_one_epoch(&mut fixed, base_time + (i + 1) * 60);
    }
    assert_eq!(fixed.fast_pay_min_fee_bits(), base_fee);
    assert_eq!(fixed.contract_min_fee_bits(), base_fee);
    assert_eq!(fixed.pool_room_min_fee_bits(), base_fee);
    assert_eq!(
        rpc_round_trip(&mut fixed, &NodeRpcRequest::GetFeeMarket),
        NodeRpcResponse::FeeMarketInfo {
            epoch: EpochId(10),
            elastic_active: false,
            fast_pay_min_fee_bits: base_fee,
            contract_min_fee_bits: base_fee,
            pool_min_fee_bits: base_fee,
        }
    );

    drop(node);
    drop(fixed);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_fixed);
}
