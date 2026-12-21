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

//! Proves CLAIM-SAFE-06 and CLAIM-SAFE-24.
//!
//! End-to-end node wiring for the sealed work-per-credit EMA rate (`WorkPerCreditEma`):
//! - Live `apply_verified_seal` writes `WalRecord::SetWorkRate` when `records_work_rate = true`,
//!   mutating `state_merkle_root()`;
//! - Persists identically across WAL reopen, `compact_checkpoint()`, and `contract_snapshot_records()`;
//! - Answers `NodeRpcRequest::GetWorkCreditRate` over loopback RPC;
//! - Clamps per-epoch EMA movement to `|next - prev| <= max(1, prev / 100)` (`<= 1%/epoch`)
//!   under both huge work spikes and sudden work collapses (`CLAIM-SAFE-24`).

use super::*;
use xcr_consensus::{SealCertificate, SealPrecommit, SealVoteKind, seal_vote_signing_bytes};
use xcr_epoch_kernel::seal::seal_header_id;
use xcr_p2p::{ChannelTag, WireFrame};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_work_credit_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn rpc_round_trip(node: &mut NodeState, req: &NodeRpcRequest) -> NodeRpcResponse {
    let mut client = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0x7270_009a,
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

#[allow(clippy::too_many_arguments)]
fn mine_share_in_weight_band(
    epoch: EpochId,
    seed: &Hash32,
    author: Address,
    reward: Option<Address>,
    signal_bits: u32,
    floor_zero_bits: u32,
    min_weight: u64,
    max_weight: u64,
    vm: &PoncVmConfig,
) -> ComputeShare {
    let mut start_nonce = 0u64;
    loop {
        let sh = ComputeShare::mine_cpu_share_with_signals(
            epoch,
            seed,
            author,
            reward,
            Vec::new(),
            start_nonce,
            signal_bits,
            floor_zero_bits,
            vm,
        );
        if sh.verified_weight >= min_weight && sh.verified_weight <= max_weight {
            return sh;
        }
        let xcr_ponc::WorkProof::CpuVm { nonce, .. } = sh.work else {
            unreachable!("CPU VM share expected");
        };
        start_nonce = nonce.wrapping_add(1);
    }
}

fn seal_with_shares(
    node: &mut NodeState,
    time_unix: u64,
    shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
) {
    let epoch = node.consensus.active_epoch;
    let verified = verify_seal_shares(
        &node.config.rules,
        epoch,
        &node.consensus.active_epoch_seed,
        &node.consensus.last_seal_shares,
        &shares,
    )
    .unwrap();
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
        let r = *node.config.rules.rules_at(epoch);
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
        Amount::ZERO,
        time_unix,
        &[],
        &reserves,
        &shares,
        &verified,
        link,
    )
    .unwrap();
}

/// Proves CLAIM-SAFE-06 and CLAIM-SAFE-24.
#[test]
fn work_per_credit_ema_updates_on_real_seals_persists_and_bounds_volatility() {
    let dir = temp_dir("live");
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.records_work_rate = true;
            r.dynamic_ponc_difficulty = false;
            r.min_cpu_zero_bits = 1;
            r.ponc_vm = PoncVmConfig {
                scratchpad_words: 64,
                rounds: 64,
            };
        })
        .unwrap();
    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: Some(rules),
        },
        None,
    )
    .unwrap();

    assert_eq!(node.durability.ledger.work_per_credit_micros_ema, 0);
    let base_time = 1_800_000_000u64;

    // Seal Epoch 0 with a normal base-difficulty share (weight in [100, 250] for min_zero_bits=1).
    let r0 = *node.config.rules.rules_at(EpochId(0));
    let sh0 = mine_share_in_weight_band(
        EpochId(0),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        own_share_reward(&r0, &node.identity.local_reward_pk),
        node.config.rules.share_signal_bits_at(EpochId(0)),
        r0.min_cpu_zero_bits,
        100,
        250,
        &r0.ponc_vm,
    );
    let (val_pk, reward_pk) = (node.identity.local_val_pk, node.identity.local_reward_pk);
    seal_with_shares(&mut node, base_time, vec![(sh0, val_pk, reward_pk)]);

    let ema_0 = node.durability.ledger.work_per_credit_micros_ema;
    let work_0 = node.durability.ledger.last_epoch_verified_work;
    let dist_0 = node.durability.ledger.last_epoch_distributed_bits;
    assert!(
        ema_0 > 0,
        "EMA must be populated after sealing with records_work_rate=true"
    );
    assert!(work_0 > 0, "verified work must be recorded");
    assert!(dist_0 > 0, "distributed bits must be recorded");

    // Verify `state_merkle_root()` commits to the work-rate leaf (changing it mutates the root).
    let root_with_work_rate = node.durability.ledger.state_merkle_root();
    let mut stripped = (*node.durability.ledger).clone();
    stripped.work_per_credit_micros_ema = 0;
    stripped.last_epoch_verified_work = 0;
    stripped.last_epoch_distributed_bits = 0;
    stripped.recompute_state_tree();
    assert_ne!(
        stripped.state_merkle_root(),
        root_with_work_rate,
        "work-rate EMA must be committed inside state_merkle_root()"
    );

    // Verify `GetWorkCreditRate` RPC reports exact live values.
    assert_eq!(
        rpc_round_trip(&mut node, &NodeRpcRequest::GetWorkCreditRate),
        NodeRpcResponse::WorkCreditRate {
            epoch: EpochId(1),
            work_per_credit_micros_ema: u64::try_from(ema_0).unwrap(),
            last_verified_work: u64::try_from(work_0).unwrap(),
            last_distributed_bits: dist_0,
        }
    );

    // Verify persistence across `contract_snapshot_records()`, `compact_checkpoint()`, and WAL reopen.
    let snap_recs = node.durability.ledger.contract_snapshot_records(None);
    assert!(snap_recs.iter().any(|rec| matches!(
        rec,
        WalRecord::SetWorkRate {
            work_per_credit_micros_ema,
            last_verified_work,
            last_distributed_bits,
        } if *work_per_credit_micros_ema == ema_0
            && *last_verified_work == work_0
            && *last_distributed_bits == dist_0
    )));
    node.durability.ledger.compact_checkpoint().unwrap();
    // Copy compacted WAL to an isolated reopen dir because `node` holds the exclusive
    // `credit.wal.lock` writer lock while continuing to run below.
    let reopen_dir = dir.join("reopen_check");
    fs::create_dir_all(&reopen_dir).unwrap();
    let wal_copy = reopen_dir.join("credit.wal");
    fs::copy(dir.join("credit.wal"), &wal_copy).unwrap();
    let reopened = PersistentLedger::open(&wal_copy).unwrap();
    assert_eq!(reopened.work_per_credit_micros_ema, ema_0);
    assert_eq!(reopened.last_epoch_verified_work, work_0);
    assert_eq!(reopened.last_epoch_distributed_bits, dist_0);
    assert_eq!(reopened.state_merkle_root(), root_with_work_rate);
    drop(reopened);
    let _ = fs::remove_dir_all(&reopen_dir);

    // CLAIM-SAFE-24: Inject a huge work spike (>=50,000 weight, >250x normal) followed by a
    // sudden collapse back to base weight ([100, 250]) across consecutive seals, asserting
    // `|next - prev| <= max(1, prev / 100)`.
    let mut prev_ema = ema_0;
    for (idx, (min_w, max_w)) in [
        (50_000u64, u64::MAX),
        (50_000, u64::MAX),
        (100, 250),
        (100, 250),
    ]
    .into_iter()
    .enumerate()
    {
        let ep = node.consensus.active_epoch;
        let r = *node.config.rules.rules_at(ep);
        let sh = mine_share_in_weight_band(
            ep,
            &node.consensus.active_epoch_seed,
            node.identity.local_address,
            own_share_reward(&r, &node.identity.local_reward_pk),
            node.config.rules.share_signal_bits_at(ep),
            r.min_cpu_zero_bits,
            min_w,
            max_w,
            &r.ponc_vm,
        );
        seal_with_shares(
            &mut node,
            base_time + (idx as u64 + 1) * 60,
            vec![(sh, val_pk, reward_pk)],
        );
        let next_ema = node.durability.ledger.work_per_credit_micros_ema;
        let max_step = (prev_ema / 100).max(1);
        let diff = next_ema.abs_diff(prev_ema);
        assert!(
            diff <= max_step,
            "epoch {}: |{next_ema} - {prev_ema}| = {diff} exceeded 1% bound {max_step}",
            ep.0
        );
        assert_eq!(
            rpc_round_trip(&mut node, &NodeRpcRequest::GetWorkCreditRate),
            NodeRpcResponse::WorkCreditRate {
                epoch: node.consensus.active_epoch,
                work_per_credit_micros_ema: u64::try_from(next_ema).unwrap(),
                last_verified_work: u64::try_from(node.durability.ledger.last_epoch_verified_work)
                    .unwrap(),
                last_distributed_bits: node.durability.ledger.last_epoch_distributed_bits,
            }
        );
        prev_ema = next_ema;
    }

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}
