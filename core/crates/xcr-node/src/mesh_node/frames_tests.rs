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

//! Tests for [`super::frames`]: a packet no session opens never costs a peer its session and
//! never makes a node send to an address it does not know.

use super::frames::should_rehandshake;
use super::*;

/// A spoofed packet carries any source address: the node answers it only toward a peer it
/// knows, whose session has gone silent, and not twice within [`REHANDSHAKE_EVERY`].
#[test]
fn an_unreadable_packet_prompts_a_handshake_only_toward_a_known_silent_peer() {
    let now = Instant::now();
    let long_ago = now - REHANDSHAKE_SILENCE - REHANDSHAKE_EVERY;
    let just_now = now - Duration::from_millis(100);

    // A peer that kept a session this node lost (a restart), known from before: handshake.
    assert!(should_rehandshake(now, 64, true, None, None));
    // Its session went silent long ago: handshake again.
    assert!(should_rehandshake(now, 64, true, Some(long_ago), None));

    // An address the node does not know: nothing is sent, whatever the packet.
    assert!(!should_rehandshake(now, 1_200, false, None, None));
    // A live session: a packet it cannot open is someone else's, and changes nothing.
    assert!(!should_rehandshake(now, 64, true, Some(just_now), None));
    // At most one handshake per address per REHANDSHAKE_EVERY.
    assert!(!should_rehandshake(now, 64, true, None, Some(just_now)));
    assert!(should_rehandshake(now, 64, true, None, Some(long_ago)));
    // Too short to be an encrypted frame.
    assert!(!should_rehandshake(now, 23, true, None, None));
}

#[test]
#[allow(deprecated)]
fn live_mesh_nodes_reconcile_missing_shares_and_contract_ops_via_salted_sketches() {
    let dir = std::env::temp_dir().join(format!("xcr_sketch_frames_ifr20_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let dir_a = dir.join("node_a");
    let dir_b = dir.join("node_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let mut node_a = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir_a,
            seed_peers: Vec::new(),
            min_quorum_peers: 2,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    let bind_a = node_a.peers.actual_bind;

    let mut node_b = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir_b,
            seed_peers: vec![bind_a],
            min_quorum_peers: 2,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .unwrap();
    let bind_b = node_b.peers.actual_bind;

    // Drive handshake + Hello until both nodes have an authenticated session:
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let _ = node_a.step().unwrap();
        let _ = node_b.step().unwrap();
        let a_ready = node_a
            .peers
            .sessions
            .get(&bind_b)
            .is_some_and(|p| p.hello.is_some());
        let b_ready = node_b
            .peers
            .sessions
            .get(&bind_a)
            .is_some_and(|p| p.hello.is_some());
        if a_ready && b_ready {
            break;
        }
    }
    assert!(
        node_a
            .peers
            .sessions
            .get(&bind_b)
            .is_some_and(|p| p.hello.is_some())
            && node_b
                .peers
                .sessions
                .get(&bind_a)
                .is_some_and(|p| p.hello.is_some()),
        "nodes A and B must complete Noise handshake + Hello"
    );

    // Seed Node A with a valid Registration contract op that Node B does not yet hold:
    let chain = node_a.config.chain;
    let limit = Amount::from_credits(25).unwrap();
    let (reg_addr, reg_pk, reg_sig) =
        xcr_contracts::account_registration::sign_account_registration(
            &chain,
            &[0x77; 32],
            limit,
            Amount::ZERO,
        );
    let reg_req = NodeRpcRequest::RegisterAccount {
        address: reg_addr,
        public_key: reg_pk,
        grant_from_miner: Amount::ZERO,
        daily_limit: limit,
        signature: reg_sig,
    };
    let encoded_op = reg_req.encode();
    let op_id = xcr_p2p::contract_op_id(&encoded_op);
    assert!(node_b.settlement.contract_ops.missing(&[op_id]) == vec![op_id]);

    // Seed Node A with a valid Epoch-0 PoNC share from a distinct miner author (so neither
    // Node A's nor Node B's live background miner can supersede `share_id` mid-reconciliation),
    // while clearing Node B's Share-DAG so Node B must recover BOTH the share and the contract op
    // solely via salted sketches!
    let miner_c = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x66; 32]);
    let r0 = node_a.config.rules.rules_at(node_a.consensus.active_epoch);
    let share_c = ComputeShare::mine_cpu_share(
        node_a.consensus.active_epoch,
        &node_a.consensus.active_epoch_seed,
        miner_c.address(),
        None,
        Vec::new(),
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let share_id = share_c.id;
    assert_eq!(
        node_a.consensus.share_dag.upsert_best_cpu_share(share_c),
        Ok(true)
    );
    node_a.consensus.share_meta.insert(
        miner_c.address(),
        (miner_c.public_key(), miner_c.public_key()),
    );
    node_b.consensus.share_dag = new_share_dag(
        &node_b.config.rules,
        node_b.consensus.active_epoch,
        node_b.consensus.active_epoch_seed,
    );
    node_b.consensus.share_meta.clear();
    assert!(node_b.consensus.share_dag.shares().is_empty());

    // Insert the held op directly into Node A's `contract_ops` without eager broadcast:
    let _ = node_a
        .on_contract_op(
            "127.0.0.1:9".parse().unwrap(),
            P2pMessage::ContractOp {
                encoded_rpc: encoded_op.clone(),
            },
        )
        .unwrap();
    // Wait: `on_contract_op` broadcasts on `<= 4` peers, so reset Node B's `contract_ops` to empty
    // after draining any in-flight packet, then reconcile purely via `GossipSketch`:
    for _ in 0..8 {
        let _ = node_b.step().unwrap();
    }
    node_b.settlement.contract_ops = contract_ops::ContractOps::default();
    node_b.consensus.share_dag = new_share_dag(
        &node_b.config.rules,
        node_b.consensus.active_epoch,
        node_b.consensus.active_epoch_seed,
    );
    node_b.consensus.share_meta.clear();

    let share_sketch = xcr_p2p::build_sketch(
        &node_a.identity.local_address,
        &node_b.identity.local_address,
        xcr_p2p::GOSSIP_SKETCH_KIND_SHARES,
        node_a.consensus.active_epoch,
        101,
        &[share_id],
    );
    let op_sketch = xcr_p2p::build_sketch(
        &node_a.identity.local_address,
        &node_b.identity.local_address,
        xcr_p2p::GOSSIP_SKETCH_KIND_CONTRACT_OPS,
        node_a.consensus.active_epoch,
        102,
        &[op_id],
    );
    send_encrypted(
        &mut node_a.peers.endpoint,
        &mut node_a.peers.sessions,
        bind_b,
        &share_sketch,
    )
    .unwrap();
    send_encrypted(
        &mut node_a.peers.endpoint,
        &mut node_a.peers.sessions,
        bind_b,
        &op_sketch,
    )
    .unwrap();

    let recon_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < recon_deadline {
        let _ = node_b.step().unwrap();
        let _ = node_a.step().unwrap();
        let got_share = node_b
            .consensus
            .share_dag
            .shares()
            .iter()
            .any(|s| s.id == share_id);
        let got_op = node_b.settlement.contract_ops.missing(&[op_id]).is_empty();
        if got_share && got_op {
            break;
        }
    }

    assert!(
        node_b
            .consensus
            .share_dag
            .shares()
            .iter()
            .any(|s| s.id == share_id),
        "Node B must recover missing PoNC share via RequestSketchMissing"
    );
    assert!(
        node_b.settlement.contract_ops.missing(&[op_id]).is_empty(),
        "Node B must recover missing ContractOp via RequestSketchMissing"
    );

    drop(node_a);
    drop(node_b);
    let _ = fs::remove_dir_all(&dir);
}
