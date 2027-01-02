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

//! Proves CLAIM-SAFE-14.
//!
//! End-to-end node wiring for cryptographic digest-width agility (`Bits256` -> `Bits384` ->
//! `Bits512`) without WAL migration:
//! - Local `RuleSchedule` widening `Bits256` (Epoch 0) -> `Bits384` (Epoch 1) -> `Bits512` (Epoch 2);
//! - Zero WAL migration across reopen + `compact_checkpoint`, with mutation sensitivity at every width;
//! - Real `NodeState` snapshot pinning + `seal_chain_root.bin` (`40B` / `57B` / `73B`) and
//!   `seal_snapshots/<epoch>.bin` (`XCRSSN01` / `XCRSSN02`) persistence across restart;
//! - Real `SealEngine` + `SealVoteV2` + `SealCertificate::attests_state_commitment` +
//!   `check_certified_snapshot_commitment` accepting matching 384/512-bit commitments and
//!   rejecting 256-bit downgrades or bit-flipped commitments;
//! - `GetStateCommitment` RPC returning the active epoch's versioned envelope (`33B` / `49B` / `65B`).

use super::*;
use xcr_consensus::{SealEngine, SealTimeouts, SealVote, SealVoteKind, seal_vote_signing_bytes};
use xcr_epoch_kernel::seal::seal_header_id;
use xcr_epoch_kernel::seal_chain::{ChainTip, check_certified_snapshot_commitment};
use xcr_p2p::{ChannelTag, WireFrame};
use xcr_primitives::{DigestWidth, StateCommitment};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xcr_state_commitment_14_{tag}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn rpc_round_trip(node: &mut NodeState, req: &NodeRpcRequest) -> NodeRpcResponse {
    let mut client = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0x7270_009b,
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

fn certify_and_seal_epoch(
    node: &mut NodeState,
    time_unix: u64,
    expected_width: DigestWidth,
) -> (SealLink, StateCommitment) {
    let epoch = node.consensus.active_epoch;
    let r = *node.config.rules.rules_at(epoch);
    assert_eq!(r.state_commitment_width, expected_width);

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
        if wide_commitment.is_some() {
            let wire = P2pMessage::seal_vote(vote.clone());
            assert!(matches!(wire, P2pMessage::SealVoteV2 { .. }));
            assert_eq!(P2pMessage::decode(&wire.encode()), Some(wire));
        }
        let actions = engine.on_vote(vote);
        let cert = actions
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
    .unwrap();
    let pinned_commitment = node.durability.seal_chain.last_commitment();
    (link, pinned_commitment)
}

/// Proves CLAIM-SAFE-14.
#[test]
fn wide_state_commitments_widen_256_384_512_without_wal_migration_and_reject_downgrades() {
    let dir = temp_dir("widening");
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
        .unwrap()
        .with_local_test_activation(EpochId(2), |r| {
            r.state_commitment_width = DigestWidth::Bits512;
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
            rules: Some(rules.clone()),
        },
        None,
    )
    .unwrap();
    let chain = node.config.chain;
    let epoch0_seed = node.consensus.epoch0_seed;
    let base_time = 1_800_000_000u64;

    // Epoch 0: GetStateCommitment returns V1_256 (33 bytes, tag 1).
    let rpc0 = rpc_round_trip(&mut node, &NodeRpcRequest::GetStateCommitment);
    assert_eq!(
        rpc0,
        NodeRpcResponse::StateCommitmentInfo {
            epoch: EpochId(0),
            commitment_bytes: node
                .durability
                .ledger
                .state_commitment(DigestWidth::Bits256)
                .to_bytes(),
        }
    );
    if let NodeRpcResponse::StateCommitmentInfo {
        commitment_bytes, ..
    } = rpc0
    {
        assert_eq!(commitment_bytes.len(), 33);
        assert_eq!(commitment_bytes[0], StateCommitment::TAG_V1_256);
    }

    // Seal Epoch 0 -> opens Epoch 1 (Bits384 active): snapshot after Seal 0 is pinned at 384 bits!
    let (link0, snap0_commitment_384) =
        certify_and_seal_epoch(&mut node, base_time + 60, DigestWidth::Bits256);
    assert_eq!(node.consensus.active_epoch, EpochId(1));
    assert_eq!(snap0_commitment_384.digest_width(), DigestWidth::Bits384);
    let root_bytes_384 = fs::read(dir.join("seal_chain_root.bin")).unwrap();
    assert_eq!(
        root_bytes_384.len(),
        98,
        "V2_384 authenticated XCRSCR02 seal_chain_root.bin must be 8 + 1 + 8 + 49 + 32 = 98 bytes"
    );
    assert_eq!(
        xcr_state::disk_formats::decode_seal_chain_root_strict(&root_bytes_384).unwrap(),
        (EpochId(0), snap0_commitment_384)
    );

    // Reopening `SealChainStore` recovers exact 384-bit commitment.
    let reopened_1 = seal_chain_store::SealChainStore::open(
        &dir,
        chain,
        NetworkProfile::LocalDevnet,
        EpochId(1),
    )
    .unwrap();
    assert_eq!(reopened_1.last_commitment(), snap0_commitment_384);

    // GetStateCommitment at Epoch 1 returns V2_384 (49 bytes, tag 2).
    let rpc1 = rpc_round_trip(&mut node, &NodeRpcRequest::GetStateCommitment);
    let expected_ledger_384 = node
        .durability
        .ledger
        .state_commitment(DigestWidth::Bits384);
    assert_eq!(
        rpc1,
        NodeRpcResponse::StateCommitmentInfo {
            epoch: EpochId(1),
            commitment_bytes: expected_ledger_384.to_bytes(),
        }
    );
    if let NodeRpcResponse::StateCommitmentInfo {
        commitment_bytes, ..
    } = rpc1
    {
        assert_eq!(commitment_bytes.len(), 49);
        assert_eq!(commitment_bytes[0], StateCommitment::TAG_V2_384);
    }

    // Seal Epoch 1 (384-bit precommit attesting `snap0_commitment_384`) -> opens Epoch 2 (Bits512 active)!
    let (link1, snap1_commitment_512) =
        certify_and_seal_epoch(&mut node, base_time + 120, DigestWidth::Bits384);
    assert_eq!(node.consensus.active_epoch, EpochId(2));
    assert_eq!(snap1_commitment_512.digest_width(), DigestWidth::Bits512);
    let root_bytes_512 = fs::read(dir.join("seal_chain_root.bin")).unwrap();
    assert_eq!(
        root_bytes_512.len(),
        114,
        "V3_512 authenticated XCRSCR02 seal_chain_root.bin must be 8 + 1 + 8 + 65 + 32 = 114 bytes"
    );
    assert_eq!(
        xcr_state::disk_formats::decode_seal_chain_root_strict(&root_bytes_512).unwrap(),
        (EpochId(1), snap1_commitment_512)
    );

    // Verify Epoch 1's certificate attests `snap0_commitment_384`, rejects 256-bit downgrade & bit flip!
    let mut bundles = BTreeMap::new();
    bundles.insert(
        node.identity.local_address,
        node.identity.identity.validator_key_bundle().clone(),
    );
    let trusted = [ChainTip::genesis(epoch0_seed)];
    let links_01 = vec![link0.clone(), link1.clone()];
    let (at0, _) = check_certified_snapshot_commitment(
        &chain,
        &rules,
        1,
        &trusted,
        &links_01,
        &bundles,
        &snap0_commitment_384,
    )
    .expect("matching 384-bit snapshot commitment must pass");
    assert_eq!(at0.next_epoch, EpochId(1));

    // Reject 256-bit downgrade on a 384-bit epoch!
    let downgraded_256 = StateCommitment::v1(snapshot_server::commitment_root_prefix(
        &snap0_commitment_384,
    ));
    assert!(
        check_certified_snapshot_commitment(
            &chain,
            &rules,
            1,
            &trusted,
            &links_01,
            &bundles,
            &downgraded_256,
        )
        .is_err(),
        "256-bit downgrade must be rejected when rules require Bits384"
    );

    // Reject 1-bit flipped 384-bit commitment!
    let StateCommitment::V2_384(mut flipped_384) = snap0_commitment_384 else {
        panic!("expected V2_384")
    };
    flipped_384[47] ^= 0x01;
    assert!(
        check_certified_snapshot_commitment(
            &chain,
            &rules,
            1,
            &trusted,
            &links_01,
            &bundles,
            &StateCommitment::V2_384(flipped_384),
        )
        .is_err(),
        "bit-flipped 384-bit commitment must be rejected"
    );

    // GetStateCommitment at Epoch 2 returns V3_512 (65 bytes, tag 3).
    let rpc2 = rpc_round_trip(&mut node, &NodeRpcRequest::GetStateCommitment);
    let expected_ledger_512 = node
        .durability
        .ledger
        .state_commitment(DigestWidth::Bits512);
    assert_eq!(
        rpc2,
        NodeRpcResponse::StateCommitmentInfo {
            epoch: EpochId(2),
            commitment_bytes: expected_ledger_512.to_bytes(),
        }
    );
    if let NodeRpcResponse::StateCommitmentInfo {
        commitment_bytes, ..
    } = rpc2
    {
        assert_eq!(commitment_bytes.len(), 65);
        assert_eq!(commitment_bytes[0], StateCommitment::TAG_V3_512);
    }

    // Seal Epoch 2 (512-bit precommit attesting `snap1_commitment_512`) -> opens Epoch 3!
    let (link2, _) = certify_and_seal_epoch(&mut node, base_time + 180, DigestWidth::Bits512);
    let links_012 = vec![link0, link1, link2];
    let (at1, _) = check_certified_snapshot_commitment(
        &chain,
        &rules,
        1,
        &trusted,
        &links_012,
        &bundles,
        &snap1_commitment_512,
    )
    .expect("matching 512-bit snapshot commitment must pass");
    assert_eq!(at1.next_epoch, EpochId(2));

    // Reject 256-bit downgrade, 384-bit downgrade, and bit-flipped 512-bit commitment!
    assert!(
        check_certified_snapshot_commitment(
            &chain,
            &rules,
            1,
            &trusted,
            &links_012,
            &bundles,
            &downgraded_256,
        )
        .is_err()
    );
    assert!(
        check_certified_snapshot_commitment(
            &chain,
            &rules,
            1,
            &trusted,
            &links_012,
            &bundles,
            &snap0_commitment_384,
        )
        .is_err()
    );
    let StateCommitment::V3_512(mut flipped_512) = snap1_commitment_512 else {
        panic!("expected V3_512")
    };
    flipped_512[63] ^= 0x80;
    assert!(
        check_certified_snapshot_commitment(
            &chain,
            &rules,
            1,
            &trusted,
            &links_012,
            &bundles,
            &StateCommitment::V3_512(flipped_512),
        )
        .is_err()
    );

    // Flush snapshot writer and verify wide snapshots reload cleanly from `seal_snapshots/`.
    node.durability.seal_snapshot_writer.finish();
    let loaded_snaps = seal_snapshot_store::load_seal_snapshots(&dir, EpochId(3));
    assert!(
        loaded_snaps
            .iter()
            .any(|s| s.epoch == EpochId(1) && s.commitment == snap1_commitment_512),
        "wide 512-bit snapshot must survive seal_snapshots/ disk round-trip"
    );

    // Zero WAL migration: reopen + `compact_checkpoint()` preserves identical 256/384/512-bit
    // commitments, and a 1-bit balance mutation changes all three widths!
    let c256_before = node
        .durability
        .ledger
        .state_commitment(DigestWidth::Bits256);
    let c384_before = node
        .durability
        .ledger
        .state_commitment(DigestWidth::Bits384);
    let c512_before = node
        .durability
        .ledger
        .state_commitment(DigestWidth::Bits512);
    node.durability.ledger.compact_checkpoint().unwrap();
    drop(node);
    let wal_path = dir.join("credit.wal");
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_commitment(DigestWidth::Bits256), c256_before);
    assert_eq!(reopened.state_commitment(DigestWidth::Bits384), c384_before);
    assert_eq!(reopened.state_commitment(DigestWidth::Bits512), c512_before);

    let kp = xcr_contracts::keys::account_keypair(&[0xEE; 32]);
    reopened
        .append(WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_bits(1), Amount::from_bits(1)),
        })
        .unwrap();
    assert_ne!(reopened.state_commitment(DigestWidth::Bits256), c256_before);
    assert_ne!(reopened.state_commitment(DigestWidth::Bits384), c384_before);
    assert_ne!(reopened.state_commitment(DigestWidth::Bits512), c512_before);

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}
