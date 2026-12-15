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

use super::*;
use xcr_contracts::wire::{Codec, Hash, Unique32};
use xcr_crypto::{Keypair, SignatureScheme};

/// Earn-only work is retired and every node refuses it, but it still decodes, so a node can
/// tell what it refuses.
#[test]
fn earn_only_shares_round_trip_in_gossip() {
    let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
    let share = ComputeShare {
        id: Hash32::from_bytes([1; 32]),
        epoch: EpochId(42),
        author: phone.address(),
        parents: Vec::new(),
        work: WorkProof::EarnOnlyCpu {
            nonce: 77,
            digest: Hash32::from_bytes([2; 32]),
        },
        verified_weight: 31_000,
        signal_bits: 0,
        reward: None,
    };
    let msg = P2pMessage::GossipShare {
        share,
        author_pubkey: phone.public_key(),
        reward_pubkey: phone.public_key(),
    };
    let bytes = msg.encode();
    assert_eq!(bytes.len(), msg.encoded_size_hint());
    assert_eq!(P2pMessage::decode(&bytes), Some(msg));
}

#[test]
fn seal_agreement_messages_round_trip_and_stay_within_one_packet() {
    let mut validator = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
    let signature = validator.sign(b"any message").to_bytes();
    let validator = validator;
    let share = |i: u32| {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_le_bytes());
        ComputeShare {
            id: Hash32::from_bytes(id),
            epoch: EpochId(9),
            author: validator.address(),
            parents: Vec::new(),
            work: WorkProof::CpuVm {
                nonce: u64::from(i),
                digest: Hash32::from_bytes([3; 32]),
            },
            verified_weight: 31_000,
            signal_bits: 0,
            reward: Some(validator.address()),
        }
    };
    let shares: Vec<_> = (0..3)
        .map(|i| (share(i), validator.public_key(), validator.public_key()))
        .collect();
    let seal_id = Hash32::from_bytes([7; 32]);
    let proposal = SealProposal {
        epoch: EpochId(9),
        round: 2,
        valid_round: Some(1),
        seal_id,
        proposer: validator.address(),
        signature: signature.clone(),
    };
    let vote = SealVote {
        epoch: EpochId(9),
        round: 2,
        kind: xcr_consensus::SealVoteKind::Precommit,
        seal_id: Some(seal_id),
        state_root: Hash32([7u8; 32]),
        validator: validator.address(),
        signature: signature.clone(),
        reported_unix: None,
        wide_state_commitment: None,
    };
    let certificate = SealCertificate {
        epoch: EpochId(9),
        round: 2,
        seal_id,
        precommits: vec![xcr_consensus::SealPrecommit {
            validator: validator.address(),
            state_root: Hash32([7u8; 32]),
            signature: signature.clone(),
            reported_unix: None,
            wide_state_commitment: None,
        }],
    };
    for msg in [
        P2pMessage::SealProposal {
            proposal: proposal.clone(),
            time_unix: 1_800_000_000,
            settled_fees: Amount::from_bits(55),
            shares: shares.clone(),
            ops: vec![Hash32([3u8; 32]), Hash32([4u8; 32])],
            reserves: SealReserves {
                account_nonce_pins: vec![
                    (Address::from_bytes([1u8; 32]), 7),
                    (Address::from_bytes([2u8; 32]), 0),
                ],
                stealth: vec![(Address::from_bytes([5u8; 32]), Amount::from_bits(900))],
                pool: None,
                relay: None,
                dag_batches: None,
            },
            next_epoch_seed: Hash32([8u8; 32]),
            next_committee_root: Hash32([9u8; 32]),
            endurance_after: Amount::from_bits(77),
        },
        P2pMessage::RequestStealthFunding {
            one_time_addresses: vec![Address::from_bytes([6u8; 32])],
        },
        P2pMessage::ContractOp {
            encoded_rpc: vec![9u8; 40],
        },
        P2pMessage::RequestContractOps {
            ids: vec![Hash32([3u8; 32])],
        },
        P2pMessage::SealVote { vote },
        P2pMessage::SealCommit {
            certificate: certificate.clone(),
        },
        P2pMessage::RequestSeal {
            epoch: EpochId(9),
            seal_id,
        },
        P2pMessage::GenesisSeal {
            time_unix: 1_800_000_000,
            shares: shares.clone(),
        },
    ] {
        let bytes = msg.encode();
        assert_eq!(bytes.len(), msg.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&bytes), Some(msg));
        // No prefix of a message is itself a message.
        assert!(P2pMessage::decode(&bytes[..bytes.len() - 1]).is_none());
    }

    // The largest proposal (a full share budget and a hybrid signature) and the largest
    // certificate (every one of 21 members, all hybrid) each fit one transport packet.
    let per_share = seal_shares_wire_bytes(&shares[..1]);
    let full: Vec<_> = (0..(MAX_SEAL_SHARES_WIRE_BYTES / per_share).min(MAX_EPOCH_SEAL_SHARES))
        .map(|i| {
            (
                share(i as u32),
                validator.public_key(),
                validator.public_key(),
            )
        })
        .collect();
    // Addresses in rising order.
    let order_key = |i: u32| {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&i.to_be_bytes());
        key
    };
    let biggest = P2pMessage::SealProposal {
        proposal,
        time_unix: 1,
        settled_fees: Amount::ZERO,
        shares: full,
        ops: (0..MAX_SEAL_OPS as u32)
            .map(|i| xcr_crypto::domain_hash("test.op", &[&i.to_le_bytes()]))
            .collect(),
        reserves: SealReserves {
            account_nonce_pins: (0..MAX_SEAL_RESERVED_ACCOUNTS as u32)
                .map(|i| (Address::from_bytes(order_key(i)), u64::from(i)))
                .collect(),
            stealth: (0..MAX_SEAL_RESERVED_STEALTH as u32)
                .map(|i| (Address::from_bytes(order_key(i)), Amount::from_bits(1)))
                .collect(),
            pool: Some(SealPoolListRef {
                digest: Hash32([7u8; 32]),
                spends: MAX_SEAL_POOL_SPENDS as u32,
                releases: MAX_SEAL_POOL_RELEASES as u32,
            }),
            relay: Some(SealRelayRef {
                receipt_bundle_digest: Hash32([8u8; 32]),
                confirm_ms: 400,
                relay_count: 12,
            }),
            dag_batches: Some(SealDagOrderRef {
                digest: Hash32([9u8; 32]),
                wave_count: 5,
                op_count: MAX_SEAL_OPS as u32,
            }),
        },
        next_epoch_seed: Hash32([8u8; 32]),
        next_committee_root: Hash32([9u8; 32]),
        endurance_after: Amount::from_bits(u64::MAX),
    };
    assert!(biggest.encode().len() <= crate::MAX_FRAGMENTED_PACKET_BYTES);
    assert_eq!(P2pMessage::decode(&biggest.encode()), Some(biggest));
    // Reserves name an address once and in address order, so they have one encoding.
    for accounts in [
        vec![
            (Address::from_bytes([2u8; 32]), 0),
            (Address::from_bytes([1u8; 32]), 0),
        ],
        vec![
            (Address::from_bytes([1u8; 32]), 0),
            (Address::from_bytes([1u8; 32]), 1),
        ],
    ] {
        let mut bytes = Vec::new();
        SealReserves {
            account_nonce_pins: accounts,
            stealth: Vec::new(),
            pool: None,
            relay: None,
            dag_batches: None,
        }
        .encode_into(&mut bytes);
        assert_eq!(SealReserves::decode_from(&bytes, &mut 0), None);
    }
    // A seal names an operation once, and at most `MAX_SEAL_OPS` of them.
    let mut twice = Vec::new();
    let op_ids = Unique32(0..=MAX_SEAL_OPS, Hash);
    op_ids.put(&vec![Hash32([1u8; 32]), Hash32([1u8; 32])], &mut twice);
    assert_eq!(op_ids.take(&twice, &mut 0), None);
    let mut too_many = Vec::new();
    op_ids.put(&vec![Hash32::ZERO; MAX_SEAL_OPS + 1], &mut too_many);
    assert_eq!(op_ids.take(&too_many, &mut 0), None);
    let everyone = P2pMessage::SealCommit {
        certificate: SealCertificate {
            precommits: vec![
                certificate.precommits[0].clone();
                xcr_consensus::MAX_COMMITTEE_MEMBERS
            ],
            ..certificate
        },
    };
    let bytes = everyone.encode();
    assert!(bytes.len() <= crate::MAX_FRAGMENTED_PACKET_BYTES);
    assert_eq!(P2pMessage::decode(&bytes), Some(everyone));
}

#[test]
fn a_seal_with_more_shares_than_the_budget_is_refused() {
    let author = Keypair::from_seed(SignatureScheme::Ed25519, [0x62; 32]);
    let share = |i: u32| {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_le_bytes());
        ComputeShare {
            id: Hash32::from_bytes(id),
            epoch: EpochId(0),
            author: author.address(),
            // Parents make a share bigger without making the list longer.
            parents: vec![Hash32::from_bytes([9; 32]); 8],
            work: WorkProof::CpuVm {
                nonce: u64::from(i),
                digest: Hash32::from_bytes([3; 32]),
            },
            verified_weight: 1,
            signal_bits: 0,
            reward: None,
        }
    };
    let one = [(share(0), author.public_key(), author.public_key())];
    let per_share = seal_shares_wire_bytes(&one);
    let count = MAX_SEAL_SHARES_WIRE_BYTES / per_share + 1;
    assert!(count <= MAX_EPOCH_SEAL_SHARES);
    let shares: Vec<_> = (0..count as u32)
        .map(|i| (share(i), author.public_key(), author.public_key()))
        .collect();
    let over = P2pMessage::GenesisSeal {
        time_unix: 1,
        shares: shares.clone(),
    };
    assert!(P2pMessage::decode(&over.encode_unchecked()).is_none());
    let within = P2pMessage::GenesisSeal {
        time_unix: 1,
        shares: shares[..count - 1].to_vec(),
    };
    assert_eq!(P2pMessage::decode(&within.encode()), Some(within));
}

#[test]
fn hello_round_trips_and_ignores_fields_a_later_release_appends() {
    let hello = P2pMessage::Hello {
        chain_id_hash: hello_chain_id_hash("xcr-testnet-beta-2027", 2),
        protocol_version: 1,
        max_known_version: 2,
        build_number: 119,
        feature_bits: 0,
    };
    let bytes = hello.encode();
    assert_eq!(bytes.len(), hello.encoded_size_hint());
    assert_eq!(P2pMessage::decode(&bytes), Some(hello.clone()));
    // A later release appends fields: this release still reads the ones it knows.
    let mut extended = bytes.clone();
    extended.extend_from_slice(&[0xee; 12]);
    assert_eq!(P2pMessage::decode(&extended), Some(hello));
    // Truncated: refused.
    assert_eq!(P2pMessage::decode(&bytes[..bytes.len() - 1]), None);
    assert_ne!(
        hello_chain_id_hash("xcr-mainnet-2027", 1),
        hello_chain_id_hash("xcr-testnet-beta-2027", 1)
    );
    // Two runs of one network are different networks.
    assert_ne!(
        hello_chain_id_hash("xcr-testnet-beta-2027", 1),
        hello_chain_id_hash("xcr-testnet-beta-2027", 2)
    );
}

/// Shares that commit to a reward address travel under work tags 6 and 7 and come back with
/// the same address; shares that don't keep tags 1 and 4. A release without tags 6 and 7
/// refuses the message (unknown work tag) rather than reading it as an unbound share.
#[test]
fn reward_bound_shares_round_trip_under_their_own_work_tags() {
    let seed = Hash32::from_bytes([0x3c; 32]);
    let cfg = xcr_ponc::PoncVmConfig::devnet_profile();
    let miner = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x31; 32]);
    let wallet = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x32; 32]);
    let cpu = |reward| {
        ComputeShare::mine_cpu_share(
            EpochId(2),
            &seed,
            miner.address(),
            reward,
            vec![],
            0,
            3,
            &cfg,
        )
    };
    let zk = |reward| {
        ComputeShare::new_zk_prover_share(
            EpochId(2),
            &seed,
            miner.address(),
            reward,
            vec![],
            4,
            Hash32::from_bytes([0x3d; 32]),
        )
    };
    let bound = Some(wallet.address());
    for (share, tag) in [
        (cpu(None), 1),
        (cpu(bound), 6),
        (zk(None), 4),
        (zk(bound), 7),
    ] {
        let msg = P2pMessage::GossipShare {
            share: share.clone(),
            author_pubkey: miner.public_key(),
            reward_pubkey: wallet.public_key(),
        };
        let bytes = msg.encode();
        assert_eq!(bytes.len(), msg.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&bytes), Some(msg));
        // The work tag sits right after the share's fixed fields and signal bits.
        let tag_at = 1 + 32 + 8 + 32 + 4 + 8 + 4;
        assert_eq!(bytes[tag_at], tag);
    }
    // Relabelling a bound share's work tag as unbound leaves the address unread: refused.
    let msg = P2pMessage::GossipShare {
        share: cpu(bound),
        author_pubkey: miner.public_key(),
        reward_pubkey: wallet.public_key(),
    };
    let mut bytes = msg.encode();
    bytes[1 + 32 + 8 + 32 + 4 + 8 + 4] = 1;
    assert_eq!(P2pMessage::decode(&bytes), None);
}

/// What a release from before `Hello` does with one: its decoder has no tag 26, so the
/// message is dropped like any unknown tag and the session carries on.
#[test]
fn unknown_message_tags_are_dropped_not_fatal() {
    let mut bytes = P2pMessage::GossipAck { id: 1 }.encode();
    bytes[0] = 200;
    assert_eq!(P2pMessage::decode(&bytes), None);
}

#[test]
fn sync_pages_respect_the_budget_and_reassemble_exactly() {
    let mut items = Vec::with_capacity(3_001);
    items.push(SyncItem::Header {
        active_epoch: EpochId(5),
        settled_epoch: EpochId(4),
        active_epoch_seed: Hash32::from_bytes([0xaa; 32]),
        circulating_supply: Amount::from_credits(500).unwrap(),
        total_burned: Amount::from_bits(1_500),
        endurance_balance: Amount::from_bits(1_500),
        unsettled_fee_bits: 0,
        seal_time_unix: 1_800_000_000,
    });
    for i in 0u32..3_000 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, seed);
        items.push(SyncItem::Account {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(25).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        });
    }

    let starts = paginate_sync_items(&items);
    let total_pages = (starts.len() - 1) as u32;
    assert!(total_pages >= 5, "3,000 accounts span several pages");
    let mut reassembled = Vec::new();
    for page in 0..total_pages {
        let range = starts[page as usize] as usize..starts[page as usize + 1] as usize;
        let msg = P2pMessage::SyncChunkResponse {
            snapshot_id: 7,
            page,
            total_pages,
            items: items[range].to_vec(),
        };
        let encoded = msg.encode();
        assert!(
            encoded.len() <= MAX_SYNC_PAGE_BYTES,
            "{} bytes",
            encoded.len()
        );
        let Some(P2pMessage::SyncChunkResponse {
            items: page_items, ..
        }) = P2pMessage::decode(&encoded)
        else {
            panic!("expected SyncChunkResponse");
        };
        reassembled.extend(page_items);
    }
    assert_eq!(reassembled, items);
    assert_eq!(paginate_sync_items(&[]), vec![0]);

    // A page claiming to be past the end, or holding too many items, is refused.
    let bad = P2pMessage::SyncChunkResponse {
        snapshot_id: 7,
        page: 3,
        total_pages: 3,
        items: Vec::new(),
    };
    assert_eq!(P2pMessage::decode(&bad.encode()), None);
}

/// A page holding items from a newer release: known items still decode, an unknown optional
/// item is kept as `Unrecognized` (the node skips it), an unknown critical one is flagged so
/// the node can stop and ask for an upgrade, and a corrupt known item still fails the page.
/// An Account's spare commitment travels in catch-up sync: one byte while unset, 33 when
/// set, and a set slot of all zeros (a second way to say "unset") is refused.
#[test]
fn an_account_sync_item_carries_its_spare_commitment() {
    let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x51; 32]);
    let mut state = AccountState::new(
        Amount::from_credits(25).unwrap(),
        Amount::from_credits(50).unwrap(),
    );
    let frame = |state: &AccountState| {
        let mut out = Vec::new();
        SyncItem::Account {
            address: kp.address(),
            public_key: kp.public_key(),
            state: state.clone(),
        }
        .encode_framed(&mut out);
        out
    };
    let unset = frame(&state);
    state.aux_commitment = Hash32::from_bytes([0xC3; 32]);
    let set = frame(&state);
    assert_eq!(set.len(), unset.len() + 32);
    for (bytes, want) in [(&unset, Hash32::ZERO), (&set, state.aux_commitment)] {
        let mut pos = 0;
        let Some(SyncItem::Account { state: got, .. }) = SyncItem::decode_framed(bytes, &mut pos)
        else {
            panic!("a Pocket item must decode");
        };
        assert_eq!(pos, bytes.len());
        assert_eq!(got.aux_commitment, want);
    }
    let mut zeroed = set.clone();
    let n = zeroed.len();
    zeroed[n - 32..].fill(0);
    assert!(SyncItem::decode_framed(&zeroed, &mut 0).is_none());
    let mut bad_flag = unset.clone();
    *bad_flag.last_mut().unwrap() = 2;
    assert!(SyncItem::decode_framed(&bad_flag, &mut 0).is_none());
}

#[test]
fn sync_pages_step_over_items_from_a_newer_release() {
    let known = SyncItem::FinalizedTx(Hash32::from_bytes([7; 32]));
    let optional = SyncItem::Unrecognized {
        critical: false,
        body: vec![200, 1, 2, 3],
    };
    let critical = SyncItem::Unrecognized {
        critical: true,
        body: vec![201, 9, 9],
    };
    let msg = P2pMessage::SyncChunkResponse {
        snapshot_id: 1,
        page: 0,
        total_pages: 1,
        items: vec![
            known.clone(),
            optional.clone(),
            critical.clone(),
            known.clone(),
        ],
    };
    let bytes = msg.encode();
    assert_eq!(bytes.len(), msg.encoded_size_hint());
    let Some(P2pMessage::SyncChunkResponse { items, .. }) = P2pMessage::decode(&bytes) else {
        panic!("a page with unknown items must still decode");
    };
    assert_eq!(
        items,
        vec![known.clone(), optional, critical, known.clone()]
    );
    assert!(items[2].is_critical() && !items[1].is_critical());

    // A known tag whose body is cut short is corruption, not a newer item.
    let mut framed = Vec::new();
    known.encode_framed(&mut framed);
    let cut = framed.len() - 1;
    framed.truncate(cut);
    framed[1..5].copy_from_slice(&((cut - 5) as u32).to_le_bytes());
    assert_eq!(SyncItem::decode_framed(&framed, &mut 0), None);
}

#[test]
fn oversized_items_get_a_page_of_their_own() {
    let items = vec![
        SyncItem::FinalizedTx(Hash32::from_bytes([1; 32])),
        SyncItem::ContractRecord(vec![5; MAX_SYNC_PAGE_BYTES + 1_000]),
        SyncItem::FinalizedTx(Hash32::from_bytes([2; 32])),
    ];
    assert_eq!(paginate_sync_items(&items), vec![0, 1, 2, 3]);
}

#[test]
fn key_bundle_sync_items_travel_alone_and_round_trip() {
    use xcr_crypto::Keypair;
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x3c; 32]);
    let bundle = kp.hybrid_key_bundle().unwrap().clone();
    let items = vec![
        SyncItem::FinalizedTx(Hash32::from_bytes([1; 32])),
        SyncItem::KeyBundle {
            address: kp.address(),
            bundle: bundle.clone(),
        },
        SyncItem::FinalizedTx(Hash32::from_bytes([2; 32])),
    ];
    assert_eq!(items[1].encoded_len(), 1 + 32 + 1_984);

    let msg = P2pMessage::SyncChunkResponse {
        snapshot_id: 7,
        page: 0,
        total_pages: 1,
        items: items.clone(),
    };
    assert_eq!(P2pMessage::decode(&msg.encode()), Some(msg));

    // A corrupted bundle (Schnorr key not on the curve) is rejected.
    let mut out = Vec::new();
    items[1].encode_into(&mut out);
    out[33..65].fill(0xff);
    assert!(SyncItem::decode_from(&out, &mut 0).is_none());
}

#[test]
fn p2p_node_release_swarm_messages_round_trip() {
    let msgs = vec![
        P2pMessage::AnnounceNodeRelease {
            manifest_text: "format=XCR_NODE_RELEASE_V1\nbuild_number=150\n".to_owned(),
        },
        P2pMessage::RequestReleaseChunk {
            build_number: 150,
            target: "linux-x86_64".to_owned(),
            chunk_index: 2,
        },
        P2pMessage::ReleaseChunkData {
            build_number: 150,
            target: "linux-x86_64".to_owned(),
            chunk_index: 2,
            total_chunks: 8,
            chunk_bytes: vec![0x7f; 32 * 1024],
            merkle_proof: vec![Hash32::from_bytes([1; 32]), Hash32::from_bytes([2; 32])],
        },
    ];
    for m in msgs {
        assert_eq!(P2pMessage::decode(&m.encode()), Some(m));
    }
}

#[test]
fn genesis_proof_carries_a_bounded_header_chain_and_no_header_pair() {
    let chain = |n: usize| -> Vec<[u8; 80]> { (0..n).map(|i| [i as u8; 80]).collect() };
    for n in [MIN_GENESIS_CHAIN_HEADERS, 300, MAX_GENESIS_CHAIN_HEADERS] {
        let msg = P2pMessage::AnnounceGenesisProof { headers: chain(n) };
        let raw = msg.encode();
        assert_eq!(raw.len(), 1 + 2 + n * 80);
        assert_eq!(raw.len(), msg.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&raw), Some(msg));
    }
    // The largest proof fits one fragmented transport packet with room for framing.
    const { assert!(1 + 2 + MAX_GENESIS_CHAIN_HEADERS * 80 < crate::MAX_FRAGMENTED_PACKET_BYTES / 2) };

    // Too few or too many headers, a count that disagrees with the bytes, trailing bytes.
    for n in [
        0,
        1,
        2,
        MIN_GENESIS_CHAIN_HEADERS - 1,
        MAX_GENESIS_CHAIN_HEADERS + 1,
    ] {
        let raw = P2pMessage::AnnounceGenesisProof { headers: chain(n) }.encode_unchecked();
        assert!(P2pMessage::decode(&raw).is_none(), "{n} headers");
    }
    let good = P2pMessage::AnnounceGenesisProof { headers: chain(8) }.encode();
    assert!(P2pMessage::decode(&good[..good.len() - 1]).is_none());
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(P2pMessage::decode(&trailing).is_none());
    let mut overclaims = good.clone();
    overclaims[1..3].copy_from_slice(&(MAX_GENESIS_CHAIN_HEADERS as u16).to_le_bytes());
    assert!(P2pMessage::decode(&overclaims).is_none());
    let mut forged_count = vec![27u8];
    forged_count.extend_from_slice(&u16::MAX.to_le_bytes());
    assert!(P2pMessage::decode(&forged_count).is_none());

    // The retired 161-byte message (tag, parent header, child header) is not accepted,
    // whatever its first bytes happen to be.
    for fill in [0x00u8, 0x02, 0x07, 0xff] {
        let mut legacy = vec![27u8];
        legacy.extend_from_slice(&[fill; 160]);
        assert!(P2pMessage::decode(&legacy).is_none(), "fill {fill:#x}");
    }

    let ask = P2pMessage::RequestGenesisProof;
    assert_eq!(ask.encode(), vec![34u8]);
    assert_eq!(ask.encoded_size_hint(), 1);
    assert_eq!(P2pMessage::decode(&[34]), Some(ask));
    assert!(P2pMessage::decode(&[34, 0]).is_none());
}

#[test]
fn forged_length_headers_on_tiny_packets_never_overallocate_or_panic() {
    // Forged `SyncChunkResponse` claiming 2,048 items in 21 bytes (~4.1 MB if uncapped):
    let mut forged_sync = vec![11u8];
    forged_sync.extend_from_slice(&7u64.to_le_bytes());
    forged_sync.extend_from_slice(&0u32.to_le_bytes());
    forged_sync.extend_from_slice(&1u32.to_le_bytes());
    forged_sync.extend_from_slice(&(MAX_SYNC_PAGE_ITEMS as u32).to_le_bytes());
    assert!(P2pMessage::decode(&forged_sync).is_none());

    // Forged `DiscoverPong` claiming `u32::MAX` peers in 12 bytes:
    let mut forged_pong = vec![2u8, 4, 8, 8, 8, 8, 0x1d, 0x25];
    forged_pong.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(P2pMessage::decode(&forged_pong).is_none());

    // A forged genesis seal claiming 512 shares on a truncated slice:
    let mut forged_seal = vec![44u8];
    forged_seal.extend_from_slice(&1u64.to_le_bytes());
    forged_seal.extend_from_slice(&0u64.to_le_bytes());
    forged_seal.extend_from_slice(&(MAX_EPOCH_SEAL_SHARES as u32).to_le_bytes());
    assert!(P2pMessage::decode(&forged_seal).is_none());

    // The retired uncertified seal (tag 12) and optional-certificate seal (tag 28) no
    // longer decode at all, whatever follows the tag.
    for tag in [12u8, 28u8] {
        let mut retired = vec![tag];
        retired.extend_from_slice(&1u64.to_le_bytes());
        retired.extend_from_slice(&0u64.to_le_bytes());
        retired.extend_from_slice(&0u32.to_le_bytes());
        assert!(P2pMessage::decode(&retired).is_none());
        retired.push(0);
        assert!(P2pMessage::decode(&retired).is_none());
    }

    // Forged `CommitSummary` and `RequestCommits` claiming 64 hashes in 5 bytes:
    for tag in [13u8, 14u8] {
        let mut pkt = vec![tag];
        pkt.extend_from_slice(&64u32.to_le_bytes());
        assert!(P2pMessage::decode(&pkt).is_none());
    }

    // The retired, uncertified `SyncItem::EpochProof` (tag 15) is no longer read:
    let mut forged_proof = vec![15u8];
    forged_proof.extend_from_slice(&[0xaa; 32]);
    forged_proof.extend_from_slice(&1u128.to_le_bytes());
    forged_proof.extend_from_slice(&0u32.to_le_bytes());
    assert!(SyncItem::decode_from(&forged_proof, &mut 0).is_none());

    // Forged `SyncItem::SealBody` claiming 512 shares in 33 bytes:
    let mut forged_body = vec![18u8];
    forged_body.extend_from_slice(&3u64.to_le_bytes());
    forged_body.extend_from_slice(&0u32.to_le_bytes());
    forged_body.extend_from_slice(&0u32.to_le_bytes());
    forged_body.extend_from_slice(&0u32.to_le_bytes());
    forged_body.extend_from_slice(&0u64.to_le_bytes());
    forged_body.extend_from_slice(&(MAX_EPOCH_SEAL_SHARES as u32).to_le_bytes());
    assert!(SyncItem::decode_from(&forged_body, &mut 0).is_none());

    // Forged `GossipShare` claiming `u32::MAX` parent hashes:
    let mut forged_share = vec![5u8];
    forged_share.extend_from_slice(&[0x11; 32]);
    forged_share.extend_from_slice(&1u64.to_le_bytes());
    forged_share.extend_from_slice(&[0x22; 32]);
    forged_share.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(P2pMessage::decode(&forged_share).is_none());
}

/// A seal's reserves name its pool-spend list only when it has one, so a seal without one keeps
/// the bytes (and the id) it had before lists existed (`docs/CONSENSUS_PONC.md` §4.3.1).
#[test]
fn a_pool_spend_list_is_named_by_the_reserves_without_changing_older_seals() {
    let plain = SealReserves {
        account_nonce_pins: vec![(Address::from_bytes([1u8; 32]), 7)],
        stealth: Vec::new(),
        pool: None,
        relay: None,
        dag_batches: None,
    };
    let mut old = Vec::new();
    old.extend_from_slice(&1u32.to_le_bytes());
    old.extend_from_slice(&[1u8; 32]);
    old.extend_from_slice(&7u64.to_le_bytes());
    old.extend_from_slice(&0u32.to_le_bytes());
    let mut bytes = Vec::new();
    plain.encode_into(&mut bytes);
    assert_eq!(bytes, old);

    let list = SealPoolSpendList {
        spends: vec![Hash32([1u8; 32]), Hash32([2u8; 32])],
        releases: Vec::new(),
    };
    assert!(list.is_well_formed());
    let with_list = SealReserves {
        pool: list.reference(),
        ..plain.clone()
    };
    let mut bytes = Vec::new();
    with_list.encode_into(&mut bytes);
    assert_eq!(bytes.len(), with_list.encoded_len());
    assert_eq!(
        SealReserves::decode_from(&bytes, &mut 0),
        Some(with_list.clone())
    );
    // The digest commits to every id and to the order.
    let swapped = SealPoolSpendList {
        spends: vec![Hash32([2u8; 32]), Hash32([1u8; 32])],
        releases: Vec::new(),
    };
    assert!(!swapped.is_well_formed());
    assert_ne!(swapped.digest(), list.digest());
    assert_eq!(SealPoolSpendList::default().reference(), None);
    // An empty or oversized list is never named.
    for (spends, releases) in [(0u32, 0u32), (MAX_SEAL_POOL_SPENDS as u32 + 1, 0)] {
        let mut bad = Vec::new();
        SealReserves {
            pool: Some(SealPoolListRef {
                digest: Hash32([3u8; 32]),
                spends,
                releases,
            }),
            ..plain.clone()
        }
        .encode_into(&mut bad);
        assert_eq!(SealReserves::decode_from(&bad, &mut 0), None);
    }
}

#[test]
fn gossip_share_rejects_non_canonical_w_tag_2_state_12() {
    let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);
    let share = ComputeShare {
        id: Hash32::from_bytes([9; 32]),
        epoch: EpochId(7),
        author: phone.address(),
        parents: Vec::new(),
        work: WorkProof::RecursiveZkState {
            verified_tx_count: 10,
            zk_nonce: 0,
            state_root: Hash32::from_bytes([4; 32]),
            proof_digest: Hash32::from_bytes([5; 32]),
        },
        verified_weight: 31_000,
        signal_bits: 0,
        reward: None,
    };
    let msg = P2pMessage::GossipShare {
        share,
        author_pubkey: phone.public_key(),
        reward_pubkey: phone.public_key(),
    };
    let canonical = msg.encode();
    assert_eq!(P2pMessage::decode(&canonical), Some(msg));

    // Craft legacy non-canonical w_tag = 2 (omitting the 8-byte zk_nonce):
    // Header: 1 (msg tag) + 32 (id) + 8 (epoch) + 32 (author) + 4 (p_count=0) + 8 (weight) + 4 (signal) = offset 89.
    assert_eq!(canonical[89], 4);
    let mut non_canonical = Vec::new();
    non_canonical.extend_from_slice(&canonical[..89]);
    non_canonical.push(2); // w_tag = 2
    non_canonical.extend_from_slice(&canonical[90..94]); // verified_tx_count
    non_canonical.extend_from_slice(&canonical[102..]); // skip 8-byte zk_nonce, keep roots + pubkeys
    assert_eq!(P2pMessage::decode(&non_canonical), None);
}

#[test]
fn v1_batch_and_direct_stealth_fast_tx_p2p_round_trip_malleability_and_hostile_fuzz() {
    use crate::wire_test_kit::{
        XorShift, assert_never_panics, hostile_variants, length_bombs, mutations,
    };
    use xcr_consensus::{
        BatchVote, InclusionProof, QuorumCertificate, plain_wire_value_commitment,
        plaintext_fast_transfer_commitment, tx_signing_digest,
    };
    use xcr_primitives::{
        ChainDomain, MAX_BATCH_FAST_OUTPUTS, MAX_DIRECT_STEALTH_OUTPUTS, StealthTransferOutput,
    };

    let chain = ChainDomain::new("xcr-v1-wire-test", Hash32::from_bytes([0x77; 32]));
    let other_chain = ChainDomain::new("xcr-v1-wire-other", Hash32::from_bytes([0x77; 32]));
    let sender = Address::from_bytes([0x11; 32]);
    let mk_out = |i: u8| StealthTransferOutput {
        to_stealth: Address::from_bytes([0x20 + i; 32]),
        stealth_view_tag: 0x80 + i,
        amount: Amount::from_bits(1_000 * u64::from(i)),
    };

    let (plain_val, plain_commit) =
        plaintext_fast_transfer_commitment(&sender, 9, Amount::from_bits(1_000));
    let kinds = vec![
        TransactionKind::FastTransfer {
            from: sender,
            to_stealth: mk_out(1).to_stealth,
            stealth_view_tag: mk_out(1).stealth_view_tag,
            amount: mk_out(1).amount,
            fee: Amount::from_bits(10),
            nonce: 9,
            commitment: plain_commit,
            innocence_nullifier: None,
        },
        TransactionKind::BatchFastTransfer {
            from: sender,
            outputs: Vec::new(),
            fee: Amount::from_bits(20),
            nonce: 9,
            expires_epoch: EpochId(120),
        },
        TransactionKind::BatchFastTransfer {
            from: sender,
            outputs: vec![mk_out(1)],
            fee: Amount::from_bits(10),
            nonce: 9,
            expires_epoch: EpochId(120),
        },
        TransactionKind::BatchFastTransfer {
            from: sender,
            outputs: (1..=MAX_BATCH_FAST_OUTPUTS as u8).map(mk_out).collect(),
            fee: Amount::from_bits(45),
            nonce: 9,
            expires_epoch: EpochId(1_440),
        },
        TransactionKind::DirectStealthTransfer {
            input_one_time_address: Address::from_bytes([0x31; 32]),
            input_amount: Amount::from_bits(1_010),
            spend_pub: [0x41; 32],
            stealth_tweak: [0x51; 32],
            outputs: vec![mk_out(1)],
            fee: Amount::from_bits(10),
            expires_epoch: EpochId(200),
        },
        TransactionKind::DirectStealthTransfer {
            input_one_time_address: Address::from_bytes([0x32; 32]),
            input_amount: Amount::from_bits(3_015),
            spend_pub: [0x42; 32],
            stealth_tweak: [0x52; 32],
            outputs: (1..=MAX_DIRECT_STEALTH_OUTPUTS as u8).map(mk_out).collect(),
            fee: Amount::from_bits(15),
            expires_epoch: EpochId(200),
        },
    ];

    // Domain-separated signing digests are all pairwise distinct and network-bound:
    let digests: Vec<Hash32> = kinds.iter().map(|k| tx_signing_digest(&chain, k)).collect();
    for i in 0..digests.len() {
        assert_ne!(digests[i], tx_signing_digest(&other_chain, &kinds[i]));
        for j in (i + 1)..digests.len() {
            assert_ne!(digests[i], digests[j]);
        }
    }
    assert_ne!(plain_val, plain_wire_value_commitment(&digests[0]));

    let cert = QuorumCertificate {
        epoch: EpochId(115),
        votes: vec![BatchVote {
            validator: Address::from_bytes([0x99; 32]),
            proof: InclusionProof {
                leaf_count: 1,
                index: 0,
                siblings: Vec::new(),
            },
            signature: vec![0x5a; 65],
        }],
    };

    let mut rng = XorShift::new(0x5631_5032_5001);
    for (idx, kind) in kinds.into_iter().enumerate() {
        let id = digests[idx];
        let tx = Transaction {
            id,
            kind,
            signature_bytes: vec![0xcd; if idx % 2 == 0 { 65 } else { 3_375 }],
        };
        let mut raw_tx = Vec::new();
        wire::encode_fast_tx(&tx, &mut raw_tx);
        assert_eq!(raw_tx.len(), wire::fast_tx_encoded_len(&tx));
        let mut pos = 0;
        assert_eq!(wire::decode_fast_tx(&raw_tx, &mut pos), Some(tx.clone()));
        assert_eq!(pos, raw_tx.len());

        let vote_req = P2pMessage::QuorumVoteRequest {
            request_id: 42 + idx as u64,
            tx: tx.clone(),
            value_commitment: plain_wire_value_commitment(&id),
            bulletproof_672: Vec::new(),
        };
        let commit_msg = P2pMessage::FinalityCommit {
            tx: tx.clone(),
            fee_worker: Amount::from_bits(7),
            fee_burned: Amount::from_bits(2),
            certificate: cert.clone(),
        };
        for msg in [vote_req, commit_msg] {
            let encoded = msg.encode();
            assert_eq!(encoded.len(), msg.encoded_size_hint());
            assert_eq!(P2pMessage::decode(&encoded), Some(msg.clone()));
            for m in mutations(&encoded) {
                if let Some(accepted) = P2pMessage::decode(&m) {
                    assert_eq!(accepted.encode(), m, "non-canonical P2P fast-tx decode");
                }
            }
            let hostile = hostile_variants(&mut rng, &encoded, 200).chain(length_bombs(&encoded));
            assert_never_panics("P2P V1 fast-tx message", hostile, P2pMessage::decode);
        }
    }

    // Explicit non-canonical malleability checks on raw fast_tx wire layout:
    // Offsets inside fast_tx:
    // 0..32 id, 32..64 word1, 64..96 word2, 96 byte_a, 97..105 u64_a,
    // 105..113 u64_b, 113..121 u64_c, 121..153 hash_d, 153 disc_tag, 154 count (for tag 2).
    let cancel_tx = Transaction {
        id: Hash32::from_bytes([1; 32]),
        kind: TransactionKind::BatchFastTransfer {
            from: sender,
            outputs: Vec::new(),
            fee: Amount::from_bits(20),
            nonce: 1,
            expires_epoch: EpochId(55),
        },
        signature_bytes: vec![7; 65],
    };
    let mut cancel_raw = Vec::new();
    wire::encode_fast_tx(&cancel_tx, &mut cancel_raw);
    assert_eq!(cancel_raw[153], 2);
    assert_eq!(cancel_raw[154], 0);

    // 1. Non-zero padding in hash_d[8..32] on disc_tag == 2 must be rejected:
    for pad_idx in (121 + 8)..153 {
        let mut dirty = cancel_raw.clone();
        dirty[pad_idx] = 1;
        assert_eq!(wire::decode_fast_tx(&dirty, &mut 0), None);
    }
    // 2. count == 0 with non-zero word2_addr, byte_a, or u64_a must be rejected:
    for dirty_idx in [64usize, 95, 96, 97, 104] {
        let mut dirty = cancel_raw.clone();
        dirty[dirty_idx] = 1;
        assert_eq!(wire::decode_fast_tx(&dirty, &mut 0), None);
    }
    // 3. count > MAX_BATCH_FAST_OUTPUTS (9) on disc_tag == 2 must be rejected:
    let mut batch9 = Vec::new();
    batch9.extend_from_slice(&cancel_raw[..154]);
    batch9.push((MAX_BATCH_FAST_OUTPUTS + 1) as u8);
    for _ in 1..=(MAX_BATCH_FAST_OUTPUTS + 1) {
        batch9.extend_from_slice(&[0xaa; 41]);
    }
    batch9.extend_from_slice(&cancel_raw[155..]);
    assert_eq!(wire::decode_fast_tx(&batch9, &mut 0), None);

    // 4. DirectStealthTransfer (disc_tag == 3) rejects byte_a == 0 and byte_a > 2:
    let direct_tx = Transaction {
        id: Hash32::from_bytes([2; 32]),
        kind: TransactionKind::DirectStealthTransfer {
            input_one_time_address: sender,
            input_amount: Amount::from_bits(510),
            spend_pub: [3; 32],
            stealth_tweak: [4; 32],
            outputs: vec![mk_out(1)],
            fee: Amount::from_bits(10),
            expires_epoch: EpochId(99),
        },
        signature_bytes: vec![8; 65],
    };
    let mut direct_raw = Vec::new();
    wire::encode_fast_tx(&direct_tx, &mut direct_raw);
    assert_eq!(direct_raw[153], 3);
    assert_eq!(direct_raw[96], 1);

    let mut direct0 = Vec::new();
    direct0.extend_from_slice(&direct_raw[..154]);
    direct0[96] = 0;
    direct0.extend_from_slice(&direct_raw[154 + 41..]);
    assert_eq!(wire::decode_fast_tx(&direct0, &mut 0), None);

    let mut direct3 = Vec::new();
    direct3.extend_from_slice(&direct_raw[..154]);
    direct3[96] = (MAX_DIRECT_STEALTH_OUTPUTS + 1) as u8;
    for _ in 0..=(MAX_DIRECT_STEALTH_OUTPUTS) {
        direct3.extend_from_slice(&[0xbb; 41]);
    }
    direct3.extend_from_slice(&direct_raw[154 + 41..]);
    assert_eq!(wire::decode_fast_tx(&direct3, &mut 0), None);

    // 5. Unknown disc_tag >= 4 rejected:
    for bad_tag in [4u8, 5, 127, 255] {
        let mut unknown = direct_raw.clone();
        unknown[153] = bad_tag;
        assert_eq!(wire::decode_fast_tx(&unknown, &mut 0), None);
    }
}

#[test]
fn p2p_tags_67_through_75_round_trip_and_enforce_wire_bounds() {
    let mut validator = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let mut receiver = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    let chain = NetworkProfile::Mainnet.chain_domain();

    // Tag 41 vs Tag 67 via `P2pMessage::seal_vote`.
    let v1_vote = SealVote {
        epoch: EpochId(12),
        round: 1,
        kind: xcr_consensus::SealVoteKind::Precommit,
        seal_id: Some(Hash32::from_bytes([0x11; 32])),
        state_root: Hash32::from_bytes([0x22; 32]),
        validator: validator.address(),
        signature: validator.sign(b"v1-vote").to_bytes(),
        reported_unix: None,
        wide_state_commitment: None,
    };
    let msg_v1 = P2pMessage::seal_vote(v1_vote.clone());
    assert!(matches!(msg_v1, P2pMessage::SealVote { .. }));
    let raw_v1 = msg_v1.encode();
    assert_eq!(raw_v1[0], 41);
    assert_eq!(P2pMessage::decode(&raw_v1), Some(msg_v1));

    let v2_vote = SealVote {
        reported_unix: Some(1_800_000_000),
        wide_state_commitment: Some(StateCommitment::V2_384([0x33; 48])),
        ..v1_vote.clone()
    };
    let msg_v2 = P2pMessage::seal_vote(v2_vote);
    assert!(matches!(msg_v2, P2pMessage::SealVoteV2 { .. }));
    let raw_v2 = msg_v2.encode();
    assert_eq!(raw_v2[0], 67);
    assert_eq!(raw_v2.len(), msg_v2.encoded_size_hint());
    assert_eq!(P2pMessage::decode(&raw_v2), Some(msg_v2));

    // V1_256 inside SealVoteV2 wide_state_commitment is refused.
    let bad_wide = P2pMessage::SealVoteV2 {
        vote: SealVote {
            wide_state_commitment: Some(StateCommitment::V1_256(Hash32::from_bytes([0x44; 32]))),
            ..v1_vote
        },
    };
    assert_eq!(P2pMessage::decode(&bad_wide.encode_unchecked()), None);

    // Tag 68: AnnounceTransportLocators (1..=2048).
    let loc = P2pMessage::AnnounceTransportLocators {
        record_bytes: vec![0xab; MAX_TRANSPORT_LOCATOR_RECORD_BYTES],
    };
    let raw_loc = loc.encode();
    assert_eq!(raw_loc[0], 68);
    assert_eq!(P2pMessage::decode(&raw_loc), Some(loc));
    let empty_loc = P2pMessage::AnnounceTransportLocators {
        record_bytes: Vec::new(),
    };
    assert_eq!(P2pMessage::decode(&empty_loc.encode_unchecked()), None);
    let over_loc = P2pMessage::AnnounceTransportLocators {
        record_bytes: vec![1; MAX_TRANSPORT_LOCATOR_RECORD_BYTES + 1],
    };
    assert_eq!(P2pMessage::decode(&over_loc.encode_unchecked()), None);

    // Tags 69..=71: RelayAckReceipt, RelayReceiptBundle, RequestRelayReceipts.
    let receipt = SignedRelayReceipt::sign_with_hybrid(
        chain,
        EpochId(12),
        validator.address(),
        RelayTrafficKind::FastPayment,
        Hash32::from_bytes([0x55; 32]),
        &mut receiver,
    )
    .expect("signed relay receipt");
    let ack = P2pMessage::RelayAckReceipt {
        receipt: receipt.clone(),
    };
    let raw_ack = ack.encode();
    assert_eq!(raw_ack[0], 69);
    assert_eq!(raw_ack.len(), ack.encoded_size_hint());
    assert_eq!(P2pMessage::decode(&raw_ack), Some(ack));
    // Corrupt traffic_kind byte (offset: 1 tag + 33 chain + 8 epoch + 32 relay + 32 receiver = 106).
    let mut bad_kind = raw_ack.clone();
    bad_kind[106] = 99;
    assert_eq!(P2pMessage::decode(&bad_kind), None);
    // Corrupt chain profile tag (offset 1).
    let mut bad_chain = raw_ack;
    bad_chain[1] = 0;
    assert_eq!(P2pMessage::decode(&bad_chain), None);

    let bundle = P2pMessage::RelayReceiptBundle {
        epoch: EpochId(12),
        relay_node: validator.address(),
        receipts: vec![receipt.clone()],
    };
    let raw_bundle = bundle.encode();
    assert_eq!(raw_bundle[0], 70);
    assert_eq!(P2pMessage::decode(&raw_bundle), Some(bundle));
    let empty_bundle = P2pMessage::RelayReceiptBundle {
        epoch: EpochId(12),
        relay_node: validator.address(),
        receipts: Vec::new(),
    };
    assert_eq!(P2pMessage::decode(&empty_bundle.encode_unchecked()), None);

    let req_relay = P2pMessage::RequestRelayReceipts {
        epoch: EpochId(12),
        receipt_bundle_digest: Hash32::from_bytes([0x66; 32]),
    };
    let raw_req_relay = req_relay.encode();
    assert_eq!(raw_req_relay[0], 71);
    assert_eq!(P2pMessage::decode(&raw_req_relay), Some(req_relay));

    // Tags 72..=75: BftDagVertex, BftDagOrderVote, BftDagOrderCommit, RequestBftDagBatch.
    let vertex = DagVertex::sign(
        chain,
        EpochId(12),
        1,
        &mut validator,
        vec![
            Hash32::from_bytes([0x10; 32]),
            Hash32::from_bytes([0x20; 32]),
        ],
        vec![Hash32::from_bytes([0x30; 32])],
    )
    .expect("signed dag vertex");
    let dag_v_msg = P2pMessage::BftDagVertex {
        vertex: vertex.clone(),
    };
    let raw_dag_v = dag_v_msg.encode();
    assert_eq!(raw_dag_v[0], 72);
    assert_eq!(raw_dag_v.len(), dag_v_msg.encoded_size_hint());
    assert_eq!(P2pMessage::decode(&raw_dag_v), Some(dag_v_msg));

    // Duplicate parent hash in BftDagVertex is refused on decode.
    let mut dup_vertex = vertex;
    dup_vertex.parents = vec![Hash32::from_bytes([0x10; 32]); 2];
    let bad_dag_v = P2pMessage::BftDagVertex { vertex: dup_vertex };
    assert_eq!(P2pMessage::decode(&bad_dag_v.encode_unchecked()), None);

    let dag_vote = DagOrderVote {
        epoch: EpochId(12),
        wave: 3,
        anchor_id: Hash32::from_bytes([0x77; 32]),
        batch_digest: Hash32::from_bytes([0x88; 32]),
        validator: validator.address(),
        signature: validator.sign(b"dag-order-vote").to_bytes(),
    };
    let dag_vote_msg = P2pMessage::BftDagOrderVote {
        vote: dag_vote.clone(),
    };
    let raw_dag_vote = dag_vote_msg.encode();
    assert_eq!(raw_dag_vote[0], 73);
    assert_eq!(P2pMessage::decode(&raw_dag_vote), Some(dag_vote_msg));

    let dag_cert = DagOrderCertificate {
        epoch: EpochId(12),
        wave: 3,
        anchor_id: dag_vote.anchor_id,
        batch_digest: dag_vote.batch_digest,
        votes: vec![(dag_vote.validator, dag_vote.signature)],
    };
    let dag_commit = P2pMessage::BftDagOrderCommit {
        cert: dag_cert,
        ordered_ops: vec![
            Hash32::from_bytes([0x99; 32]),
            Hash32::from_bytes([0xaa; 32]),
        ],
    };
    let raw_dag_commit = dag_commit.encode();
    assert_eq!(raw_dag_commit[0], 74);
    assert_eq!(raw_dag_commit.len(), dag_commit.encoded_size_hint());
    assert_eq!(P2pMessage::decode(&raw_dag_commit), Some(dag_commit));

    let req_dag = P2pMessage::RequestBftDagBatch {
        epoch: EpochId(12),
        wave: 3,
        batch_digest: Hash32::from_bytes([0x88; 32]),
    };
    let raw_req_dag = req_dag.encode();
    assert_eq!(raw_req_dag[0], 75);
    assert_eq!(P2pMessage::decode(&raw_req_dag), Some(req_dag));
}
