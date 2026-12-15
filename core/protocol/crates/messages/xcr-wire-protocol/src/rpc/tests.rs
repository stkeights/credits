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

//! Wire-format tests for RPC messages.

#![allow(unused_imports)]

use super::*;
use std::net::SocketAddr;

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, STEALTH_KEM_CT_BYTES, STEALTH_META_ADDRESS_BYTES,
    SignatureScheme,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32, Transaction, TransactionKind};

mod telemetry_wire_tests {
    use super::*;

    fn sample() -> NodeRpcResponse {
        NodeRpcResponse::NetworkTelemetry {
            epoch: EpochId(2331),
            circulating_supply: Amount::from_bits(233_099_688_684),
            total_burned: Amount::from_bits(311_316),
            finalized_tx_count: 687,
            state_root: Hash32([7; 32]),
            validator_address: Address([9; 32]),
            connected_peers: 4,
            active_miners: 8,
            peers_seen_24h: 11,
        }
    }

    fn counts(r: &NodeRpcResponse) -> (u32, u32, u32) {
        match r {
            NodeRpcResponse::NetworkTelemetry {
                connected_peers,
                active_miners,
                peers_seen_24h,
                ..
            } => (*connected_peers, *active_miners, *peers_seen_24h),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn telemetry_carries_both_peer_counts() {
        let bytes = sample().encode();
        assert_eq!(
            counts(&NodeRpcResponse::decode(&bytes).unwrap()),
            (4, 8, 11)
        );
    }

    #[test]
    fn telemetry_from_an_older_node_still_decodes() {
        // Older nodes end the reply after `active_miners`.
        let bytes = sample().encode();
        let old = &bytes[..bytes.len() - 4];
        assert_eq!(counts(&NodeRpcResponse::decode(old).unwrap()), (4, 8, 4));
        // Anything else stays malformed.
        assert!(NodeRpcResponse::decode(&bytes[..bytes.len() - 2]).is_none());
    }
}

/// The retired phone-mining messages still decode, so a node can refuse them by name.
mod retired_mining_wire_tests {
    use super::*;

    #[test]
    fn mining_job_and_share_submission_round_trip() {
        let req = NodeRpcRequest::GetMiningJob;
        let bytes = req.encode();
        assert_eq!(bytes, vec![160]);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));

        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([9; 32]),
        };
        let req = NodeRpcRequest::SubmitEarnOnlyShare {
            epoch: EpochId(1_440),
            nonce: 0xdead_beef,
            signal_bits: 0,
            author_pubkey: pk,
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 161);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
        // Trailing bytes are refused, as for every request.
        let mut long = bytes.clone();
        long.push(0);
        assert!(NodeRpcRequest::decode(&long).is_none());

        let resp = NodeRpcResponse::MiningJob {
            epoch: EpochId(1_440),
            epoch_seed: Hash32([3; 32]),
            min_cpu_zero_bits: 8,
            scratchpad_words: 262_144,
            rounds: 4_096,
            ms_left_in_epoch: 41_000,
            mining_open: true,
        };
        let bytes = resp.encode();
        assert_eq!(bytes[0], 95);
        assert_eq!(bytes.len(), resp.encoded_size_hint());
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 2;
        assert!(NodeRpcResponse::decode(&bad).is_none());
    }
}

mod limited_key_state_wire_tests {
    use super::*;

    #[test]
    fn limited_key_state_query_and_reply_round_trip() {
        let ids = vec![Hash32([1; 32]), Hash32([2; 32])];
        let req = NodeRpcRequest::GetLimitedKeyStates {
            session_ids: ids.clone(),
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 101);
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));

        let resp = NodeRpcResponse::LimitedKeyStates {
            states: vec![
                (ids[0], Amount::from_bits(1_500_000), false),
                (ids[1], Amount::ZERO, true),
            ],
        };
        let bytes = resp.encode();
        assert_eq!(bytes[0], 61);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
        // A revoked flag other than 0 or 1 is malformed.
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 2;
        assert!(NodeRpcResponse::decode(&bad).is_none());

        // Queries are bounded.
        let mut big = vec![101u8, (MAX_LIMITED_KEY_QUERY + 1) as u8];
        big.extend(std::iter::repeat_n(0u8, 32 * (MAX_LIMITED_KEY_QUERY + 1)));
        assert!(NodeRpcRequest::decode(&big).is_none());
    }
}

mod limited_key_grant_size_tests {
    use super::*;

    fn spend_with_grant_len(len: usize) -> NodeRpcRequest {
        NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: vec![7; len],
            session_id: Hash32([1; 32]),
            spend_id: Hash32([2; 32]),
            recipient: Address([3; 32]),
            amount: Amount::from_bits(1_000_000),
            fee: Amount::from_bits(500),
            spend_salt: [4; 16],
            actor_pubkey: PublicKey {
                scheme: SignatureScheme::AccountSchnorr25519,
                merkle_root: Hash32([5; 32]),
            },
            actor_signature_bytes: vec![6; 65],
            sponsor: None,
        }
    }

    #[test]
    fn a_grant_signed_by_a_hybrid_wallet_fits_on_the_wire() {
        let req = spend_with_grant_len(MAX_LIMITED_KEY_GRANT_BYTES);
        assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));
        let too_big = spend_with_grant_len(MAX_LIMITED_KEY_GRANT_BYTES + 1);
        let mut out = Vec::new();
        too_big.encode_into(&mut out);
        assert!(NodeRpcRequest::decode(&out).is_none());
    }
}

mod cancellable_send_wire_tests {
    use super::*;

    #[test]
    fn cancellable_send_requests_and_reply_round_trip_on_their_own_tags() {
        let kp = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::AccountSchnorr25519,
            [3; 32],
        );
        let pk = kp.public_key();
        let create = NodeRpcRequest::CreateCancellableSend {
            send_id: Hash32([1; 32]),
            sender: pk.to_address(),
            sender_pubkey: pk,
            recipient: Address::from_bytes([2; 32]),
            amount: Amount::from_bits(250_000_000),
            cancel_until_unix: 1_900_000_000,
            fee: Amount::from_bits(10),
            salt: [4; 16],
            sig: vec![5; 65],
        };
        let cancel = NodeRpcRequest::CancelCancellableSend {
            send_id: Hash32([1; 32]),
            sender: pk.to_address(),
            sender_pubkey: pk,
            sig: vec![6; 65],
        };
        let list = NodeRpcRequest::GetCancellableSends {
            address: Address::from_bytes([2; 32]),
        };
        for (req, tag) in [(create, 150u8), (cancel, 151), (list, 152)] {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        let reply = NodeRpcResponse::CancellableSends {
            now_unix: 1_899_999_000,
            settle_grace_secs: 300,
            sends: vec![(
                Hash32([1; 32]),
                Address::from_bytes([7; 32]),
                Address::from_bytes([2; 32]),
                Amount::from_bits(250_000_000),
                1_900_000_000,
            )],
        };
        let bytes = reply.encode();
        assert_eq!(bytes[0], 90);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(reply));

        // Replies are bounded.
        let mut big = vec![90u8];
        big.extend_from_slice(&[0; 16]);
        big.push((MAX_CANCELLABLE_SENDS_REPLY + 1) as u8);
        big.extend(std::iter::repeat_n(
            0u8,
            112 * (MAX_CANCELLABLE_SENDS_REPLY + 1),
        ));
        assert!(NodeRpcResponse::decode(&big).is_none());
    }
}

mod retired_tag_tests {
    use super::*;

    /// The original RingCT pool's tags stay unused: a frame an old wallet or node sends with one
    /// of them is refused like any unknown message, never read as something else.
    #[test]
    fn retired_original_pool_tags_are_refused() {
        for tag in RETIRED_REQUEST_TAGS {
            let mut frame = vec![tag];
            frame.extend_from_slice(&[0u8; 400]);
            assert_eq!(NodeRpcRequest::decode(&frame), None, "request tag {tag}");
            assert_eq!(NodeRpcRequest::decode(&[tag]), None, "request tag {tag}");
        }
        for tag in RETIRED_RESPONSE_TAGS {
            let mut frame = vec![tag];
            frame.extend_from_slice(&[0u8; 64]);
            assert_eq!(NodeRpcResponse::decode(&frame), None, "response tag {tag}");
        }
    }
}

mod htlc_by_id_wire_tests {
    use super::*;

    #[test]
    fn get_htlc_by_id_round_trips_and_rejects_malformed_lengths() {
        let req = NodeRpcRequest::GetHtlcById {
            escrow_id: Hash32::from_bytes([0xa5; 32]),
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 92);
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));
        assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut padded = bytes;
        padded.push(0);
        assert!(NodeRpcRequest::decode(&padded).is_none());

        let wrapped = NodeRpcRequest::WithCookie {
            cookie: [1, 2, 3, 4, 5, 6, 7, 8],
            inner: Box::new(req),
        };
        assert_eq!(NodeRpcRequest::decode(&wrapped.encode()), Some(wrapped));
    }
}

mod v1_fast_pay_wire_tests {
    use super::*;
    use crate::wire_test_kit::{
        XorShift, assert_never_panics, hostile_variants, length_bombs, mutations,
    };
    use xcr_consensus::{
        plain_wire_value_commitment, plaintext_fast_transfer_commitment, tx_signing_digest,
    };
    use xcr_primitives::{
        ChainDomain, MAX_BATCH_FAST_OUTPUTS, MAX_DIRECT_STEALTH_OUTPUTS, StealthTransferOutput,
    };

    #[test]
    fn v1_fast_pay_rpc_round_trip_size_hint_malleability_and_hostile_fuzz() {
        let chain = ChainDomain::new("xcr-rpc-v1-test", Hash32::from_bytes([0x88; 32]));
        let sender = Address::from_bytes([0x12; 32]);
        let mk_out = |i: u8| StealthTransferOutput {
            to_stealth: Address::from_bytes([0x40 + i; 32]),
            stealth_view_tag: i,
            amount: Amount::from_bits(2_500 * u64::from(i)),
        };

        let (plain_val, plain_commit) =
            plaintext_fast_transfer_commitment(&sender, 5, Amount::from_bits(2_500));
        let cases: Vec<(TransactionKind, Option<[u8; 32]>, usize)> = vec![
            (
                TransactionKind::FastTransfer {
                    from: sender,
                    to_stealth: mk_out(1).to_stealth,
                    stealth_view_tag: 1,
                    amount: Amount::from_bits(2_500),
                    fee: Amount::from_bits(10),
                    nonce: 5,
                    commitment: plain_commit,
                    innocence_nullifier: None,
                },
                Some(plain_val),
                65,
            ),
            (
                TransactionKind::BatchFastTransfer {
                    from: sender,
                    outputs: Vec::new(),
                    fee: Amount::from_bits(20),
                    nonce: 5,
                    expires_epoch: EpochId(75),
                },
                None,
                3_375,
            ),
            (
                TransactionKind::BatchFastTransfer {
                    from: sender,
                    outputs: vec![mk_out(1)],
                    fee: Amount::from_bits(10),
                    nonce: 5,
                    expires_epoch: EpochId(75),
                },
                None,
                3_375,
            ),
            (
                TransactionKind::BatchFastTransfer {
                    from: sender,
                    outputs: (1..=MAX_BATCH_FAST_OUTPUTS as u8).map(mk_out).collect(),
                    fee: Amount::from_bits(45),
                    nonce: 5,
                    expires_epoch: EpochId(1_440),
                },
                None,
                5_359,
            ),
            (
                TransactionKind::DirectStealthTransfer {
                    input_one_time_address: Address::from_bytes([0x71; 32]),
                    input_amount: Amount::from_bits(2_510),
                    spend_pub: [0x72; 32],
                    stealth_tweak: [0x73; 32],
                    outputs: vec![mk_out(1)],
                    fee: Amount::from_bits(10),
                    expires_epoch: EpochId(300),
                },
                None,
                5_359,
            ),
            (
                TransactionKind::DirectStealthTransfer {
                    input_one_time_address: Address::from_bytes([0x81; 32]),
                    input_amount: Amount::from_bits(7_515),
                    spend_pub: [0x82; 32],
                    stealth_tweak: [0x83; 32],
                    outputs: (1..=MAX_DIRECT_STEALTH_OUTPUTS as u8).map(mk_out).collect(),
                    fee: Amount::from_bits(15),
                    expires_epoch: EpochId(300),
                },
                None,
                5_359,
            ),
        ];

        let mut rng = XorShift::new(0x5631_5250_4301);
        for (kind, custom_val, sig_len) in cases {
            let id = tx_signing_digest(&chain, &kind);
            let value_commitment = custom_val.unwrap_or_else(|| plain_wire_value_commitment(&id));
            let req = NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction {
                    id,
                    kind,
                    signature_bytes: vec![0x6b; sig_len],
                },
                value_commitment,
                bulletproof_672: Vec::new(),
            };
            let bytes = req.encode();
            assert_eq!(bytes[0], 4);
            assert_eq!(bytes.len(), req.encoded_size_hint());
            assert_eq!(bytes.len(), request_special::request_size_hint(&req));
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));

            // Also round-trips inside WithCookie and WithAdminToken with exact size hints:
            let cookie_wrapped = NodeRpcRequest::WithCookie {
                cookie: [9; 8],
                inner: Box::new(req.clone()),
            };
            let cw_bytes = cookie_wrapped.encode();
            assert_eq!(cw_bytes.len(), cookie_wrapped.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&cw_bytes), Some(cookie_wrapped));

            let admin_wrapped = NodeRpcRequest::WithAdminToken {
                token: [5; 32],
                inner: Box::new(req.clone()),
            };
            let aw_bytes = admin_wrapped.encode();
            assert_eq!(aw_bytes.len(), admin_wrapped.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&aw_bytes), Some(admin_wrapped));

            for m in mutations(&bytes) {
                if let Some(accepted) = NodeRpcRequest::decode(&m) {
                    assert_eq!(accepted.encode(), m, "non-canonical RPC fast-pay decode");
                }
            }
            let hostile = hostile_variants(&mut rng, &bytes, 200).chain(length_bombs(&bytes));
            assert_never_panics(
                "RPC V1 SubmitBulletproofFastPay",
                hostile,
                NodeRpcRequest::decode,
            );
        }

        // Explicit non-canonical malleability checks on RPC FAST_PAY_TAG (offset +1 vs raw fast_tx):
        let cancel_req = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction {
                id: Hash32::from_bytes([1; 32]),
                kind: TransactionKind::BatchFastTransfer {
                    from: sender,
                    outputs: Vec::new(),
                    fee: Amount::from_bits(20),
                    nonce: 1,
                    expires_epoch: EpochId(99),
                },
                signature_bytes: vec![3; 65],
            },
            value_commitment: [4; 32],
            bulletproof_672: Vec::new(),
        };
        let cancel_bytes = cancel_req.encode();
        assert_eq!(cancel_bytes[1 + 153], 2);
        assert_eq!(cancel_bytes[1 + 154], 0);

        // Non-zero padding in hash_d[8..32] rejected:
        for pad_idx in (1 + 121 + 8)..(1 + 153) {
            let mut dirty = cancel_bytes.clone();
            dirty[pad_idx] = 0xff;
            assert_eq!(NodeRpcRequest::decode(&dirty), None);
        }
        // Dirty word2_addr / byte_a / u64_a when count == 0 rejected:
        for dirty_idx in [1 + 64, 1 + 95, 1 + 96, 1 + 97, 1 + 104] {
            let mut dirty = cancel_bytes.clone();
            dirty[dirty_idx] = 1;
            assert_eq!(NodeRpcRequest::decode(&dirty), None);
        }
    }
}

mod recurring_mandate_wire_tests {
    use super::*;

    #[test]
    fn recurring_mandate_requests_and_list_reply_round_trip() {
        let kp = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
            [0x31; 32],
        );
        let pk = kp.public_key();
        let payer = kp.address();
        let payee = Address::from_bytes([0x42; 32]);

        let create = NodeRpcRequest::CreateRecurringMandate {
            mandate_id: Hash32([0x11; 32]),
            payer,
            payer_pubkey: pk,
            payee,
            max_amount_per_period: Amount::from_bits(5_000_000),
            period_secs: 30 * 86_400,
            expires_unix: 1_950_000_000,
            undo_window_secs: 86_400,
            fee: Amount::from_bits(10),
            salt: [1; 16],
            signature_bytes: vec![2; 65],
        };
        let pull = NodeRpcRequest::PullRecurringMandate {
            pull_id: Hash32([0x22; 32]),
            mandate_id: Hash32([0x11; 32]),
            payee,
            payee_pubkey: pk,
            amount: Amount::from_bits(5_000_000),
            fee: Amount::from_bits(10),
            salt: [3; 16],
            signature_bytes: vec![4; 65],
        };
        let undo_or_cancel = NodeRpcRequest::UndoOrCancelRecurringMandate {
            tx_id: Hash32([0x33; 32]),
            mandate_id: Hash32([0x11; 32]),
            is_cancel: true,
            payer,
            payer_pubkey: pk,
            fee: Amount::from_bits(10),
            salt: [5; 16],
            signature_bytes: vec![6; 65],
        };
        let list = NodeRpcRequest::GetRecurringMandates { address: payer };

        for (req, tag) in [
            (create, 231u8),
            (pull, 232),
            (undo_or_cancel, 233),
            (list, 234),
        ] {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(bytes.len(), req.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        let resp = NodeRpcResponse::RecurringMandateList {
            now_unix: 1_900_000_000,
            mandates: vec![(
                Hash32([0x11; 32]),
                payer,
                payee,
                Amount::from_bits(5_000_000),
                30 * 86_400,
                1_950_000_000,
                86_400,
                Amount::from_bits(100_000),
                Some(0),
                Some((
                    Hash32([0x22; 32]),
                    Amount::from_bits(5_000_000),
                    1_900_000_000,
                )),
                false,
            )],
        };
        let resp_bytes = resp.encode();
        assert_eq!(resp_bytes[0], 141);
        assert_eq!(resp_bytes.len(), resp.encoded_size_hint());
        assert_eq!(NodeRpcResponse::decode(&resp_bytes), Some(resp));
    }
}

mod stage1_rpc_wire_tests {
    use super::*;

    #[test]
    fn rpc_requests_235_to_240_and_responses_142_to_146_round_trip_and_bound() {
        let requests = [
            (NodeRpcRequest::GetWorkCreditRate, 235u8),
            (NodeRpcRequest::GetStateCommitment, 236),
            (NodeRpcRequest::GetFeeMarket, 237),
            (NodeRpcRequest::GetTransportLocators { node: None }, 238),
            (
                NodeRpcRequest::GetTransportLocators {
                    node: Some(Address::from_bytes([0x12; 32])),
                },
                238,
            ),
            (
                NodeRpcRequest::SubmitLocalityBridgeCommit {
                    source_zone_id: 1,
                    target_zone_id: 2,
                    source_epoch: EpochId(99),
                    burned_on_source: Amount::from_bits(5_000_000),
                    claimable_on_target: Amount::from_bits(5_000_000),
                    stark_state_root: Hash32::from_bytes([0xab; 32]),
                    target_locator_bytes: vec![0xcd; MAX_LOCALITY_TARGET_LOCATOR_BYTES],
                },
                239,
            ),
            (
                NodeRpcRequest::GetLocalityBridgeStatus {
                    nullifier: Hash32::from_bytes([0xef; 32]),
                },
                240,
            ),
        ];

        for (req, tag) in requests {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(bytes.len(), req.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());

            // Must also work cleanly inside `WithCookie` and `WithAdminToken`.
            let cookie = NodeRpcRequest::WithCookie {
                cookie: [1, 2, 3, 4, 5, 6, 7, 8],
                inner: Box::new(req.clone()),
            };
            assert_eq!(NodeRpcRequest::decode(&cookie.encode()), Some(cookie));
            let admin = NodeRpcRequest::WithAdminToken {
                token: [9; 32],
                inner: Box::new(req),
            };
            assert_eq!(NodeRpcRequest::decode(&admin.encode()), Some(admin));
        }

        // SubmitLocalityBridgeCommit rejects empty or oversized target_locator_bytes.
        for bad_len in [0, MAX_LOCALITY_TARGET_LOCATOR_BYTES + 1] {
            let bad = NodeRpcRequest::SubmitLocalityBridgeCommit {
                source_zone_id: 1,
                target_zone_id: 2,
                source_epoch: EpochId(1),
                burned_on_source: Amount::from_bits(1),
                claimable_on_target: Amount::from_bits(1),
                stark_state_root: Hash32::ZERO,
                target_locator_bytes: vec![1; bad_len],
            };
            let mut raw = Vec::new();
            bad.encode_into(&mut raw);
            assert_eq!(NodeRpcRequest::decode(&raw), None);
        }

        let responses = [
            (
                NodeRpcResponse::WorkCreditRate {
                    epoch: EpochId(50),
                    work_per_credit_micros_ema: 1_234_567,
                    last_verified_work: 900_000,
                    last_distributed_bits: 100_000_000,
                },
                142u8,
            ),
            (
                NodeRpcResponse::StateCommitmentInfo {
                    epoch: EpochId(50),
                    commitment_bytes: vec![2; 49],
                },
                143,
            ),
            (
                NodeRpcResponse::FeeMarketInfo {
                    epoch: EpochId(50),
                    elastic_active: true,
                    fast_pay_min_fee_bits: 10,
                    contract_min_fee_bits: 20,
                    pool_min_fee_bits: 40,
                },
                144,
            ),
            (
                NodeRpcResponse::TransportLocators {
                    records: vec![
                        vec![0xaa; 64],
                        vec![0xbb; MAX_TRANSPORT_LOCATOR_RECORD_BYTES],
                    ],
                },
                145,
            ),
            (
                NodeRpcResponse::LocalityBridgeStatus {
                    accepted: true,
                    nullifier: Hash32::from_bytes([0xef; 32]),
                    pending_outbox: 2,
                    delivered_count: 17,
                    message: "bridge commit queued".to_owned(),
                },
                146,
            ),
        ];

        for (resp, tag) in responses {
            let bytes = resp.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(bytes.len(), resp.encoded_size_hint());
            assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
            assert!(NodeRpcResponse::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        // StateCommitmentInfo rejects empty or >128 bytes.
        for bad_len in [0, MAX_STATE_COMMITMENT_WIRE_BYTES + 1] {
            let mut raw = Vec::new();
            NodeRpcResponse::StateCommitmentInfo {
                epoch: EpochId(1),
                commitment_bytes: vec![1; bad_len],
            }
            .encode_into(&mut raw);
            assert_eq!(NodeRpcResponse::decode(&raw), None);
        }

        // TransportLocators rejects >32 records, empty record, or >2048B record.
        let mut too_many = Vec::new();
        NodeRpcResponse::TransportLocators {
            records: vec![vec![1]; MAX_TRANSPORT_LOCATORS_REPLY + 1],
        }
        .encode_into(&mut too_many);
        assert_eq!(NodeRpcResponse::decode(&too_many), None);

        let mut empty_rec = Vec::new();
        NodeRpcResponse::TransportLocators {
            records: vec![Vec::new()],
        }
        .encode_into(&mut empty_rec);
        assert_eq!(NodeRpcResponse::decode(&empty_rec), None);

        let mut over_rec = Vec::new();
        NodeRpcResponse::TransportLocators {
            records: vec![vec![1; MAX_TRANSPORT_LOCATOR_RECORD_BYTES + 1]],
        }
        .encode_into(&mut over_rec);
        assert_eq!(NodeRpcResponse::decode(&over_rec), None);

        // LocalityBridgeStatus rejects message > 256 bytes.
        let mut over_msg = Vec::new();
        NodeRpcResponse::LocalityBridgeStatus {
            accepted: false,
            nullifier: Hash32::ZERO,
            pending_outbox: 0,
            delivered_count: 0,
            message: "x".repeat(MAX_LOCALITY_STATUS_MESSAGE_BYTES + 1),
        }
        .encode_into(&mut over_msg);
        assert_eq!(NodeRpcResponse::decode(&over_msg), None);
    }
}
