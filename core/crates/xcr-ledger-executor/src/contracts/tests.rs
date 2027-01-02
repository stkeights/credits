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

use super::*;
use std::env;
use std::fs;

use xcr_contracts::cheques::sign_check_cash;
use xcr_contracts::htlc::{generate_htlc_secret, sign_htlc_lock};
use xcr_contracts::paychan::sign_paychan_open;

/// A closed channel is cleared from the ledger in time. The signed request that opened it
/// must not open it again afterwards: the payer's money would be locked a second time and
/// the old voucher could then pay it out a second time.
#[test]
fn a_closed_channel_cannot_be_reopened_by_sending_its_request_again() {
    let mut wal_path = std::env::temp_dir();
    wal_path.push(format!("xcr_paychan_replay_{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&wal_path);
    let (alice_master, bob_master) = ([0xA7u8; 32], [0xB7u8; 32]);
    let alice_kp = xcr_contracts::keys::account_keypair(&alice_master);
    let bob_kp = xcr_contracts::keys::account_keypair(&bob_master);
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(1),
            minted_emission: Amount::from_credits(60).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for (kp, credits) in [(&alice_kp, 50), (&bob_kp, 10)] {
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(credits).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            })
            .unwrap();
    }
    let mut offers = BTreeMap::new();
    let mut fees = 0i128;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let fee = Amount::from_bits(32 * MIN_BASE_FEE_BITS);
    let deposit = Amount::from_credits(5).unwrap();
    let (payer, payer_pk, cid, ch_sig) = sign_paychan_open(
        &crate::test_chain(),
        &alice_master,
        &bob_kp.address(),
        deposit,
        fee,
        now + 3600,
        [9u8; 16],
    );
    let open = NodeRpcRequest::OpenPayChannel {
        channel_id: cid,
        payer,
        payer_pubkey: payer_pk,
        payee: bob_kp.address(),
        deposit,
        fee,
        expiry_unix: now + 3600,
        salt: [9u8; 16],
        signature_bytes: ch_sig,
    };
    let tick = PayChanVoucher::sign_tick(&crate::test_chain(), &alice_master, cid, deposit);
    let close = NodeRpcRequest::ClosePayChannel {
        channel_id: cid,
        cumulative_amount: tick.cumulative_amount,
        voucher_signature_bytes: tick.signature_bytes,
    };
    let mut run = |req: &NodeRpcRequest, ledger: &mut PersistentLedger| {
        execute_contract_rpc(req, ledger, &mut offers, &mut fees).unwrap()
    };
    assert!(run(&open, &mut ledger).1);
    assert!(run(&close, &mut ledger).1);
    assert!(!ledger.pay_channels.contains_key(&cid));
    let alice_after = ledger.accounts[&alice_kp.address()].state.balance;
    let bob_after = ledger.accounts[&bob_kp.address()].state.balance;
    assert_eq!(bob_after, Amount::from_credits(15).unwrap());

    // Even immediately after close (evicted from `pay_channels`), reopening is refused.
    assert!(!run(&open, &mut ledger).1);
    ledger.prune_closed_contracts(now + 3_600 + 31 * 86_400, 3_600);
    assert!(!ledger.pay_channels.contains_key(&cid));
    let (answer, changed) = run(&open, &mut ledger);
    assert!(!changed);
    assert!(matches!(
        answer,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));
    assert!(!run(&close, &mut ledger).1);
    assert_eq!(
        ledger.accounts[&alice_kp.address()].state.balance,
        alice_after
    );
    assert_eq!(ledger.accounts[&bob_kp.address()].state.balance, bob_after);
    // The record of it survives a restart.
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert!(!run(&open, &mut reopened).1);
    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn htlc_paychan_check_and_swap_offer_end_to_end_wal_persistence() {
    let dir = env::temp_dir().join("xcr_contracts_test");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("test.wal");

    let alice_master = [0xA1; 32];
    let bob_master = [0xB2; 32];
    let alice_kp = xcr_contracts::keys::account_keypair(&alice_master);
    let bob_kp = xcr_contracts::keys::account_keypair(&bob_master);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(1),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: alice_kp.address(),
            public_key: alice_kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(50).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: bob_kp.address(),
            public_key: bob_kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        })
        .unwrap();

    let mut offers = BTreeMap::new();
    let mut fees = 0i128;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. HTLC Lock + Preimage Claim:
    let (preimage, hashlock) = generate_htlc_secret(&[0x55; 32]);
    let fee = Amount::from_bits(32 * MIN_BASE_FEE_BITS);
    let (snd, snd_pk, eid, signature_bytes) = sign_htlc_lock(
        &crate::test_chain(),
        &alice_master,
        &bob_kp.address(),
        Amount::from_credits(5).unwrap(),
        fee,
        &hashlock,
        now + 3600,
        [1u8; 16],
    );
    let (r1, m1) = execute_contract_rpc(
        &NodeRpcRequest::LockHtlc {
            escrow_id: eid,
            sender: snd,
            sender_pubkey: snd_pk,
            recipient: bob_kp.address(),
            amount: Amount::from_credits(5).unwrap(),
            fee,
            hashlock,
            expiry_unix: now + 3600,
            salt: [1u8; 16],
            signature_bytes,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m1 && matches!(r1, NodeRpcResponse::ContractReceipt { accepted: true, .. }));

    let (r2, m2) = execute_contract_rpc(
        &NodeRpcRequest::ClaimHtlc {
            escrow_id: eid,
            preimage,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m2 && matches!(r2, NodeRpcResponse::ContractReceipt { accepted: true, .. }));
    assert!(!ledger.htlcs.contains_key(&eid));

    // 2. PayChan Open -> Off-Chain Tick -> Close (settles 1.25 XCR, refunds 3.75 XCR):
    let (payer, payer_pk, cid, ch_sig) = sign_paychan_open(
        &crate::test_chain(),
        &alice_master,
        &bob_kp.address(),
        Amount::from_credits(5).unwrap(),
        fee,
        now + 3600,
        [2u8; 16],
    );
    let (_, m3) = execute_contract_rpc(
        &NodeRpcRequest::OpenPayChannel {
            channel_id: cid,
            payer,
            payer_pubkey: payer_pk,
            payee: bob_kp.address(),
            deposit: Amount::from_credits(5).unwrap(),
            fee,
            expiry_unix: now + 3600,
            salt: [2u8; 16],
            signature_bytes: ch_sig,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m3);
    let tick = PayChanVoucher::sign_tick(
        &crate::test_chain(),
        &alice_master,
        cid,
        Amount::from_chips(125).unwrap(),
    );
    let (_, m4) = execute_contract_rpc(
        &NodeRpcRequest::ClosePayChannel {
            channel_id: cid,
            cumulative_amount: tick.cumulative_amount,
            voucher_signature_bytes: tick.signature_bytes,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m4);

    // 3. Up-To-Max Digital Check (max 10 XCR, cashed for 3.50 XCR):
    let chk = DigitalCheque::issue(
        &crate::test_chain(),
        &alice_master,
        bob_kp.address(),
        Amount::from_credits(10).unwrap(),
        now + 3600,
        [3u8; 16],
    )
    .unwrap();
    let (b_pk, b_sig) = sign_check_cash(
        &crate::test_chain(),
        &bob_master,
        &chk,
        Amount::from_chips(350).unwrap(),
    )
    .unwrap();
    // A check, or a cash, signed for another run of this network is refused, and changes
    // nothing: the signatures cover the other genesis.
    let earlier_run = ChainDomain::new(crate::test_chain().chain_id, Hash32([0xEE; 32]));
    let old_chk = DigitalCheque::issue(
        &earlier_run,
        &alice_master,
        bob_kp.address(),
        Amount::from_credits(10).unwrap(),
        now + 3600,
        [4u8; 16],
    )
    .unwrap();
    let (old_pk, old_sig) = sign_check_cash(
        &earlier_run,
        &bob_master,
        &old_chk,
        Amount::from_chips(350).unwrap(),
    )
    .unwrap();
    let wrong_run_cash = sign_check_cash(
        &earlier_run,
        &bob_master,
        &chk,
        Amount::from_chips(350).unwrap(),
    )
    .unwrap();
    for (check, (pk, sig)) in [(&old_chk, (old_pk, old_sig)), (&chk, wrong_run_cash)] {
        let root = ledger.state_merkle_root();
        let (resp, mutated) = execute_contract_rpc(
            &NodeRpcRequest::CashOrCancelCheck {
                is_cancel: false,
                check_bytes: check.to_bytes().to_vec(),
                check_id: check.check_id,
                actor_pubkey: pk,
                actual_amount: Amount::from_chips(350).unwrap(),
                actor_signature_bytes: sig,
            },
            &mut ledger,
            &mut offers,
            &mut fees,
        )
        .unwrap();
        assert!(!mutated, "{resp:?}");
        assert!(
            matches!(
                resp,
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                }
            ),
            "{resp:?}"
        );
        assert_eq!(ledger.state_merkle_root(), root);
    }

    let (_, m5) = execute_contract_rpc(
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: false,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey: b_pk,
            actual_amount: Amount::from_chips(350).unwrap(),
            actor_signature_bytes: b_sig,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m5);

    // Verify crash-safe WAL replay reproduces identical state_merkle_root()!
    let root_before = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);

    // 4. Expired HTLC rejects post-expiry ClaimHtlc and permits RefundHtlc:
    let mut reopened = reopened;
    let rules = crate::test_genesis_rules();
    let (exp_preimage, exp_hashlock) = generate_htlc_secret(&[0x77; 32]);
    let expiry = now + 60;
    let (snd2, snd_pk2, eid2, sig2) = sign_htlc_lock(
        &crate::test_chain(),
        &alice_master,
        &bob_kp.address(),
        Amount::from_credits(2).unwrap(),
        fee,
        &exp_hashlock,
        expiry,
        [9u8; 16],
    );
    let (lock_resp, locked) = execute_contract_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::LockHtlc {
            escrow_id: eid2,
            sender: snd2,
            sender_pubkey: snd_pk2,
            recipient: bob_kp.address(),
            amount: Amount::from_credits(2).unwrap(),
            fee,
            hashlock: exp_hashlock,
            expiry_unix: expiry,
            salt: [9u8; 16],
            signature_bytes: sig2,
        },
        &mut reopened,
        &mut offers,
        &mut fees,
        &rules,
        now,
    )
    .unwrap();
    assert!(
        locked
            && matches!(
                lock_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            )
    );

    let (late_claim, mutated_claim) = execute_contract_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::ClaimHtlc {
            escrow_id: eid2,
            preimage: exp_preimage,
        },
        &mut reopened,
        &mut offers,
        &mut fees,
        &rules,
        expiry,
    )
    .unwrap();
    assert!(
        !mutated_claim
            && matches!(
                late_claim,
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                }
            )
    );

    let (refund_resp, mutated_refund) = execute_contract_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::RefundHtlc { escrow_id: eid2 },
        &mut reopened,
        &mut offers,
        &mut fees,
        &rules,
        expiry,
    )
    .unwrap();
    assert!(
        mutated_refund
            && matches!(
                refund_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            )
    );

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

/// Cashing a cheque to a payee with no Account is one record: it takes the drawer's money,
/// opens the payee's Account holding the amount (with the protocol's default limit) and
/// nothing else. There is no second record that could be refused after the first was written.
#[test]
fn cashing_a_cheque_opens_the_payees_account_in_the_same_record() {
    let dir = env::temp_dir().join(format!("xcr_cheque_one_record_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (drawer_master, payee_master) = ([0xC1u8; 32], [0xC2u8; 32]);
    let drawer = xcr_contracts::keys::account_keypair(&drawer_master);
    let payee = xcr_contracts::keys::account_keypair(&payee_master).address();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(1),
            minted_emission: Amount::from_credits(50).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: drawer.address(),
            public_key: drawer.public_key(),
            state: AccountState::new(
                Amount::from_credits(50).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        })
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let amount = Amount::from_credits(4).unwrap();
    let chk = DigitalCheque::issue(
        &crate::test_chain(),
        &drawer_master,
        payee,
        Amount::from_credits(10).unwrap(),
        now + 3_600,
        [9u8; 16],
    )
    .unwrap();
    let (pk, sig) = sign_check_cash(&crate::test_chain(), &payee_master, &chk, amount).unwrap();
    let records_before = ledger.record_count();
    let (resp, mutated) = execute_contract_rpc(
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: false,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey: pk,
            actual_amount: amount,
            actor_signature_bytes: sig,
        },
        &mut ledger,
        &mut BTreeMap::new(),
        &mut 0,
    )
    .unwrap();
    assert!(mutated, "{resp:?}");
    assert_eq!(ledger.record_count(), records_before + 1);
    let opened = &ledger.accounts[&payee].state;
    assert_eq!(opened.balance, amount);
    assert_eq!(
        opened.daily_limit,
        xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT
    );
    // And the log replays to the same ledger.
    let root = ledger.state_merkle_root();
    drop(ledger);
    let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.accounts[&payee].state.balance, amount);
    let _ = fs::remove_dir_all(dir);
}

/// Mainnet's offer book lists Bitcoin, Litecoin and Lightning. Ethereum stays closed.
/// A practice network still lists them. Proves CLAIM-SWAP-02.
#[test]
fn mainnet_lists_bitcoin_and_lightning_swaps() {
    let mut wal_path = std::env::temp_dir();
    wal_path.push(format!("xcr_evm_offer_gate_{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&wal_path);
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    let rules = crate::test_genesis_rules();
    let now = 1_900_000_000;
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let maker_kp = xcr_contracts::keys::account_keypair(&[0x33; 32]);
    let maker_addr = maker_kp.address();
    let maker_pk = maker_kp.public_key();
    let funded = Amount::from_credits(1_000).unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: maker_addr,
            public_key: maker_pk,
            state: AccountState::new(funded, funded),
        })
        .unwrap();
    let (_, hashlock) = generate_htlc_secret(&[0x5A; 32]);
    for (network, asset, listed) in [
        (xcr_consensus::NetworkProfile::Mainnet, "ETH", false),
        (xcr_consensus::NetworkProfile::Mainnet, "LTC", true),
        (xcr_consensus::NetworkProfile::Mainnet, "USDC-BASE", false),
        (xcr_consensus::NetworkProfile::Mainnet, "BTC-LN", true),
        (xcr_consensus::NetworkProfile::TestnetBeta, "ETH", true),
    ] {
        let chain = network.chain_domain();
        let offer = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
            &chain,
            &[0x33; 32],
            Amount::from_credits(10).unwrap(),
            asset,
            "1",
            hashlock,
            3_600,
            now + 3_600,
        )
        .unwrap();
        let mut offers = BTreeMap::new();
        let mut fees = 0i128;
        let offers_before = ledger.swap_offers.len();
        let (resp, _) = execute_contract_rpc_at(
            &chain,
            &NodeRpcRequest::PostSwapOffer {
                offer_bytes: offer.to_bytes(),
            },
            &mut ledger,
            &mut offers,
            &mut fees,
            &rules,
            now,
        )
        .unwrap();
        let NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } = resp
        else {
            panic!("a receipt");
        };
        assert_eq!(accepted, listed, "{network:?} {asset}: {message}");
        assert_eq!(
            ledger.swap_offers.len() - offers_before,
            usize::from(listed),
            "{network:?} {asset}"
        );
        if !listed {
            assert!(message.contains("reviewed"), "{message}");
        }
    }
    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn post_swap_offer_charges_fee_enforces_backing_prunes_expired_and_never_evicts_live() {
    let mut wal_path = std::env::temp_dir();
    wal_path.push(format!(
        "xcr_swap_offer_economics_{}.wal",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&wal_path);
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    let rules = crate::test_genesis_rules();
    let chain = crate::test_chain();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let now = 1_900_000_000u64;

    let (_, hl1) = generate_htlc_secret(&[0x11; 32]);
    let (_, hl2) = generate_htlc_secret(&[0x22; 32]);
    let (_, hl3) = generate_htlc_secret(&[0x33; 32]);

    // 1. Unregistered/unfunded maker Account is refused:
    let unfunded_offer = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
        &chain,
        &[0x91; 32],
        Amount::from_credits(10).unwrap(),
        "BTC",
        "0.001",
        hl1,
        3_600,
        now + 3_600,
    )
    .unwrap();
    let mut offers = BTreeMap::new();
    let mut fees = 0i128;
    let (resp, mutated) = execute_contract_rpc_at(
        &chain,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: unfunded_offer.to_bytes(),
        },
        &mut ledger,
        &mut offers,
        &mut fees,
        &rules,
        now,
    )
    .unwrap();
    assert!(!mutated);
    assert!(matches!(
        resp,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));

    // Fund maker with 15 XCR (`15_000_000` bits): enough for ONE 10 XCR unbacked offer + fee,
    // NOT enough for TWO 10 XCR unbacked offers (`20 XCR` phantom liquidity)!
    let maker_seed = [0x44; 32];
    let maker_kp = xcr_contracts::keys::account_keypair(&maker_seed);
    let maker_addr = maker_kp.address();
    let initial_bal = Amount::from_credits(15).unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: maker_addr,
            public_key: maker_kp.public_key(),
            state: AccountState::new(initial_bal, initial_bal),
        })
        .unwrap();

    // 2. Expiry > 7 days (`MAX_SWAP_OFFER_TTL_SECS`) is refused:
    let over_ttl = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
        &chain,
        &maker_seed,
        Amount::from_credits(5).unwrap(),
        "BTC",
        "0.0005",
        hl1,
        3_600,
        now + xcr_state_transition::MAX_CONTRACT_EXPIRY_SECS + 1,
    )
    .unwrap();
    let (resp, mutated) = execute_contract_rpc_at(
        &chain,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: over_ttl.to_bytes(),
        },
        &mut ledger,
        &mut offers,
        &mut fees,
        &rules,
        now,
    )
    .unwrap();
    assert!(!mutated);
    assert!(matches!(
        resp,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));

    // 3. First 10 XCR offer succeeds and debits `min_fee` from maker's Account:
    let offer1 = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
        &chain,
        &maker_seed,
        Amount::from_credits(10).unwrap(),
        "BTC",
        "0.001",
        hl1,
        3_600,
        now + 600,
    )
    .unwrap();
    let post1 = NodeRpcRequest::PostSwapOffer {
        offer_bytes: offer1.to_bytes(),
    };
    let expected_fee =
        xcr_state_transition::weight_min_fee(&post1, &xcr_state_transition::Ctx::new(&rules, now));
    let (resp, mutated) = execute_contract_rpc_at(
        &chain,
        &post1,
        &mut ledger,
        &mut offers,
        &mut fees,
        &rules,
        now,
    )
    .unwrap();
    assert!(mutated);
    assert!(matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));
    assert_eq!(
        ledger.accounts[&maker_addr].state.balance,
        initial_bal
            .checked_sub(offer1.xcr_amount)
            .unwrap()
            .checked_sub(expected_fee)
            .unwrap()
    );

    // Re-submitting the identical offer is idempotent and charges no second fee:
    let bal_after_first = ledger.accounts[&maker_addr].state.balance;
    let (_, mutated_dup) = execute_contract_rpc_at(
        &chain,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer1.to_bytes(),
        },
        &mut ledger,
        &mut offers,
        &mut fees,
        &rules,
        now,
    )
    .unwrap();
    assert!(!mutated_dup);
    assert_eq!(ledger.accounts[&maker_addr].state.balance, bal_after_first);

    // 4. An unbacked 20 XCR offer (`20 XCR + fee > ~15 XCR` Account balance) is refused!
    let offer2 = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
        &chain,
        &maker_seed,
        Amount::from_credits(20).unwrap(),
        "LTC",
        "1.0",
        hl2,
        3_600,
        now + 3_600,
    )
    .unwrap();
    let (resp2, mutated2) = execute_contract_rpc_at(
        &chain,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer2.to_bytes(),
        },
        &mut ledger,
        &mut offers,
        &mut fees,
        &rules,
        now,
    )
    .unwrap();
    assert!(!mutated2);
    assert!(matches!(
        resp2,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));

    // 5. Consensus determinism across node restarts: a node with populated `offers` and a freshly
    //    restarted node with empty `BTreeMap::new()` reach the exact same `state_merkle_root` and
    //    `fees` when applying `offer3`, while `offers` prunes expired `offer1` automatically!
    let mut wal_path_restarted = std::env::temp_dir();
    wal_path_restarted.push(format!(
        "xcr_swap_offer_restarted_{}.wal",
        std::process::id()
    ));
    let _ = std::fs::copy(&wal_path, &wal_path_restarted).unwrap();
    let mut restarted_ledger = PersistentLedger::open(&wal_path_restarted).unwrap();
    let mut restarted_offers = BTreeMap::new();
    let mut restarted_fees = fees;

    let offer3 = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
        &chain,
        &maker_seed,
        Amount::from_credits(4).unwrap(),
        "BTC-LN",
        "0.001",
        hl3,
        3_600,
        now + 3_600,
    )
    .unwrap();
    let (resp3, mutated3) = execute_contract_rpc_at(
        &chain,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer3.to_bytes(),
        },
        &mut ledger,
        &mut offers,
        &mut fees,
        &rules,
        now + 601,
    )
    .unwrap();
    let (resp3_restarted, mutated3_restarted) = execute_contract_rpc_at(
        &chain,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer3.to_bytes(),
        },
        &mut restarted_ledger,
        &mut restarted_offers,
        &mut restarted_fees,
        &rules,
        now + 601,
    )
    .unwrap();
    assert!(mutated3 && mutated3_restarted);
    assert_eq!(resp3, resp3_restarted);
    assert_eq!(
        ledger.state_merkle_root(),
        restarted_ledger.state_merkle_root()
    );
    assert_eq!(fees, restarted_fees);
    assert_eq!(
        ledger
            .swap_offers
            .values()
            .filter(|o| o.expiry_unix > now + 601)
            .count(),
        1
    );
    assert!(ledger.swap_offers.contains_key(&offer3.offer_id));

    let _ = std::fs::remove_file(&wal_path_restarted);

    let _ = std::fs::remove_file(&wal_path);
}
