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

//! Cashing and cancelling a metered cheque, beside the plain cheque.

use super::*;
use std::collections::BTreeSet;
use std::path::PathBuf;
use xcr_primitives::FeeSplit;

use xcr_primitives::Address;
use xcr_sdk::metered_cheques::{
    MeterReading, MeteredCheque, meter_keypair, meter_reading_digest, metered_cash_digest,
    sign_metered_cancel,
};
use xcr_sdk::{sign_check_cancel, sign_check_cash, sign_self_contained};

const ALICE: [u8; 32] = [0xA8; 32];
const BOB: [u8; 32] = [0xB8; 32];
const MALLORY: [u8; 32] = [0x3F; 32];
/// Someone with a wallet and no Account on the ledger.
const NEWCOMER: [u8; 32] = [0x4F; 32];
const METER: [u8; 32] = [0x11; 32];
const OTHER_METER: [u8; 32] = [0x22; 32];
const T0: u64 = 1_900_000_000;
const EXPIRY: u64 = T0 + 3_600;
const FEE: u128 = MIN_BASE_FEE_BITS;

fn weighted_fee(req: &NodeRpcRequest) -> u128 {
    xcr_state_transition::consensus_dispatch::weight_scaled_fee(req, FEE).bits()
}

fn xcr(credits: u128) -> Amount {
    Amount::from_credits(credits).unwrap()
}

fn addr(seed: &[u8; 32]) -> Address {
    xcr_sdk::account_keypair(seed).address()
}

fn balance(l: &PersistentLedger, seed: &[u8; 32]) -> u128 {
    l.accounts[&addr(seed)].state.balance.bits()
}

/// Runs `req` at seal time `now` under `rules`: `(accepted, message, changed the ledger)`.
fn run_under(
    l: &mut PersistentLedger,
    req: &NodeRpcRequest,
    now: u64,
    rules: &ProtocolRules,
) -> (bool, String, bool) {
    let (resp, mutated) = execute_contract_rpc_at(
        &crate::test_chain(),
        req,
        l,
        &mut BTreeMap::new(),
        &mut 0i128,
        rules,
        now,
    )
    .unwrap();
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => (accepted, message, mutated),
        other => panic!("unexpected {other:?}"),
    }
}

fn run(l: &mut PersistentLedger, req: &NodeRpcRequest, now: u64) -> (bool, String, bool) {
    run_under(l, req, now, &crate::test_genesis_rules())
}

/// Runs `req` and expects it to be refused with `reason` in the message and nothing changed.
fn refused(l: &mut PersistentLedger, req: &NodeRpcRequest, now: u64, reason: &str) {
    let root = l.state_merkle_root();
    let records = l.record_count();
    let (ok, msg, mutated) = run(l, req, now);
    assert!(!ok && !mutated, "{msg}");
    assert!(msg.contains(reason), "expected {reason:?} in {msg:?}");
    assert_eq!(l.state_merkle_root(), root);
    assert_eq!(l.record_count(), records);
}

/// A ledger where Alice holds 50 XCR, Bob 10 and Mallory 10. Returns it with its log's path.
fn ledger(name: &str) -> (PersistentLedger, PathBuf) {
    let dir = std::env::temp_dir().join(format!("xcr_metered_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(1),
            minted_emission: xcr(70),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for (seed, credits) in [(ALICE, 50), (BOB, 10), (MALLORY, 10)] {
        let kp = xcr_sdk::account_keypair(&seed);
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(xcr(credits), xcr(100)),
            })
            .unwrap();
    }
    (ledger, path)
}

fn done(path: PathBuf) {
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// Alice's metered cheque to `payee` up to `max`, metered by [`METER`].
fn cheque_to(payee: &[u8; 32], max: Amount, salt: u8) -> MeteredCheque {
    MeteredCheque::issue(
        &crate::test_chain(),
        &ALICE,
        addr(payee),
        max,
        EXPIRY,
        meter_keypair(&METER).public_key(),
        [salt; 16],
    )
    .unwrap()
}

/// Alice's cheque to Bob up to 20 XCR.
fn cheque() -> MeteredCheque {
    cheque_to(&BOB, xcr(20), 7)
}

/// A reading of `total` for `chk`, signed by the meter key of `meter_secret` whatever the
/// cheque says its meter is.
fn reading_by(meter_secret: &[u8; 32], chk: &MeteredCheque, total: Amount) -> MeterReading {
    let mut kp = meter_keypair(meter_secret);
    let digest = meter_reading_digest(&crate::test_chain(), &chk.check_id, total);
    MeterReading {
        check_id: chk.check_id,
        cumulative_amount: total,
        meter_sig: sign_self_contained(&mut kp, digest.as_bytes()),
    }
}

/// A cash of `amount` against `reading`, signed by `signer` over exactly what it sends, with
/// none of the wallet's own checks.
fn cash(
    chk: &MeteredCheque,
    reading: &MeterReading,
    amount: Amount,
    signer: &[u8; 32],
) -> NodeRpcRequest {
    let mut kp = xcr_sdk::account_keypair(signer);
    let digest = metered_cash_digest(
        &crate::test_chain(),
        &chk.check_id,
        amount,
        reading.cumulative_amount,
    );
    NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: false,
        check_bytes: chk.to_bytes(),
        check_id: chk.check_id,
        actor_pubkey: kp.public_key(),
        actual_amount: amount,
        reading_amount: reading.cumulative_amount,
        reading_sig: reading.meter_sig.clone(),
        actor_sig: sign_self_contained(&mut kp, digest.as_bytes()),
    }
}

fn cancel(chk: &MeteredCheque, signer: &[u8; 32]) -> NodeRpcRequest {
    let (actor_pubkey, actor_sig) =
        sign_metered_cancel(&crate::test_chain(), signer, &chk.check_id);
    NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: true,
        check_bytes: chk.to_bytes(),
        check_id: chk.check_id,
        actor_pubkey,
        actual_amount: Amount::ZERO,
        reading_amount: Amount::ZERO,
        reading_sig: Vec::new(),
        actor_sig,
    }
}

#[test]
fn a_cash_within_the_reading_pays_the_payee_and_the_drawer_pays_the_fee() {
    let (mut l, path) = ledger("accept");
    let chk = cheque();
    let reading = reading_by(&METER, &chk, xcr(8));
    // Bob takes 7.5 XCR of the 8 the meter shows.
    let amount = Amount::from_chips(750).unwrap();
    let supply = l.circulating_supply;
    let req = cash(&chk, &reading, amount, &BOB);
    let wfee = weighted_fee(&req);
    let (ok, msg, mutated) = run(&mut l, &req, T0);
    assert!(ok && mutated, "{msg}");
    assert!(msg.contains("metered cheque cashed"), "{msg}");
    assert_eq!(balance(&l, &ALICE), xcr(50).bits() - amount.bits() - wfee);
    assert_eq!(balance(&l, &BOB), xcr(10).bits() + amount.bits());
    assert!(l.spent_nullifiers.contains(&chk.check_id));
    // The burned part of the weight-scaled fee leaves the supply, exactly as for a plain cheque.
    let burned = FeeSplit::compute(Amount::from_bits(wfee)).burned;
    assert_eq!(l.circulating_supply, supply.checked_sub(burned).unwrap());
    done(path);
}

#[test]
fn a_cash_for_exactly_the_reading_or_exactly_the_ceiling_is_accepted() {
    let (mut l, path) = ledger("edges");
    let chk = cheque();
    let reading = reading_by(&METER, &chk, xcr(8));
    let (ok, msg, _) = run(&mut l, &cash(&chk, &reading, xcr(8), &BOB), EXPIRY);
    assert!(ok, "{msg}");
    let full = cheque_to(&BOB, xcr(20), 8);
    let reading = reading_by(&METER, &full, xcr(20));
    let (ok, msg, _) = run(&mut l, &cash(&full, &reading, xcr(20), &BOB), T0);
    assert!(ok, "{msg}");
    assert_eq!(balance(&l, &BOB), xcr(10).bits() + xcr(28).bits());
    done(path);
}

#[test]
fn more_than_the_reading_is_refused() {
    let (mut l, path) = ledger("over_reading");
    let chk = cheque();
    let reading = reading_by(&METER, &chk, xcr(8));
    let over = Amount::from_bits(xcr(8).bits() + 1);
    refused(
        &mut l,
        &cash(&chk, &reading, over, &BOB),
        T0,
        "above the latest meter reading",
    );
    // The payee cannot state a higher reading than the meter signed either.
    let mut claimed = reading.clone();
    claimed.cumulative_amount = xcr(20);
    refused(
        &mut l,
        &cash(&chk, &claimed, xcr(20), &BOB),
        T0,
        "not signed by this cheque's meter key",
    );
    // The cheque is still good for what the meter did sign.
    let (ok, msg, _) = run(&mut l, &cash(&chk, &reading, xcr(8), &BOB), T0);
    assert!(ok, "{msg}");
    done(path);
}

#[test]
fn more_than_the_ceiling_is_refused_whatever_the_meter_signed() {
    let (mut l, path) = ledger("over_max");
    let chk = cheque();
    let reading = reading_by(&METER, &chk, xcr(45));
    refused(
        &mut l,
        &cash(&chk, &reading, xcr(21), &BOB),
        T0,
        "above the cheque's ceiling",
    );
    assert_eq!(balance(&l, &ALICE), xcr(50).bits());
    done(path);
}

#[test]
fn a_reading_signed_by_another_key_is_refused() {
    let (mut l, path) = ledger("wrong_meter");
    let chk = cheque();
    for forger in [OTHER_METER, BOB, ALICE] {
        let forged = reading_by(&forger, &chk, xcr(8));
        refused(
            &mut l,
            &cash(&chk, &forged, xcr(8), &BOB),
            T0,
            "not signed by this cheque's meter key",
        );
    }
    // Bob's account key, used directly as if it were the meter.
    let mut bob = xcr_sdk::account_keypair(&BOB);
    let by_account_key = MeterReading {
        check_id: chk.check_id,
        cumulative_amount: xcr(8),
        meter_sig: sign_self_contained(
            &mut bob,
            meter_reading_digest(&crate::test_chain(), &chk.check_id, xcr(8)).as_bytes(),
        ),
    };
    refused(
        &mut l,
        &cash(&chk, &by_account_key, xcr(8), &BOB),
        T0,
        "not signed by this cheque's meter key",
    );
    // A cash with no reading at all.
    let unsigned = MeterReading {
        meter_sig: Vec::new(),
        ..by_account_key
    };
    refused(
        &mut l,
        &cash(&chk, &unsigned, xcr(8), &BOB),
        T0,
        "not signed by this cheque's meter key",
    );
    done(path);
}

#[test]
fn a_reading_for_another_cheque_is_refused() {
    let (mut l, path) = ledger("other_cheque");
    let chk = cheque();
    // The same drawer, payee, ceiling and meter key: a second visit to the same pump.
    let earlier = cheque_to(&BOB, xcr(20), 99);
    let big = reading_by(&METER, &earlier, xcr(19));
    // The request carries a reading's total and signature; the node reads them as a reading
    // for the cheque being cashed, and the signature covers the other cheque's id.
    refused(
        &mut l,
        &cash(&chk, &big, xcr(19), &BOB),
        T0,
        "not signed by this cheque's meter key",
    );
    // The reading still cashes the cheque it was signed for.
    let (ok, msg, _) = run(&mut l, &cash(&earlier, &big, xcr(19), &BOB), T0);
    assert!(ok, "{msg}");
    done(path);
}

#[test]
fn plain_and_metered_cheques_are_refused_by_the_request_of_the_other_kind() {
    let (mut l, path) = ledger("cross");
    let metered = cheque();
    let reading = reading_by(&METER, &metered, xcr(8));
    let plain = DigitalCheque::issue(
        &crate::test_chain(),
        &ALICE,
        addr(&BOB),
        xcr(20),
        EXPIRY,
        [7; 16],
    )
    .unwrap();

    // A plain cheque's bytes in the metered request, with Bob's signatures made as well as he
    // can make them.
    let mut bob = xcr_sdk::account_keypair(&BOB);
    let digest = metered_cash_digest(&crate::test_chain(), &plain.check_id, xcr(8), xcr(8));
    let plain_as_metered = NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: false,
        check_bytes: plain.to_bytes(),
        check_id: plain.check_id,
        actor_pubkey: bob.public_key(),
        actual_amount: xcr(8),
        reading_amount: xcr(8),
        reading_sig: reading.meter_sig.clone(),
        actor_sig: sign_self_contained(&mut bob, digest.as_bytes()),
    };
    refused(&mut l, &plain_as_metered, T0, "not a metered cheque");
    // The drawer cannot cancel a plain cheque through the metered request either.
    let (_, pk, sig) = sign_check_cancel(&crate::test_chain(), &ALICE, &plain.check_id);
    let plain_cancel_as_metered = NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: true,
        check_bytes: plain.to_bytes(),
        check_id: plain.check_id,
        actor_pubkey: pk,
        actual_amount: Amount::ZERO,
        reading_amount: Amount::ZERO,
        reading_sig: Vec::new(),
        actor_sig: sig,
    };
    refused(&mut l, &plain_cancel_as_metered, T0, "not a metered cheque");

    // A metered cheque's bytes in the plain request: Bob would take the whole ceiling with no
    // reading at all if this worked.
    let lookalike = DigitalCheque {
        check_id: metered.check_id,
        drawer: metered.drawer,
        drawer_pubkey: metered.drawer_pubkey,
        payee: metered.payee,
        max_amount: metered.max_amount,
        expiry_unix: metered.expiry_unix,
        salt: metered.salt,
        drawer_signature_bytes: metered.drawer_sig.clone(),
    };
    let (bob_pk, bob_sig) =
        sign_check_cash(&crate::test_chain(), &BOB, &lookalike, xcr(20)).unwrap();
    for check_bytes in [metered.to_bytes(), lookalike.to_bytes()] {
        let metered_as_plain = NodeRpcRequest::CashOrCancelCheck {
            is_cancel: false,
            check_bytes,
            check_id: metered.check_id,
            actor_pubkey: bob_pk,
            actual_amount: xcr(20),
            actor_signature_bytes: bob_sig.clone(),
        };
        refused(&mut l, &metered_as_plain, T0, "invalid or tampered");
    }
    assert_eq!(balance(&l, &ALICE), xcr(50).bits());
    assert_eq!(balance(&l, &BOB), xcr(10).bits());
    // Neither attempt used the cheques up.
    assert!(!l.spent_nullifiers.contains(&metered.check_id));
    assert!(!l.spent_nullifiers.contains(&plain.check_id));
    let (ok, msg, _) = run(&mut l, &cash(&metered, &reading, xcr(8), &BOB), T0);
    assert!(ok, "{msg}");
    done(path);
}

#[test]
fn an_expired_cheque_is_refused() {
    let (mut l, path) = ledger("expired");
    let chk = cheque();
    let reading = reading_by(&METER, &chk, xcr(8));
    refused(
        &mut l,
        &cash(&chk, &reading, xcr(8), &BOB),
        EXPIRY + 1,
        "expired",
    );
    // The seal's time decides, not the order of arrival: at the expiry itself it still cashes.
    let (ok, msg, _) = run(&mut l, &cash(&chk, &reading, xcr(8), &BOB), EXPIRY);
    assert!(ok, "{msg}");
    done(path);
}

#[test]
fn only_the_payee_can_cash() {
    let (mut l, path) = ledger("payee_only");
    let chk = cheque();
    let reading = reading_by(&METER, &chk, xcr(8));
    for thief in [MALLORY, ALICE] {
        refused(
            &mut l,
            &cash(&chk, &reading, xcr(8), &thief),
            T0,
            "only the payee",
        );
    }
    // Bob's signature for one amount does not cash another.
    let NodeRpcRequest::CashOrCancelMeteredCheck {
        actor_pubkey,
        actor_sig,
        ..
    } = cash(&chk, &reading, xcr(1), &BOB)
    else {
        unreachable!()
    };
    let moved = NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: false,
        check_bytes: chk.to_bytes(),
        check_id: chk.check_id,
        actor_pubkey,
        actual_amount: xcr(8),
        reading_amount: xcr(8),
        reading_sig: reading.meter_sig.clone(),
        actor_sig,
    };
    refused(&mut l, &moved, T0, "payee's signature does not cover");
    refused(
        &mut l,
        &cash(&chk, &reading, Amount::ZERO, &BOB),
        T0,
        "above zero",
    );
    done(path);
}

#[test]
fn a_cheque_the_drawer_cancelled_cannot_be_cashed() {
    let (mut l, path) = ledger("cancel");
    let chk = cheque();
    let reading = reading_by(&METER, &chk, xcr(8));
    // Only the drawer can cancel.
    for other in [BOB, MALLORY] {
        refused(&mut l, &cancel(&chk, &other), T0, "can cancel it");
    }
    let cancel_req = cancel(&chk, &ALICE);
    let cancel_fee = weighted_fee(&cancel_req);
    let (ok, msg, mutated) = run(&mut l, &cancel_req, T0);
    assert!(ok && mutated, "{msg}");
    // A cancel costs the drawer the network's weight-scaled minimum fee.
    assert_eq!(balance(&l, &ALICE), xcr(50).bits() - cancel_fee);
    assert!(l.spent_nullifiers.contains(&chk.check_id));
    refused(
        &mut l,
        &cash(&chk, &reading, xcr(8), &BOB),
        T0,
        "already cashed or cancelled",
    );
    refused(
        &mut l,
        &cancel(&chk, &ALICE),
        T0,
        "already cashed or cancelled",
    );
    assert_eq!(balance(&l, &BOB), xcr(10).bits());
    done(path);
}

#[test]
fn a_cashed_cheque_cannot_be_cashed_again_or_cancelled() {
    let (mut l, path) = ledger("replay");
    let chk = cheque();
    let first = reading_by(&METER, &chk, xcr(5));
    let request = cash(&chk, &first, xcr(5), &BOB);
    let (ok, msg, _) = run(&mut l, &request, T0);
    assert!(ok, "{msg}");
    // The same request again.
    refused(&mut l, &request, T0 + 1, "already cashed or cancelled");
    // A later, higher reading does not let the payee come back for the difference: a cheque
    // is cashed once.
    let later = reading_by(&METER, &chk, xcr(12));
    refused(
        &mut l,
        &cash(&chk, &later, xcr(7), &BOB),
        T0 + 2,
        "already cashed or cancelled",
    );
    refused(
        &mut l,
        &cancel(&chk, &ALICE),
        T0 + 3,
        "already cashed or cancelled",
    );
    assert_eq!(
        balance(&l, &ALICE),
        xcr(50).bits() - xcr(5).bits() - weighted_fee(&request)
    );
    assert_eq!(balance(&l, &BOB), xcr(15).bits());
    done(path);
}

#[test]
fn the_state_root_is_the_same_after_the_log_is_reopened() {
    let (mut l, path) = ledger("reopen");
    let cashed = cheque();
    let reading = reading_by(&METER, &cashed, xcr(8));
    let cancelled = cheque_to(&BOB, xcr(20), 8);
    let (ok, msg, _) = run(&mut l, &cash(&cashed, &reading, xcr(6), &BOB), T0);
    assert!(ok, "{msg}");
    let (ok, msg, _) = run(&mut l, &cancel(&cancelled, &ALICE), T0);
    assert!(ok, "{msg}");
    let root = l.state_merkle_root();
    let (alice, bob) = (balance(&l, &ALICE), balance(&l, &BOB));
    drop(l);
    let mut reopened = PersistentLedger::open(&path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    assert_eq!(balance(&reopened, &ALICE), alice);
    assert_eq!(balance(&reopened, &BOB), bob);
    // Both cheques are still used up after the restart.
    refused(
        &mut reopened,
        &cash(&cashed, &reading, xcr(2), &BOB),
        T0,
        "already cashed or cancelled",
    );
    let late = reading_by(&METER, &cancelled, xcr(3));
    refused(
        &mut reopened,
        &cash(&cancelled, &late, xcr(3), &BOB),
        T0,
        "already cashed or cancelled",
    );
    done(path);
}

#[test]
fn a_cheque_bounces_when_the_account_is_short_and_stays_good_for_later() {
    let (mut l, path) = ledger("bounce");
    // Nothing was locked when Alice wrote a cheque for more than she holds.
    let chk = cheque_to(&BOB, xcr(80), 7);
    let reading = reading_by(&METER, &chk, xcr(60));
    refused(
        &mut l,
        &cash(&chk, &reading, xcr(60), &BOB),
        T0,
        "insufficient balance",
    );
    // The amount alone is not enough: the fee comes on top.
    refused(
        &mut l,
        &cash(&chk, &reading, xcr(50), &BOB),
        T0,
        "insufficient balance",
    );
    assert!(!l.spent_nullifiers.contains(&chk.check_id));
    let probe_req = cash(&chk, &reading, xcr(1), &BOB);
    let wfee = weighted_fee(&probe_req);
    let most = Amount::from_bits(xcr(50).bits() - wfee);
    let (ok, msg, _) = run(&mut l, &cash(&chk, &reading, most, &BOB), T0);
    assert!(ok, "{msg}");
    assert_eq!(balance(&l, &ALICE), 0);
    done(path);
}

#[test]
fn a_payee_with_no_account_is_refused_and_no_account_is_opened() {
    let (mut l, path) = ledger("no_pocket");
    let chk = cheque_to(&NEWCOMER, xcr(20), 7);
    let reading = reading_by(&METER, &chk, xcr(8));
    refused(
        &mut l,
        &cash(&chk, &reading, xcr(8), &NEWCOMER),
        T0,
        "no Pocket to be paid into",
    );
    assert!(!l.accounts.contains_key(&addr(&NEWCOMER)));
    assert_eq!(balance(&l, &ALICE), xcr(50).bits());
    done(path);
}

#[test]
fn a_cheque_to_oneself_costs_the_fee_and_moves_nothing_else() {
    let (mut l, path) = ledger("self");
    let chk = cheque_to(&ALICE, xcr(20), 7);
    let reading = reading_by(&METER, &chk, xcr(8));
    let self_req = cash(&chk, &reading, xcr(8), &ALICE);
    let wfee = weighted_fee(&self_req);
    let (ok, msg, _) = run(&mut l, &self_req, T0);
    assert!(ok, "{msg}");
    assert_eq!(balance(&l, &ALICE), xcr(50).bits() - wfee);
    done(path);
}

/// A seal reserves the Accounts an operation's first record takes money from. A cash writes
/// one record, and the only Account it takes money from is the drawer's.
#[test]
fn a_cash_spends_from_the_account_of_the_drawer_and_no_other() {
    let (mut l, path) = ledger("spenders");
    let chk = cheque();
    let reading = reading_by(&METER, &chk, xcr(8));
    let request = cash(&chk, &reading, xcr(8), &BOB);
    let rules = crate::test_genesis_rules();
    let attempt = |l: &mut PersistentLedger| {
        execute_contract_rpc_at(
            &crate::test_chain(),
            &request,
            l,
            &mut BTreeMap::new(),
            &mut 0i128,
            &rules,
            T0,
        )
    };

    // The dry run a node makes before it lists the operation.
    let records = l.record_count();
    l.track_debited_accounts();
    let (outcome, stopped) = l.preflight(attempt);
    let spenders = l.end_spend_guard();
    assert!(stopped && xcr_wal_store::is_preflight_stop(&outcome.unwrap_err()));
    assert_eq!(spenders, BTreeSet::from([addr(&ALICE)]));
    assert_eq!(l.record_count(), records);

    // A seal that reserved some other Account: the cash is refused whole.
    l.restrict_debited_accounts(BTreeSet::from([addr(&BOB)]));
    let refusal = attempt(&mut l).unwrap_err();
    l.end_spend_guard();
    assert_eq!(
        xcr_wal_store::undeclared_debit(&refusal),
        Some(addr(&ALICE))
    );
    assert_eq!(l.record_count(), records);
    assert_eq!(balance(&l, &ALICE), xcr(50).bits());
    assert!(!l.spent_nullifiers.contains(&chk.check_id));

    // A seal that reserved the drawer's Account: one record, and the cash is done.
    l.restrict_debited_accounts(BTreeSet::from([addr(&ALICE)]));
    let (_, mutated) = attempt(&mut l).unwrap();
    l.end_spend_guard();
    assert!(mutated);
    assert_eq!(l.record_count(), records + 1);
    assert_eq!(balance(&l, &BOB), xcr(18).bits());
    done(path);
}

/// Where accounts must use quantum-safe keys, a cheque whose meter is a classical key is
/// refused; where they need not, it cashes.
#[test]
fn a_classical_meter_key_is_refused_on_a_quantum_safe_network() {
    let (mut l, path) = ledger("classical_meter");
    let mut meter = xcr_crypto::Keypair::from_seed(
        xcr_crypto::SignatureScheme::AccountSchnorr25519,
        [0x33; 32],
    );
    let chk = MeteredCheque::issue(
        &crate::test_chain(),
        &ALICE,
        addr(&BOB),
        xcr(20),
        EXPIRY,
        meter.public_key(),
        [7; 16],
    )
    .unwrap();
    let digest = meter_reading_digest(&crate::test_chain(), &chk.check_id, xcr(8));
    let reading = MeterReading {
        check_id: chk.check_id,
        cumulative_amount: xcr(8),
        meter_sig: meter.sign(digest.as_bytes()).to_bytes(),
    };
    let request = cash(&chk, &reading, xcr(8), &BOB);
    let mut strict = crate::test_genesis_rules();
    strict.hybrid_accounts_only = true;
    let (ok, msg, mutated) = run_under(&mut l, &request, T0, &strict);
    assert!(!ok && !mutated && msg.contains("quantum-safe"), "{msg}");
    let mut lax = strict;
    lax.hybrid_accounts_only = false;
    let (ok, msg, _) = run_under(&mut l, &request, T0, &lax);
    assert!(ok, "{msg}");
    done(path);
}

#[test]
fn a_request_that_names_another_id_or_carries_rubbish_is_refused() {
    let (mut l, path) = ledger("rubbish");
    let chk = cheque();
    let other = cheque_to(&BOB, xcr(20), 8);
    let reading = reading_by(&METER, &chk, xcr(8));
    let NodeRpcRequest::CashOrCancelMeteredCheck {
        actor_pubkey,
        actor_sig,
        reading_sig,
        ..
    } = cash(&chk, &reading, xcr(8), &BOB)
    else {
        unreachable!()
    };
    let with = |check_bytes: Vec<u8>, check_id: Hash32| NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: false,
        check_bytes,
        check_id,
        actor_pubkey,
        actual_amount: xcr(8),
        reading_amount: xcr(8),
        reading_sig: reading_sig.clone(),
        actor_sig: actor_sig.clone(),
    };
    refused(
        &mut l,
        &with(chk.to_bytes(), other.check_id),
        T0,
        "another cheque's id",
    );
    refused(
        &mut l,
        &with(vec![0u8; 40], chk.check_id),
        T0,
        "not a metered cheque",
    );
    // A cheque whose ceiling was raised after signing.
    let mut raised = chk.clone();
    raised.max_amount = xcr(2_000);
    refused(
        &mut l,
        &with(raised.to_bytes(), chk.check_id),
        T0,
        "does not match its contents",
    );
    done(path);
}

/// Cancelling a plain cheque costs the drawer the minimum fee, taken by the one record it
/// writes; only the drawer can, and a drawer who cannot pay the fee cannot.
#[test]
fn cancelling_a_plain_cheque_costs_the_drawer_the_fee() {
    let (mut l, path) = ledger("plain_cancel");
    let plain = DigitalCheque::issue(
        &crate::test_chain(),
        &ALICE,
        addr(&BOB),
        xcr(20),
        EXPIRY,
        [9; 16],
    )
    .unwrap();
    let cancel_by = |seed: &[u8; 32], chk: &DigitalCheque| {
        let (_, pk, sig) = sign_check_cancel(&crate::test_chain(), seed, &chk.check_id);
        NodeRpcRequest::CashOrCancelCheck {
            is_cancel: true,
            check_bytes: chk.to_bytes(),
            check_id: chk.check_id,
            actor_pubkey: pk,
            actual_amount: Amount::ZERO,
            actor_signature_bytes: sig,
        }
    };
    refused(
        &mut l,
        &cancel_by(&MALLORY, &plain),
        T0,
        "only check drawer",
    );
    let records = l.record_count();
    let cancel_req = cancel_by(&ALICE, &plain);
    let expected_cancel_fee = xcr_state_transition::weight_min_fee(
        &cancel_req,
        &xcr_state_transition::Ctx::new(&crate::test_genesis_rules(), T0),
    )
    .bits();
    let (ok, msg, mutated) = run(&mut l, &cancel_req, T0);
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &ALICE), xcr(50).bits() - expected_cancel_fee);
    assert!(l.spent_nullifiers.contains(&plain.check_id));
    assert!(l.record_count() > records);
    // Sent again: nothing more is charged.
    let (_, _, mutated) = run(&mut l, &cancel_by(&ALICE, &plain), T0 + 1);
    assert!(!mutated);
    assert_eq!(balance(&l, &ALICE), xcr(50).bits() - expected_cancel_fee);

    // A drawer whose Account cannot pay the fee cannot cancel.
    let broke = [0x5A; 32];
    let kp = xcr_sdk::account_keypair(&broke);
    l.append(WalRecord::UpsertAccount {
        address: kp.address(),
        public_key: kp.public_key(),
        state: AccountState::new(Amount::from_bits(FEE - 1), xcr(50)),
    })
    .unwrap();
    let theirs = DigitalCheque::issue(
        &crate::test_chain(),
        &broke,
        addr(&BOB),
        xcr(1),
        EXPIRY,
        [1; 16],
    )
    .unwrap();
    refused(
        &mut l,
        &cancel_by(&broke, &theirs),
        T0,
        "insufficient balance",
    );
    done(path);
}

/// What the node answers to [`NodeRpcRequest::GetCheckStatus`].
fn status(l: &mut PersistentLedger, check_id: Hash32) -> u8 {
    let (resp, mutated) = execute_contract_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::GetCheckStatus { check_id },
        l,
        &mut BTreeMap::new(),
        &mut 0i128,
        &crate::test_genesis_rules(),
        T0,
    )
    .unwrap();
    assert!(!mutated);
    match resp {
        NodeRpcResponse::CheckStatus {
            check_id: id,
            status,
        } if id == check_id => status,
        other => panic!("unexpected {other:?}"),
    }
}

/// The chain tells a cashed cheque from a cancelled one, for both kinds, and a node that
/// replays its log still does (R2).
#[test]
fn the_chain_tells_a_cashed_cheque_from_a_cancelled_one() {
    use xcr_sdk::{CHECK_STATUS_CANCELLED, CHECK_STATUS_CASHED, CHECK_STATUS_OPEN};
    let (mut l, path) = ledger("status");
    let cashed = cheque_to(&BOB, xcr(20), 1);
    let cancelled = cheque_to(&BOB, xcr(20), 2);
    let plain = DigitalCheque::issue(
        &crate::test_chain(),
        &ALICE,
        addr(&BOB),
        xcr(5),
        EXPIRY,
        [3; 16],
    )
    .unwrap();
    for id in [cashed.check_id, cancelled.check_id, plain.check_id] {
        assert_eq!(status(&mut l, id), CHECK_STATUS_OPEN);
    }
    let reading = reading_by(&METER, &cashed, xcr(4));
    assert!(run(&mut l, &cash(&cashed, &reading, xcr(4), &BOB), T0).0);
    assert!(run(&mut l, &cancel(&cancelled, &ALICE), T0).0);
    let (_, pk, sig) = sign_check_cancel(&crate::test_chain(), &ALICE, &plain.check_id);
    let plain_cancel = NodeRpcRequest::CashOrCancelCheck {
        is_cancel: true,
        check_bytes: plain.to_bytes(),
        check_id: plain.check_id,
        actor_pubkey: pk,
        actual_amount: Amount::ZERO,
        actor_signature_bytes: sig,
    };
    assert!(run(&mut l, &plain_cancel, T0).0);
    assert_eq!(status(&mut l, cashed.check_id), CHECK_STATUS_CASHED);
    assert_eq!(status(&mut l, cancelled.check_id), CHECK_STATUS_CANCELLED);
    assert_eq!(status(&mut l, plain.check_id), CHECK_STATUS_CANCELLED);
    let root = l.state_merkle_root();
    drop(l);
    let mut l = PersistentLedger::open(&path).unwrap();
    assert_eq!(l.state_merkle_root(), root);
    assert_eq!(status(&mut l, cashed.check_id), CHECK_STATUS_CASHED);
    assert_eq!(status(&mut l, cancelled.check_id), CHECK_STATUS_CANCELLED);
    done(path);
}
