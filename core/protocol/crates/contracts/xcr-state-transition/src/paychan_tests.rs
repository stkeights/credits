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

//! The payment channel operations as pure functions: an open writes the channel and then its
//! opened marker, a partial close keeps the rest in the channel, and a close after expiry
//! returns the rest to the payer.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::account_keypair;
use xcr_contracts::paychan::{PayChanVoucher, sign_paychan_open};
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const PAYER: [u8; 32] = [1; 32];
const PAYEE: [u8; 32] = [2; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_accounts() -> LedgerState {
    let mut state = LedgerState::new();
    for seed in [PAYER, PAYEE] {
        let kp = account_keypair(&seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(xcr(50), xcr(50)),
            },
            true,
        );
    }
    state
}

fn ctx(legacy_supply_floor_bps: u16, now_unix: u64) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
    }
}

fn write(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Change {
    let Some(Outcome::Write(change)) = crate::execute(chain, req, state, ctx) else {
        panic!("a valid request writes");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn open(chain: &ChainDomain, fee: Amount) -> (Hash32, NodeRpcRequest) {
    let payee = account_keypair(&PAYEE).address();
    let (payer, payer_pubkey, channel_id, signature_bytes) =
        sign_paychan_open(chain, &PAYER, &payee, xcr(10), fee, NOW + 3_600, [5; 16]);
    (
        channel_id,
        NodeRpcRequest::OpenPayChannel {
            channel_id,
            payer,
            payer_pubkey,
            payee,
            deposit: xcr(10),
            fee,
            expiry_unix: NOW + 3_600,
            salt: [5; 16],
            signature_bytes,
        },
    )
}

fn close(chain: &ChainDomain, channel_id: Hash32, total: Amount) -> NodeRpcRequest {
    let v = PayChanVoucher::sign_tick(chain, &PAYER, channel_id, total);
    NodeRpcRequest::ClosePayChannel {
        channel_id,
        cumulative_amount: v.cumulative_amount,
        voucher_signature_bytes: v.signature_bytes,
    }
}

/// An open writes the channel, then its opened marker, with the fee split by the supply rule.
#[test]
fn an_open_writes_the_channel_and_its_marker() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    for floor in [0, 5_000] {
        let ctx = ctx(floor, NOW);
        let mut state = with_accounts();
        let (channel_id, req) = open(&chain, crate::test_fee(&ctx));
        let change = write(&chain, &req, &mut state, &ctx);
        let split = crate::charge_split(floor, crate::test_fee(&ctx));
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertPayChan { fee_burned, .. },
            WalRecord::RecordSpentNullifiers { nullifiers },
        ] = change.records.as_slice()
        else {
            panic!("the channel, then its marker");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(nullifiers, &vec![crate::opened_marker(&channel_id)]);
    }
}

/// Before and during the 3-day grace window after expiry, a partial voucher settles its delta
/// and keeps the channel open; the payer reclaims the unspent remainder via `ReclaimPayChannel`
/// after the grace window closes.
#[test]
fn a_partial_close_keeps_the_rest_until_post_grace_reclaim() {
    use xcr_contracts::paychan::{paychan_reclaim_opens_at, sign_paychan_reclaim};

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let payer = account_keypair(&PAYER).address();
    let payee = account_keypair(&PAYEE).address();
    let mut state = with_accounts();
    let ctx_now = ctx(0, NOW);
    let (channel_id, req) = open(&chain, crate::test_fee(&ctx_now));
    write(&chain, &req, &mut state, &ctx_now);
    let payer_after_open = state.accounts[&payer].state.balance;

    let change = write(
        &chain,
        &close(&chain, channel_id, xcr(3)),
        &mut state,
        &ctx_now,
    );
    assert_eq!(change.fees, vec![crate::charge_split(0, ctx_now.min_fee)]);
    let [
        WalRecord::UpsertPayChan {
            channel,
            account_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one channel record");
    };
    assert!(!channel.closed);
    assert_eq!(channel.deposit, xcr(7));
    assert_eq!(
        account_updates,
        &vec![(payee, xcr(53).checked_sub(ctx_now.min_fee).unwrap())]
    );

    // At expiry (inside the 3-day grace window), a partial voucher pays the delta and keeps
    // the remaining escrow open (no auto-close / no refund yet).
    let at_expiry = ctx(0, NOW + 3_600);
    let change = write(
        &chain,
        &close(&chain, channel_id, xcr(4)),
        &mut state,
        &at_expiry,
    );
    let [
        WalRecord::UpsertPayChan {
            channel,
            account_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one channel record");
    };
    assert!(!channel.closed);
    assert_eq!(channel.deposit, xcr(6));
    let two_fees = ctx_now.min_fee.checked_add(at_expiry.min_fee).unwrap();
    assert_eq!(
        account_updates,
        &vec![(payee, xcr(54).checked_sub(two_fees).unwrap())]
    );
    assert_eq!(state.accounts[&payer].state.balance, payer_after_open);

    // After the 3-day grace window, the payer's signed ReclaimPayChannel closes and refunds.
    let reclaim_req = NodeRpcRequest::ReclaimPayChannel {
        channel_id,
        signature_bytes: sign_paychan_reclaim(&chain, &PAYER, &channel_id),
    };
    let after_grace = ctx(0, paychan_reclaim_opens_at(NOW + 3_600));
    let change = write(&chain, &reclaim_req, &mut state, &after_grace);
    let [
        WalRecord::UpsertPayChan {
            channel,
            account_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one channel record");
    };
    assert!(channel.closed);
    assert_eq!(channel.deposit, Amount::ZERO);
    assert_eq!(
        account_updates,
        &vec![(payer, payer_after_open.checked_add(xcr(6)).unwrap())]
    );
}

#[test]
fn payer_one_bit_voucher_at_expiry_cannot_close_channel_or_steal_grace_window_c2() {
    use xcr_contracts::paychan::{paychan_reclaim_opens_at, sign_paychan_reclaim};

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let payer = account_keypair(&PAYER).address();
    let payee = account_keypair(&PAYEE).address();
    let mut state = LedgerState::new();
    for seed in [PAYER, PAYEE] {
        let kp = account_keypair(&seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(xcr(200), xcr(200)),
            },
            true,
        );
    }

    let ctx_now = ctx(0, NOW);
    let expiry = NOW + 3_600;
    let (payer_addr, payer_pubkey, channel_id, signature_bytes) = sign_paychan_open(
        &chain,
        &PAYER,
        &payee,
        xcr(100),
        crate::test_fee(&ctx_now),
        expiry,
        [7; 16],
    );
    let open_req = NodeRpcRequest::OpenPayChannel {
        channel_id,
        payer: payer_addr,
        payer_pubkey,
        payee,
        deposit: xcr(100),
        fee: crate::test_fee(&ctx_now),
        expiry_unix: expiry,
        salt: [7; 16],
        signature_bytes,
    };
    write(&chain, &open_req, &mut state, &ctx_now);
    let payer_after_open = state.accounts[&payer].state.balance;

    // At expiry_unix, malicious payer submits a 1-bit voucher: rejected because non-final partial
    // closes must cover at least `ctx.min_fee` (stopping 1-bit partial-close DoS).
    let at_expiry = ctx(0, expiry);
    let one_bit_out = crate::execute(
        &chain,
        &close(&chain, channel_id, Amount::from_bits(1)),
        &state,
        &at_expiry,
    );
    assert!(matches!(
        one_bit_out,
        Some(Outcome::Answer(
            xcr_wire_protocol::rpc::NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ))
    ));
    let ch = &state.pay_channels[&channel_id];
    assert!(
        !ch.closed,
        "1-bit voucher at expiry_unix must NOT close the channel during the 3-day grace window"
    );
    assert_eq!(ch.deposit, xcr(100));
    assert_eq!(state.accounts[&payer].state.balance, payer_after_open);

    // Even a min_fee partial voucher at expiry_unix keeps the channel open during grace.
    let min_partial = at_expiry.min_fee;
    write(
        &chain,
        &close(&chain, channel_id, min_partial),
        &mut state,
        &at_expiry,
    );
    let ch = &state.pay_channels[&channel_id];
    assert!(!ch.closed);
    assert_eq!(ch.deposit, xcr(100).checked_sub(min_partial).unwrap());
    assert_eq!(state.accounts[&payer].state.balance, payer_after_open);

    // During the 3-day grace window, payee submits their real 90 XCR voucher and collects in full
    // (minus the partial-close fee on each non-final settlement).
    let in_grace = ctx(0, paychan_reclaim_opens_at(expiry) - 1);
    write(
        &chain,
        &close(&chain, channel_id, xcr(90)),
        &mut state,
        &in_grace,
    );
    let total_close_fees = min_partial.checked_add(in_grace.min_fee).unwrap();
    assert_eq!(
        state.accounts[&payee].state.balance,
        xcr(290).checked_sub(total_close_fees).unwrap()
    );
    assert!(!state.pay_channels[&channel_id].closed);
    assert_eq!(state.pay_channels[&channel_id].deposit, xcr(10));

    // After the 3-day grace window, payer legitimately reclaims the remaining 10 XCR.
    let after_grace = ctx(0, paychan_reclaim_opens_at(expiry));
    let reclaim_req = NodeRpcRequest::ReclaimPayChannel {
        channel_id,
        signature_bytes: sign_paychan_reclaim(&chain, &PAYER, &channel_id),
    };
    write(&chain, &reclaim_req, &mut state, &after_grace);
    assert!(!state.pay_channels.contains_key(&channel_id));
    assert_eq!(
        state.accounts[&payer].state.balance,
        payer_after_open.checked_add(xcr(10)).unwrap()
    );
}
