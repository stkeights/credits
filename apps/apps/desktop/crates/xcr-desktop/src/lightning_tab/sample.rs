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

//! The sample wallet's Lightning payments, for the tests and the screenshots: one invoice
//! waiting for the person with Lightning, one paid, and one someone else's that this wallet
//! checked and is paying. Each has its lock in the network's list, so the card shows every
//! state. The same as Credits Mobile's demo.

use xcr_primitives::{Address, Amount, Hash32};
use xcr_wallet::atomic_swaps::HtlcView;

use crate::backend::ActiveNetworkMode;
use crate::lightning::{LightningView, LnItem, Role};

/// A practice-network invoice for `sats` made `age` seconds ago, lasting `expiry` seconds, and
/// its payment proof and hash.
pub fn invoice(
    seed: u8,
    sats: u64,
    description: &str,
    age: u64,
    expiry: u64,
) -> (String, [u8; 32], Hash32) {
    let now = crate::kit::now_unix();
    let (pre, hash, text) = xcr_wallet::cli_generate_bolt11_swap_invoice(
        "lntb",
        sats,
        description,
        expiry,
        now.saturating_sub(age),
        [seed; 32],
    )
    .expect("a sample invoice");
    let pre = xcr_sdk::hex_decode_array::<32>(&pre).expect("hex");
    let hash = Hash32(xcr_sdk::hex_decode_array::<32>(&hash).expect("hex"));
    (text, pre, hash)
}

/// The view and the matching locks on the network.
pub fn sample(me: Address) -> (LightningView, Vec<HtlcView>) {
    let now = crate::kit::now_unix();
    let maker = Address::from_bytes([0x4c; 32]);
    let payer = Address::from_bytes([0x4d; 32]);
    let xcr = |whole: u64| Amount::from_credits(u128::from(whole)).expect("an amount");
    let (waiting, _, waiting_hash) = invoice(0x81, 42_000, "Coffee and cake, table 4", 300, 10_800);
    let (paid, paid_pre, paid_hash) = invoice(0x82, 15_500, "Bookshop order 2291", 7_200, 3_600);
    let (theirs, _, theirs_hash) = invoice(0x83, 120_000, "Train ticket", 600, 14_400);
    let items = vec![
        LnItem {
            role: Role::Payer,
            escrow_id: Hash32([0x91; 32]),
            other: maker,
            xcr: xcr(28),
            expiry_unix: now + 10_800 - 300 - crate::lightning::INVOICE_MARGIN_SECS,
            kept_unix: now - 240,
            invoice: waiting,
        },
        LnItem {
            role: Role::Maker,
            escrow_id: Hash32([0x93; 32]),
            other: payer,
            xcr: xcr(80),
            expiry_unix: now + 14_400 - 600 - crate::lightning::INVOICE_MARGIN_SECS,
            kept_unix: now - 120,
            invoice: theirs,
        },
        LnItem {
            role: Role::Payer,
            escrow_id: Hash32([0x92; 32]),
            other: maker,
            xcr: xcr(10),
            expiry_unix: now - 3_660,
            kept_unix: now - 7_100,
            invoice: paid,
        },
    ];
    let lock = |item: &LnItem, sender: Address, recipient: Address, hash: Hash32| HtlcView {
        escrow_id: item.escrow_id,
        sender,
        recipient,
        amount: item.xcr,
        hashlock: hash,
        expiry_unix: item.expiry_unix,
        status: HtlcView::OPEN,
        revealed_preimage: None,
    };
    let mut paid_lock = lock(&items[2], me, maker, paid_hash);
    paid_lock.status = HtlcView::CLAIMED;
    paid_lock.revealed_preimage = Some(paid_pre);
    let htlcs = vec![
        lock(&items[0], me, maker, waiting_hash),
        lock(&items[1], payer, me, theirs_hash),
        paid_lock,
    ];
    let view = LightningView {
        scope: Some((me, ActiveNetworkMode::PracticeTestnet)),
        items,
        unreadable: false,
    };
    (view, htlcs)
}
