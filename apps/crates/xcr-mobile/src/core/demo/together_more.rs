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

//! Demo data for the newer parts of Together: a group splitting a trip's costs, and two
//! pledges paid in stages.

use xcr_primitives::{Address, Amount};
use xcr_wallet::milestone_pledges::{MilestoneOutcome, MilestonePledgeView, TrancheView};

use super::{id, xcr};
use crate::core::controller::group_tabs::GroupTabsView;
use crate::core::controller::group_tabs::view::{
    MemberRow, MyPayment, PendingRow, PlanRow, TabCard,
};
use crate::core::controller::milestones::MilestonesView;
use crate::core::net::Network;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// "Lisbon trip": Maya is owed, we owe her, and one entry waits for us to agree.
pub(super) fn demo_group_tabs(me: Address) -> GroupTabsView {
    let maya = Address::from_bytes([0x71; 32]);
    let jon = Address::from_bytes([0x72; 32]);
    let member = |address, name: &str, net_xcr: i128| MemberRow {
        address,
        name: name.into(),
        net_bits: net_xcr * i128::from(xcr_primitives::BITS_PER_CREDIT),
        me: address == me,
    };
    let lisbon = TabCard {
        id: id(0x80),
        name: "Lisbon trip".into(),
        members: vec![
            member(me, "Sam", -50),
            member(maya, "Maya", 60),
            member(jon, "Jon", -10),
        ],
        counted: 2,
        my_net_bits: -50 * i128::from(xcr_primitives::BITS_PER_CREDIT),
        plan: vec![
            PlanRow {
                from: "Sam".into(),
                to: "Maya".into(),
                amount: xcr(50, 0),
                from_me: true,
                to_me: false,
            },
            PlanRow {
                from: "Jon".into(),
                to: "Maya".into(),
                amount: xcr(10, 0),
                from_me: false,
                to_me: false,
            },
        ],
        fewest: true,
        my_payments: vec![MyPayment {
            to: maya,
            name: "Maya".into(),
            amount: xcr(50, 0),
        }],
        my_bundles: 1,
        pending: vec![
            PendingRow {
                id: id(0x81),
                summary: "Jon paid 36.00 XCR, split evenly between 3: museum tickets".into(),
                payer: "Jon".into(),
                amount: xcr(36, 0),
                my_share: Some(xcr(12, 0)),
                waiting_for: vec!["Sam".into(), "Maya".into()],
                waits_for_me: true,
                mine: false,
                payment: None,
                on_chain: None,
            },
            PendingRow {
                id: id(0x82),
                summary: "Sam paid 18.00 XCR, shared by 2: airport bus".into(),
                payer: "Sam".into(),
                amount: xcr(18, 0),
                my_share: None,
                waiting_for: vec!["Jon".into()],
                waits_for_me: false,
                mine: true,
                payment: None,
                on_chain: None,
            },
        ],
        history: vec![
            "Jon paid 30.00 XCR, shared by 2: taxi".into(),
            "Maya paid 90.00 XCR, split evenly between 3: dinner".into(),
        ],
        error: None,
    };
    let flat = TabCard {
        id: id(0x83),
        name: "Flat 4B".into(),
        members: vec![member(me, "Sam", 0), member(maya, "Maya", 0)],
        counted: 0,
        my_net_bits: 0,
        plan: Vec::new(),
        fewest: true,
        my_payments: Vec::new(),
        my_bundles: 0,
        pending: Vec::new(),
        history: Vec::new(),
        error: None,
    };
    GroupTabsView {
        loaded: true,
        owner: Some((me, Network::Testnet)),
        tabs: vec![lisbon, flat],
        ..GroupTabsView::default()
    }
}

/// A funded pledge we backed, part paid and part vetoed, and an open one we started.
pub(super) fn demo_milestones(me: Address) -> MilestonesView {
    let now = now();
    let stage = |share_bps, unlock_unix, amount: Amount, released| TrancheView {
        share_bps,
        unlock_unix,
        amount,
        released,
    };
    let bridge_deadline = now - 20 * 86_400;
    let bridge = MilestonePledgeView {
        id: id(0x90),
        title: "Footbridge repair".into(),
        creator: Address::from_bytes([0x91; 32]),
        beneficiary: Address::from_bytes([0x92; 32]),
        goal: xcr(1_000, 0),
        deadline_unix: bridge_deadline,
        outcome: MilestoneOutcome::Funded,
        tranches: vec![
            stage(2_500, 0, xcr(300, 0), true),
            stage(3_500, bridge_deadline + 30 * 86_400, xcr(420, 0), false),
            stage(4_000, bridge_deadline + 90 * 86_400, xcr(480, 0), false),
        ],
        pledged: xcr(1_200, 0),
        released: xcr(300, 0),
        held: xcr(900, 0),
        backers: 14,
        vetoes: 3,
        veto_weight: xcr(380, 0),
        veto_refund: xcr(900, 0),
        my_pledge: xcr(100, 0),
        my_veto: false,
        my_veto_refund: xcr(75, 0),
        my_owed: Amount::ZERO,
    };
    let garden_deadline = now + 12 * 86_400;
    let garden = MilestonePledgeView {
        id: id(0x93),
        title: "School garden".into(),
        creator: me,
        beneficiary: Address::from_bytes([0x94; 32]),
        goal: xcr(400, 0),
        deadline_unix: garden_deadline,
        outcome: MilestoneOutcome::Open,
        tranches: vec![
            stage(5_000, 0, xcr(90, 0), false),
            stage(5_000, garden_deadline + 60 * 86_400, xcr(90, 0), false),
        ],
        pledged: xcr(180, 0),
        released: Amount::ZERO,
        held: xcr(180, 0),
        backers: 6,
        vetoes: 0,
        veto_weight: Amount::ZERO,
        veto_refund: Amount::ZERO,
        my_pledge: Amount::ZERO,
        my_veto: false,
        my_veto_refund: Amount::ZERO,
        my_owed: Amount::ZERO,
    };
    MilestonesView {
        loaded: true,
        owner: Some((me, Network::Testnet)),
        pledges: vec![bridge, garden],
        ..MilestonesView::default()
    }
}
