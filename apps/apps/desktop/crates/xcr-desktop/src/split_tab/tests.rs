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

//! Split costs: what the forms accept, and that every action that signs waits for the review.

use std::sync::mpsc;

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::group_tabs::{Group, MAX_EXPENSE_MEMO_BYTES};
use xcr_sdk::parse_decimal_xcr;

use super::expense::{Form, choose};
use super::group::{my_standing, standing};
use super::*;
use crate::backend::UiSnapshot;
use crate::backend::group_tabs::view::{GroupTabsView, MemberRow, MyPayment, PendingRow};
use crate::backend::group_tabs::{SplitChoice, TabCard};
use crate::review;

fn xcr(text: &str) -> Amount {
    parse_decimal_xcr(text).unwrap()
}

fn tab() -> TabCard {
    let member = |b: u8, name: &str, me: bool, net_bits: i128| MemberRow {
        address: Address::from_bytes([b; 32]),
        name: name.into(),
        net_bits,
        me,
    };
    TabCard {
        id: Hash32([7; 32]),
        name: "Flat".into(),
        members: vec![
            member(
                1,
                "Sam",
                true,
                -30 * (xcr_primitives::BITS_PER_CREDIT as i128),
            ),
            member(
                2,
                "Maya",
                false,
                30 * (xcr_primitives::BITS_PER_CREDIT as i128),
            ),
            member(3, "Jon", false, 0),
        ],
        counted: 1,
        my_net_bits: -30 * (xcr_primitives::BITS_PER_CREDIT as i128),
        plan: Vec::new(),
        fewest: true,
        my_payments: Vec::new(),
        my_bundles: 0,
        pending: Vec::new(),
        history: Vec::new(),
        error: None,
    }
}

fn form(amount: &str) -> Form {
    Form {
        amount: amount.into(),
        ..Form::default()
    }
}

#[test]
fn only_whole_group_codes_are_taken() {
    assert!(is_group_code(" xcrgroup1_abc "));
    assert!(is_group_code("xcrgroupiou1_abc"));
    assert!(is_group_code("xcrgroupsig1_abc"));
    assert!(!is_group_code("xcrpart1_abc"));
    assert!(!is_group_code("address:abc"));
    let mut st = crate::together_tab::TogetherUi::default();
    assert!(!st.accept_code("address:abc"));
    assert_eq!(st.segment, 0);
    assert!(st.accept_code(" xcrgroupiou1_abc "));
    assert_eq!(st.segment, 1, "a group code opens Split costs");
}

#[test]
fn names_are_checked_before_anything_is_sent() {
    assert_eq!(
        name_problem("  ", 32, "Enter your name"),
        Some("Enter your name")
    );
    assert_eq!(
        name_problem(&"é".repeat(17), 32, "x"),
        Some("Shorten the name")
    );
    assert_eq!(name_problem(" Sam ", 32, "x"), None);
    assert_eq!(invited_to("xcrgroup1_nonsense"), None);
    let g = Group::create("Flat", Address::from_bytes([1; 32]), "A", 1, [2; 16]).unwrap();
    assert_eq!(invited_to(&format!(" {} ", g.to_invite())), Some(g.id));
    assert_eq!(invited_to(&format!("{} x", g.to_invite())), None);
}

#[test]
fn an_even_split_needs_someone_besides_the_payer() {
    let t = tab();
    assert_eq!(choose(&form(""), &t).unwrap_err(), "Enter an amount");
    let (a, s) = choose(&form("90"), &t).unwrap();
    assert_eq!(a, xcr("90"));
    assert!(matches!(s, SplitChoice::Even(ref w) if w.len() == 3));
    let mut f = form("90");
    f.left_out.insert(t.members[1].address);
    f.left_out.insert(t.members[2].address);
    assert_eq!(choose(&f, &t).unwrap_err(), "Pick someone besides you");
    assert_eq!(
        choose(&form("0.000000000002"), &t).unwrap_err(),
        "Too small to split"
    );
    let mut f = form("1");
    f.memo = "x".repeat(MAX_EXPENSE_MEMO_BYTES + 1);
    assert_eq!(choose(&f, &t).unwrap_err(), "Shorten what it's for");
}

#[test]
fn custom_shares_must_add_up_exactly() {
    let t = tab();
    let mut f = form("30");
    f.custom = true;
    f.shares.insert(t.members[0].address, "10".into());
    assert_eq!(
        choose(&f, &t).unwrap_err(),
        "Give someone besides you a share"
    );
    f.shares.insert(t.members[2].address, "15".into());
    assert!(choose(&f, &t).unwrap_err().contains("short"));
    f.shares.insert(t.members[2].address, "25".into());
    assert!(choose(&f, &t).unwrap_err().contains("over"));
    f.shares.insert(t.members[2].address, "lots".into());
    assert_eq!(choose(&f, &t).unwrap_err(), "Check Jon's share");
    f.shares.insert(t.members[2].address, "20".into());
    f.shares.insert(t.members[1].address, "0".into());
    let (_, s) = choose(&f, &t).unwrap();
    assert_eq!(
        s,
        SplitChoice::Exact(vec![
            (t.members[0].address, xcr("10")),
            (t.members[2].address, xcr("20")),
        ])
    );
}

#[test]
fn standings_read_as_sentences_and_respect_hidden_figures() {
    let mut snap = UiSnapshot::default();
    let five = 5 * (xcr_primitives::BITS_PER_CREDIT as i128);
    assert_eq!(my_standing(&snap, 0), "You're settled up");
    assert!(my_standing(&snap, -five).starts_with("You owe 5"));
    assert!(my_standing(&snap, five).starts_with("You're owed 5"));
    assert!(standing(&snap, -1).starts_with("owes "));
    snap.hide_figures = true;
    assert_eq!(my_standing(&snap, -five), "You owe •••• XCR");
}

/// A wallet in one group: it owes Maya 30 and Jon's dinner waits for its agreement.
fn sample() -> UiSnapshot {
    let mut t = tab();
    t.my_payments = vec![MyPayment {
        to: Address::from_bytes([2; 32]),
        name: "Maya".into(),
        amount: xcr("30"),
    }];
    t.my_bundles = 1;
    t.pending = vec![PendingRow {
        id: Hash32([9; 32]),
        summary: "Jon paid 60.00 XCR, split evenly between 3: dinner".into(),
        payer: "Jon".into(),
        amount: xcr("60"),
        my_share: Some(xcr("20")),
        waiting_for: vec!["Sam".into(), "Maya".into()],
        waits_for_me: true,
        mine: false,
        payment: None,
        on_chain: None,
    }];
    UiSnapshot {
        balance: xcr("100"),
        group_tabs: GroupTabsView {
            loaded: true,
            tabs: vec![t],
            ..GroupTabsView::default()
        },
        ..UiSnapshot::default()
    }
}

fn harness(snap: UiSnapshot, tx: mpsc::Sender<UserCommand>) -> Harness<'static> {
    let pal = xcr_ui::Palette::light();
    let mut st = SplitUi {
        // Already refreshed, so the test sees only what the user does.
        last_refresh: Some((Instant::now(), snap.active_mode)),
        ..SplitUi::default()
    };
    let mut h = Harness::builder()
        .with_size(egui::vec2(1200.0, 2000.0))
        .build(move |ctx| {
            if !crate::kit::fonts_ready(ctx) {
                return;
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    crate::shell::with_cx(&snap, &tx, |cx| render(ui, cx, &mut st));
                });
            });
            review::show(ctx, &pal, &tx);
        });
    crate::theme_qr::install_fonts(&h.ctx);
    h.run();
    h
}

#[test]
fn the_open_group_shows_where_everyone_stands() {
    let (tx, _rx) = mpsc::channel();
    let h = harness(sample(), tx);
    for label in [
        "Your groups",
        "Add what others sent",
        "New group",
        "You owe 30.00 XCR",
        "Waiting for someone to agree",
        "Waiting for you, Maya",
        "Add a cost you paid",
        "Settle up 30.00 XCR",
    ] {
        assert!(
            h.query_all_by_label_contains(label).next().is_some(),
            "nothing labelled {label:?}"
        );
    }
}

#[test]
fn agreeing_goes_through_the_review_and_sends_once() {
    let (tx, rx) = mpsc::channel();
    let mut h = harness(sample(), tx);
    h.get_by_label("Agree").click();
    h.run();
    assert!(rx.try_recv().is_err(), "signed before the review");
    assert!(
        h.query_all_by_label_contains("You agree you owe Jon 20.00 XCR")
            .next()
            .is_some()
    );
    let buttons: Vec<_> = h.query_all_by_label("Agree").collect();
    buttons.last().unwrap().click();
    h.run();
    assert!(matches!(
        rx.try_recv(),
        Ok(UserCommand::GroupTabs(GroupTabCommand::Agree { .. }))
    ));
    assert!(rx.try_recv().is_err());
}

#[test]
fn settling_up_names_the_payee_and_waits_for_the_review() {
    let (tx, rx) = mpsc::channel();
    let mut h = harness(sample(), tx);
    h.get_by_label("Settle up 30.00 XCR").click();
    h.run();
    assert!(rx.try_recv().is_err(), "paid before the review");
    assert!(
        h.query_all_by_label_contains("You pay Maya 30.00 XCR.")
            .next()
            .is_some()
    );
    h.get_by_label("Pay").click();
    h.run();
    assert!(matches!(
        rx.try_recv(),
        Ok(UserCommand::GroupTabs(GroupTabCommand::Settle { .. }))
    ));
}
