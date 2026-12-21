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

//! Every feature within three taps of a tab (`docs/DESIGN.md` §7), tapped through the real
//! screens, and Home's "Things that need you" leading to where each thing is done.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use super::MobileApp;
use super::nav::{Route, Tab};
use super::needs_you::Act;
use super::{FamilySection, PaymentsScreen, SafeguardsSection, TogetherSection};
use crate::core::demo::demo_snapshot;
use crate::core::{Appearance, Controller, now_secs};
use crate::runner::Insets;

fn harness(setup: impl FnOnce(&mut MobileApp)) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(Appearance::Light)));
    setup(&mut app);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2400.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(2);
    h
}

/// Taps what is named `label`, or the list row titled `label` (a row's name goes on with its
/// subtitle and status after a comma).
fn tap(h: &mut Harness<'static, MobileApp>, label: &str) {
    let row = format!("{label}, ");
    h.get_by(move |n| n.label().is_some_and(|l| l == label || l.starts_with(&row)))
        .click();
    h.run_steps(2);
}

#[test]
fn every_safeguard_is_three_taps_from_you_and_back_returns_to_security() {
    for (_, rows) in super::safety::hub::GROUPS {
        for &(section, ..) in rows {
            // Tap 1: You. Tap 2: Security. Tap 3: the safeguard.
            let mut h = harness(|a| a.set_tab(Tab::You));
            tap(&mut h, "Security");
            assert_eq!(h.state().route(), Some(Route::Security));
            tap(&mut h, section.title());
            assert_eq!(h.state().route(), Some(Route::Safeguards), "{section:?}");
            assert_eq!(h.state().safety.section, section);
            let snap = h.state().ctrl.snapshot();
            h.state_mut().go_back(&snap);
            assert_eq!(h.state().route(), Some(Route::Security));
        }
    }
}

#[test]
fn every_way_to_pay_is_two_taps_from_pay() {
    for s in [
        PaymentsScreen::LocalCurrency,
        PaymentsScreen::PayButtons,
        PaymentsScreen::Presigned,
        PaymentsScreen::CoveredFees,
        PaymentsScreen::LimitedKeys,
        PaymentsScreen::CashLinks,
        PaymentsScreen::Metered,
        PaymentsScreen::Subscriptions,
    ] {
        let mut h = harness(|a| a.set_tab(Tab::Pay));
        tap(&mut h, s.title());
        assert_eq!(h.state().route(), Some(Route::Payments), "{s:?}");
        assert_eq!(h.state().payments.section, s);
    }
}

#[test]
fn the_outbox_is_three_taps_from_pay_and_back_returns_to_offline() {
    // Tap 1: Pay. Tap 2: Offline payments. Tap 3: Outbox.
    let mut h = harness(|a| a.set_tab(Tab::Pay));
    tap(&mut h, "Offline payments");
    assert_eq!(h.state().route(), Some(Route::Offline));
    tap(&mut h, "Outbox");
    assert_eq!(h.state().route(), Some(Route::Outbox));
    let snap = h.state().ctrl.snapshot();
    h.state_mut().go_back(&snap);
    assert_eq!(h.state().route(), Some(Route::Offline));
}

#[test]
fn lightning_invoices_are_two_taps_from_pay() {
    // Tap 1: Pay. Tap 2: Lightning invoices.
    let mut h = harness(|a| a.set_tab(Tab::Pay));
    tap(&mut h, "Lightning invoices");
    assert_eq!(h.state().route(), Some(Route::Lightning));
    assert_eq!(h.state().tab(), Tab::Pay);
}

#[test]
fn your_computer_is_three_taps_from_you_and_back_returns_to_settings() {
    // Tap 1: You. Tap 2: Settings. Tap 3: Your computer.
    let mut h = harness(|a| a.set_tab(Tab::You));
    tap(&mut h, "Settings");
    assert_eq!(h.state().route(), Some(Route::Settings));
    tap(&mut h, "Your computer");
    assert_eq!(h.state().route(), Some(Route::HomeNode));
    let snap = h.state().ctrl.snapshot();
    h.state_mut().go_back(&snap);
    assert_eq!(h.state().route(), Some(Route::Settings));
}

#[test]
fn together_has_four_segments_and_still_shows_polls() {
    let h = harness(|a| a.open_together(TogetherSection::Burn));
    let polls = h.state().ctrl.snapshot().together.polls_allowed;
    for label in ["Held", "Pledges", "Split"] {
        assert!(h.query_by_label(label).is_some(), "no {label}");
    }
    let last = if polls { "Burn, polls" } else { "Burn" };
    assert!(h.query_by_label(last).is_some(), "no {last}");
    assert!(h.query_by_label("Polls").is_none() || polls);
}

#[test]
fn things_that_need_you_lead_to_where_they_are_done() {
    let snap = demo_snapshot(Appearance::Light);
    let prompts = super::needs_you::prompts(&snap, now_secs());
    // "See all" (the first one on Home; Recent activity has its own) lists every prompt.
    let mut h = harness(|a| a.set_tab(Tab::Home));
    h.query_all_by_label("See all").next().unwrap().click();
    h.run_steps(2);
    assert_eq!(h.state().route(), Some(Route::NeedsYou));
    // The guardian's SOS opens "I look after", where the alert and the people guarded are.
    assert_eq!(
        prompts[0].act,
        Act::Open(super::Go::Family(FamilySection::LookAfter)),
        "{:?}",
        prompts[0]
    );
    let mut h = harness(|a| a.set_tab(Tab::Home));
    assert!(
        h.query_all_by_label_contains(&prompts[0].title)
            .next()
            .is_some(),
        "no SOS on Home"
    );
    tap(&mut h, "See what to do");
    assert_eq!(h.state().route(), Some(Route::Family));
    assert_eq!(h.state().family.section, FamilySection::LookAfter);
    // A co-pilot's request opens the shield, one tap back from Security.
    let ask = prompts
        .iter()
        .find(|p| p.title.contains("asks you to cancel"))
        .unwrap();
    assert_eq!(
        ask.act,
        Act::Open(super::Go::Safeguards(SafeguardsSection::Shield))
    );
}

#[test]
fn progress_bars_say_in_words_what_they_show() {
    for setup in [
        (|a: &mut MobileApp| a.open(Route::Security)) as fn(&mut MobileApp),
        |a| a.open_together(TogetherSection::Pledges),
    ] {
        let h = harness(setup);
        let bars: Vec<_> = h
            .query_all_by_role(egui::accesskit::Role::ProgressIndicator)
            .collect();
        assert!(!bars.is_empty(), "no progress bar");
        for b in bars {
            let name = b.label().unwrap_or_default();
            assert!(
                name.chars().any(char::is_alphabetic),
                "unnamed bar: {name:?}"
            );
        }
    }
}

#[test]
fn the_metal_plate_is_three_taps_from_you_and_back_returns_to_security() {
    // Tap 1: You. Tap 2: Security. Tap 3: Metal plate backup, next to the recovery phrase.
    let mut h = harness(|a| a.set_tab(Tab::You));
    tap(&mut h, "Security");
    tap(&mut h, "Metal plate backup");
    assert_eq!(h.state().route(), Some(Route::Plate));
    assert!(h.query_by_label("Show my plate").is_some());
    let snap = h.state().ctrl.snapshot();
    h.state_mut().go_back(&snap);
    assert_eq!(h.state().route(), Some(Route::Security));
}

#[test]
fn the_backup_screen_offers_the_plate_instead() {
    let mut h = harness(|a| a.open(Route::Backup));
    tap(&mut h, "Use a metal plate instead");
    assert_eq!(h.state().route(), Some(Route::Plate));
}

#[test]
fn the_tax_report_is_three_taps_from_you_and_two_from_activity() {
    // Tap 1: You. Tap 2: Advanced. Tap 3: Tax report.
    let mut h = harness(|a| a.set_tab(Tab::You));
    tap(&mut h, "Advanced");
    tap(&mut h, "Tax report");
    assert_eq!(h.state().route(), Some(Route::TaxReport));
    // From all activity, one tap.
    let mut h = harness(|a| a.open(Route::Activity));
    tap(&mut h, "Tax report");
    assert_eq!(h.state().route(), Some(Route::TaxReport));
    let snap = h.state().ctrl.snapshot();
    h.state_mut().go_back(&snap);
    assert_eq!(h.state().route(), Some(Route::Activity));
}

#[test]
fn the_tax_report_says_it_is_not_advice_and_what_still_needs_a_price() {
    let mut h = harness(|a| a.open_tax_report());
    let says = |h: &Harness<'static, MobileApp>, text: &str| {
        h.query_all_by_label_contains(text).next().is_some()
    };
    assert!(says(&h, "not tax advice"));
    assert!(says(&h, "Tax rules differ by country"));
    assert!(says(&h, "First in, first out"));
    assert!(says(&h, "Average cost"));
    // The demo has one payment this year and one from last year without a price.
    assert!(says(&h, "Needs a price (2)"));
    assert!(says(&h, "2 payments still need a price"));
    assert!(says(&h, "entered by you"));
    assert!(says(&h, "Copy as spreadsheet (CSV)"));
    // Opening a payment without a price asks for one, and the button says what is missing.
    h.query_all_by(|n| {
        n.label()
            .is_some_and(|l| l.starts_with("Received, ") && l.contains("No price yet"))
    })
    .next()
    .expect("a payment without a price")
    .click();
    h.run_steps(2);
    assert!(says(&h, "Price per XCR in USD"));
    assert!(says(&h, "Enter a price"));
    // Copying works without the wallet: the spreadsheet is built from the report on screen.
    tap(&mut h, "Copy as spreadsheet (CSV)");
    assert!(says(&h, "keep it somewhere private"));
}

#[test]
fn wave5_mainnet_features_are_within_three_taps() {
    // Private balance: 1 tap from Home, 2 taps from Pay.
    let mut h = harness(|a| a.set_tab(Tab::Home));
    tap(&mut h, "Private balance");
    assert_eq!(h.state().route(), Some(Route::PrivatePool));

    let mut h = harness(|a| a.set_tab(Tab::Pay));
    tap(&mut h, "Private balance");
    assert_eq!(h.state().route(), Some(Route::PrivatePool));

    // Account keys, Shared accounts, Watch-only & offline signing: 3 taps from You, Back -> Security.
    for (label, route) in [
        ("Account keys", Route::KeyUpgrade),
        ("Shared accounts", Route::Multisig),
        ("Watch-only & offline signing", Route::ColdSign),
    ] {
        let mut h = harness(|a| a.set_tab(Tab::You));
        tap(&mut h, "Security");
        assert_eq!(h.state().route(), Some(Route::Security));
        tap(&mut h, label);
        assert_eq!(h.state().route(), Some(route), "{label}");
        let snap = h.state().ctrl.snapshot();
        h.state_mut().go_back(&snap);
        assert_eq!(
            h.state().route(),
            Some(Route::Security),
            "Back from {label}"
        );
    }
}
