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

//! The scam shield, estate and Silent SOS cards: what they send, and when.

use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_sdk::silent_sos::{AlertState, SosReason};
use xcr_ui::Palette;

use crate::backend::estate::EstateCommand;
use crate::backend::sos::{AlertRow, SosCommand};
use crate::backend::{UiSnapshot, UserCommand};
use crate::{kit, review};

use super::estate_card::{EstateForm, estate_card};
use super::shield_card::urgent_banners;
use super::sos_card::{SosForm, sos_card};

/// Renders `card` with the review dialog over it, as the app does.
fn harness<S: 'static>(
    snap: UiSnapshot,
    mut form: S,
    tx: Sender<UserCommand>,
    card: impl Fn(&mut egui::Ui, &UiSnapshot, &xcr_ui::Theme, &mut S, &Sender<UserCommand>) + 'static,
) -> Harness<'static> {
    let pal = Palette::light();
    let mut h = Harness::builder()
        .with_size(egui::vec2(1100.0, 1600.0))
        .build(move |ctx| {
            if !kit::fonts_ready(ctx) {
                return;
            }
            let th = kit::theme(&pal);
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| card(ui, &snap, &th, &mut form, &tx));
            });
            review::show(ctx, &pal, &tx);
        });
    crate::theme_qr::install_fonts(&h.ctx);
    crate::theme_qr::apply_credits_theme(&h.ctx, false);
    h.run();
    h
}

fn sent(rx: &Receiver<UserCommand>) -> Vec<UserCommand> {
    rx.try_iter().collect()
}

#[test]
fn sos_settings_open_only_with_both_and_forget_what_was_typed() {
    let (tx, rx) = mpsc::channel();
    let mut h = harness(UiSnapshot::default(), SosForm::default(), tx, sos_card);
    // The button says what is missing and sends nothing.
    h.get_by_label("Enter your wallet password").click();
    h.run();
    assert!(sent(&rx).is_empty());

    let mut form = SosForm::default();
    form.password = String::from("correct horse battery");
    form.pin = String::from("258046");
    let (tx, rx) = mpsc::channel();
    let mut h = harness(UiSnapshot::default(), form, tx, sos_card);
    h.get_by_label("Open SOS settings").click();
    h.run();
    match sent(&rx).as_slice() {
        [UserCommand::Sos(SosCommand::Open { password, pin })] => {
            assert_eq!(password, "correct horse battery");
            assert_eq!(pin, "258046");
        }
        other => panic!("expected one Open, got {} commands", other.len()),
    }
    // What was typed is gone: the button asks for it again.
    assert!(h.query_by_label("Enter your wallet password").is_some());
}

#[test]
fn estate_cards_are_made_only_after_the_review() {
    let (tx, rx) = mpsc::channel();
    let mut h = harness(
        UiSnapshot::default(),
        EstateForm::default(),
        tx,
        estate_card,
    );
    h.get_by_label("Review").click();
    h.run();
    assert!(review::is_open(&h.ctx));
    assert!(sent(&rx).is_empty(), "nothing is made before the review");
    assert!(
        h.query_all_by_label_contains("can see your private payments")
            .next()
            .is_some(),
        "the review says what the holders together can see"
    );
    h.get_by_label("Make cards").click();
    h.run();
    assert!(matches!(
        sent(&rx).as_slice(),
        [UserCommand::Estate(EstateCommand::Make {
            threshold: 2,
            total: 3,
            ..
        })]
    ));
}

#[test]
fn an_sos_from_someone_guarded_is_shown_first_with_a_safe_name() {
    let mut snap = UiSnapshot::default();
    snap.sos.alerts = vec![AlertRow {
        name: String::from("Maya\u{202e}lapyap"),
        reason: SosReason::VaultWithdrawal,
        withdrawal_id: 4,
        sent_unix: 1_700_000_000,
        state: AlertState::Waiting,
        waiting: None,
    }];
    let (tx, _rx) = mpsc::channel();
    let h = harness(snap, (), tx, |ui, snap, th, _: &mut (), _| {
        urgent_banners(ui, snap, th);
    });
    assert!(h.query_all_by_label_contains("SOS: ").next().is_some());
    assert!(h.query_all_by_label_contains("Maya").next().is_some());
    assert!(
        h.query_all_by_label_contains("\u{202e}").next().is_none(),
        "the name's control characters are not shown"
    );

    // Nothing is shown without one.
    let (tx, _rx) = mpsc::channel();
    let h = harness(
        UiSnapshot::default(),
        (),
        tx,
        |ui, snap, th, _: &mut (), _| {
            urgent_banners(ui, snap, th);
        },
    );
    assert!(h.query_all_by_label_contains("SOS").next().is_none());
}

#[test]
fn with_a_duress_pin_on_the_card_offers_only_turn_off() {
    // The same in the real wallet and in a decoy with a PIN set in it: the snapshot says only
    // that a PIN is on, so neither can be told from the other here.
    let mut snap = UiSnapshot {
        initialized: true,
        encrypted_on_disk: true,
        ..UiSnapshot::default()
    };
    snap.safety.duress_on = true;
    let (tx, rx) = mpsc::channel();
    let h = harness(
        snap,
        super::view::SafetyUi::default(),
        tx,
        |ui, snap, th, st, tx| {
            super::duress_card::duress_card(ui, snap, &th.pal, st, tx);
        },
    );
    assert!(h.query_by_label("Duress PIN is on.").is_some());
    assert!(h.query_by_label("Turn off").is_some());
    assert!(
        h.query_all_by_label_contains("Turn on duress PIN")
            .next()
            .is_none()
    );
    assert!(
        h.query_all_by_label_contains("Duress PIN again")
            .next()
            .is_none()
    );
    assert!(sent(&rx).is_empty());
}
