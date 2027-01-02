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

//! Silent SOS, the guardian's side under People I look after: the alerts, first and prominent,
//! with what to do; the people this wallet guards; and adding one from the pack they sent.
//!
//! Says what Credits Mobile's does (`xcr-mobile`, `ui/safety/sos_guard.rs`).

use std::sync::mpsc::Sender;

use eframe::egui;
use xcr_sdk::silent_sos::SOS_PACK_PREFIX;
use xcr_ui::{Banner, Button, TextField, Theme};

use crate::backend::sos::{AlertRow, SosCommand, alert_text};
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::untrusted::shown_or;

use super::shield_card::{act, chip};
use super::sos_card::SosForm;

fn send(tx: &Sender<UserCommand>, c: SosCommand) {
    let _ = tx.send(UserCommand::Sos(c));
}

/// An alert with the sender's name made safe to show: it comes from a pack someone sent.
fn safe(a: &AlertRow) -> AlertRow {
    AlertRow {
        name: shown_or(&a.name, 40, "Someone you guard"),
        ..a.clone()
    }
}

/// Alerts that need the guardian, in the danger tone and the first place they are shown. Shows
/// nothing without any.
pub fn alerts(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme) {
    for a in snap.sos.urgent() {
        let (head, what, _) = alert_text(&safe(a), |x| snap.display_amount(x));
        let _ = Banner::danger(&format!("SOS: {head}"))
            .message(&what)
            .show(ui, th);
        ui.add_space(xcr_ui::space::XS);
    }
}

fn delay_label(secs: u64) -> &'static str {
    match secs {
        0 => "At once",
        1_800 => "After 30 min",
        _ => "After 2 h",
    }
}

/// The people this wallet guards, earlier alerts, and adding someone.
pub(super) fn wards(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut SosForm,
    tx: &Sender<UserCommand>,
) {
    let v = &snap.sos;
    kit::card(ui, th, "People you guard", |ui| {
        if v.wards.is_empty() {
            kit::note(
                ui,
                th,
                "When someone makes you their SOS guardian, they send you a pack. Add it here. If their wallet is ever forced to give up money, your app is told and cancels a forced vault withdrawal.",
            );
        }
        for (i, w) in v.wards.iter().enumerate() {
            ui.push_id(("sos_ward", i), |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        xcr_ui::TextRole::Body
                            .text(shown_or(&w.name, 40, "Someone"))
                            .color(th.pal.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if Button::tertiary("Remove").compact().show(ui, th).clicked() {
                            send(tx, SosCommand::RemoveWard(w.name.clone()));
                        }
                    });
                });
                kit::note(
                    ui,
                    th,
                    &format!(
                        "You can cancel their vault withdrawals {} to {}",
                        w.first, w.last
                    ),
                );
            });
        }
        let urgent: Vec<&AlertRow> = v.urgent().collect();
        for a in v.alerts.iter().filter(|a| !urgent.contains(a)).take(5) {
            let (head, what, _) = alert_text(&safe(a), |x| snap.display_amount(x));
            kit::note(ui, th, &format!("{head}. {what}"));
        }
        if !v.wards.is_empty() {
            ui.label(
                xcr_ui::TextRole::Subhead
                    .text("When an SOS comes, cancel")
                    .color(th.pal.text_muted),
            );
            ui.horizontal_wrapped(|ui| {
                for secs in [0u64, 1_800, 7_200] {
                    if chip(ui, delay_label(secs), v.delay_secs == secs) && v.delay_secs != secs {
                        send(tx, SosCommand::SetDelay(secs));
                    }
                }
            });
            kit::note(
                ui,
                th,
                "Waiting a little means whoever is with them doesn't see the withdrawal vanish at once. It is cancelled sooner if less than an hour is left.",
            );
        }
        TextField::new("Their pack", &mut f.pack)
            .hint("Starts with xcrsos1_")
            .mono()
            .show(ui, th);
        TextField::new("Their name (optional)", &mut f.ward_name)
            .hint("The pack's own name if empty")
            .show(ui, th);
        let code = f.pack.trim();
        let blocked = if code.is_empty() {
            Some("Paste their pack")
        } else if !code.starts_with(SOS_PACK_PREFIX) {
            Some("That isn't an SOS pack")
        } else {
            None
        };
        if act(ui, th, Button::primary("Guard them"), blocked) {
            send(
                tx,
                SosCommand::AddWard {
                    code: std::mem::take(&mut f.pack),
                    name: std::mem::take(&mut f.ward_name),
                },
            );
        }
    });
}
