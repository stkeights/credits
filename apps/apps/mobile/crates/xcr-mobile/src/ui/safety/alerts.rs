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

//! Alerts: which ones are on, and the recent ones.

use egui::{RichText, Ui};
use xcr_wallet::wallet_safety::SafetyAction;

use super::act;
use crate::core::{Controller, Snapshot};
use crate::ui::theme::{BODY, Palette};
use crate::ui::widgets;

pub(super) fn alerts(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let v = &snap.safety;
    if v.unseen > 0 {
        act(ctrl, SafetyAction::MarkAlertsSeen);
    }
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Alerts");
        widgets::note(
            ui,
            pal,
            "Money in and out of this wallet while the app is open, and envelopes nearing their limits.",
        );
        let mut a = v.notebook.alerts;
        for (label, on) in [
            ("Money in", &mut a.incoming),
            ("Money out", &mut a.outgoing),
            ("Envelope limits", &mut a.limits),
        ] {
            widgets::switch_row(ui, pal, label, "", on);
        }
        if a != v.notebook.alerts {
            act(ctrl, SafetyAction::SetAlerts(a));
        }
    });
    if v.alerts.is_empty() {
        widgets::empty_state(
            ui,
            pal,
            xcr_ui::Icon::Notifications,
            "No alerts yet",
            "They appear here as money moves.",
        );
        return;
    }
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        for line in v.alerts.iter().take(20) {
            ui.add(egui::Label::new(RichText::new(line).size(BODY).color(pal.text)).wrap());
        }
    });
    if widgets::secondary(ui, pal, "Clear alerts").clicked() {
        act(ctrl, SafetyAction::ClearAlerts);
    }
}
