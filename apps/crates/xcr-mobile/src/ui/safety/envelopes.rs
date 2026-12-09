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

//! Envelopes: budget categories for what you send.

use egui::{RichText, Ui};
use xcr_sdk::{LimitStatus, parse_decimal_xcr, utc_date_string};
use xcr_wallet::wallet_safety::{SafetyAction, envelope_rows, unassigned_spends};

use super::{State, act, mainnet};
use crate::core::{Controller, Snapshot};
use crate::ui::theme::Palette;
use crate::ui::widgets;

pub(super) fn envelopes(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let main = mainnet(snap);
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Envelopes");
        widgets::note(
            ui,
            pal,
            "Budget categories for what you send. Pick one on the Send screen. Kept on this \
             phone, encrypted with your wallet.",
        );
        for (name, spent, limit, status) in envelope_rows(&snap.safety, main) {
            let text = match limit {
                Some(l) => format!("{} of {} this month", snap.show(spent), snap.show(l)),
                None => format!("{} this month", snap.show(spent)),
            };
            widgets::kv(ui, pal, &name, RichText::new(&text).color(pal.text));
            if let Some(l) = limit {
                let frac = (spent.bits() as f32 / l.bits().max(1) as f32).min(1.0);
                let color = match status {
                    LimitStatus::Over { .. } | LimitStatus::Reached => pal.danger,
                    LimitStatus::Near { .. } => pal.warning,
                    _ => pal.progress_green,
                };
                widgets::meter(ui, frac, color, &format!("{name}: {text}"));
                if let Some(w) = status.warning(&name, limit) {
                    widgets::error(ui, pal, &w);
                }
            }
            if widgets::pill(ui, pal, "Remove").clicked() {
                act(ctrl, SafetyAction::RemoveEnvelope(name.clone()));
            }
        }
        widgets::field(ui, pal, "New envelope", &mut st.env_name, "Food");
        widgets::field(
            ui,
            pal,
            "Monthly limit in XCR (optional)",
            &mut st.env_limit,
            "200",
        );
        let limit = parse_decimal_xcr(st.env_limit.trim());
        let ok =
            !st.env_name.trim().is_empty() && (st.env_limit.trim().is_empty() || limit.is_some());
        let label = if st.env_name.trim().is_empty() {
            "Name the envelope"
        } else if !ok {
            "Enter a limit like 200"
        } else {
            "Add envelope"
        };
        if widgets::primary(ui, pal, label, ok).clicked() {
            act(
                ctrl,
                SafetyAction::AddEnvelope {
                    name: std::mem::take(&mut st.env_name),
                    limit,
                },
            );
            st.env_limit.clear();
        }
    });
    let open = unassigned_spends(&snap.safety, main);
    if open.is_empty() || snap.safety.notebook.envelopes.is_empty() {
        return;
    }
    widgets::group_header(ui, pal, "This month's sends without an envelope");
    let names: Vec<String> = snap
        .safety
        .notebook
        .envelopes
        .iter()
        .map(|e| e.name.clone())
        .collect();
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        for (index, s) in open.into_iter().take(15) {
            widgets::kv(
                ui,
                pal,
                &format!("{} · {}", utc_date_string(s.at_unix), s.to),
                RichText::new(snap.show(s.amount)).color(pal.text),
            );
            if let Some(i) =
                widgets::chip_picker(ui, pal, &format!("assign{index}"), "Put in…", &names)
            {
                act(
                    ctrl,
                    SafetyAction::AssignSpend {
                        index,
                        envelope: Some(names[i].clone()),
                    },
                );
            }
        }
    });
}
