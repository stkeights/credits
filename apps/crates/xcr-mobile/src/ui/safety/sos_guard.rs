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

//! Silent SOS, the guardian's side under Family and recovery, I look after: the alerts, first
//! and prominent, with what to do; the people this wallet guards; and adding one from the pack
//! they sent.

use egui::{RichText, Ui};
use xcr_sdk::silent_sos::SOS_PACK_PREFIX;

use super::sos::cmd;
use super::{PasteField, State};
use crate::core::controller::safety::sos::{SosCommand, alert_text};
use crate::core::{Controller, Snapshot};
use crate::ui::theme::{CAPTION, Palette};
use crate::ui::widgets::{self, Tone};

/// Alerts that need the guardian, at the very top of the screen. Shows nothing without any.
pub(super) fn alerts(ui: &mut Ui, pal: &Palette, snap: &Snapshot) {
    let v = &snap.sos;
    // Danger tone and the first place on screen: this is the one thing here that can't wait
    // (DESIGN.md §1.8, warnings rare and specific so they are read).
    for a in v.urgent() {
        let (head, what, _) = alert_text(a, |x| snap.show(x));
        widgets::callout(ui, pal, Tone::Danger, &format!("SOS: {head}. {what}"));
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
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let v = &snap.sos;
    widgets::group_header(ui, pal, "People you guard");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if v.wards.is_empty() {
            widgets::note(
                ui,
                pal,
                "When someone makes you their SOS guardian, they send you a pack. Add it here. If their wallet is ever forced to give up money, your app is told and cancels a forced vault withdrawal.",
            );
        }
        for (i, w) in v.wards.iter().enumerate() {
            ui.push_id(("sos_ward", i), |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&w.name).strong().color(pal.text));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if widgets::pill(ui, pal, "Remove").clicked() {
                            ctrl.send(cmd(SosCommand::RemoveWard(w.name.clone())));
                        }
                    });
                });
                ui.label(
                    RichText::new(format!(
                        "You can cancel their vault withdrawals {} to {}",
                        w.first, w.last
                    ))
                    .size(CAPTION)
                    .color(pal.text_muted),
                );
                widgets::row_divider(ui, pal, 0.0);
            });
        }
        let past: Vec<_> = v
            .alerts
            .iter()
            .filter(|a| !v.urgent().any(|u| u == *a))
            .take(5)
            .collect();
        for a in past {
            let (head, what, _) = alert_text(a, |x| snap.show(x));
            widgets::note(ui, pal, &format!("{head}. {what}"));
        }
        if !v.wards.is_empty() {
            widgets::label(ui, pal, "When an SOS comes, cancel");
            ui.horizontal_wrapped(|ui| {
                for secs in [0u64, 1_800, 7_200] {
                    if widgets::chip(ui, pal, delay_label(secs), v.delay_secs == secs).clicked()
                        && v.delay_secs != secs
                    {
                        ctrl.send(cmd(SosCommand::SetDelay(secs)));
                    }
                }
            });
            widgets::note(
                ui,
                pal,
                "Waiting a little means whoever is with them doesn't see the withdrawal vanish at once. It is cancelled sooner if less than an hour is left.",
            );
        }
        let f = &mut st.sos;
        let paste = widgets::field_with_action(
            ui,
            pal,
            "Their pack",
            &mut f.pack,
            "Starts with xcrsos1_",
            Some("Paste"),
        )
        .1;
        if paste {
            st.paste = Some(PasteField::SosPack);
        }
        let f = &mut st.sos;
        widgets::field(
            ui,
            pal,
            "Their name (optional)",
            &mut f.ward_name,
            "The pack's own name if empty",
        );
        let code = f.pack.trim();
        let (label, can) = if code.is_empty() {
            ("Paste their pack", false)
        } else if !code.starts_with(SOS_PACK_PREFIX) {
            ("That isn't an SOS pack", false)
        } else if snap.busy.is_some() {
            ("Please wait…", false)
        } else {
            ("Guard them", true)
        };
        if widgets::primary(ui, pal, label, can).clicked() {
            ctrl.send(cmd(SosCommand::AddWard {
                code: std::mem::take(&mut f.pack),
                name: std::mem::take(&mut f.ward_name),
            }));
        }
    });
}
