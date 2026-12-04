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

//! Activity: everything this session saw come in and go out, and the tax report of the full
//! encrypted history (`screens/tax.rs`).

use eframe::egui;
use xcr_ui::{ActivityRow, EmptyState, Icon, space};

use crate::kit;
use crate::nav::{ACTIVITY_SEGMENTS, Screen};
use crate::shell::Cx;

use super::event_line;
use super::tax::TaxUi;

/// What Activity remembers between frames.
#[derive(Default)]
pub struct ActivityUi {
    pub segment: usize,
    pub tax: TaxUi,
    /// The warranty cards this wallet holds (`warranty_tab`).
    pub warranty: crate::warranty_tab::HeldUi,
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ActivityUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Activity", Screen::Activity.blurb(), |_| {});
    if kit::segments(ui, &th, &mut st.segment, &ACTIVITY_SEGMENTS).changed() && st.segment == 1 {
        // New payments may have come in since the report was last worked out.
        st.tax.reopen();
    }
    ui.add_space(space::SM);
    if st.segment == 1 {
        super::tax::show(ui, cx, &mut st.tax);
        return;
    }
    kit::split_ratio(
        ui,
        0.62,
        cx,
        |ui, cx| feed(ui, cx),
        |ui, cx| tax_card(ui, cx),
    );
    crate::warranty_tab::render_held(ui, cx, &mut st.warranty);
}

fn feed(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "This session", |ui| {
        if snap.recent_events.is_empty() {
            EmptyState::new(
                Icon::Activity,
                "No activity yet",
                "Payments, trades and your 60-second earnings show up here as they happen.",
            )
            .show(ui, &th);
            return;
        }
        for ev in &snap.recent_events {
            let e = event_line(ev, snap.hide_figures);
            let mut row = ActivityRow::new(e.kind, &e.words, e.what, &e.amount);
            if let Some(c) = e.chip {
                row = row.status(c);
            }
            row.show(ui, &th);
        }
        ui.add_space(space::XS);
        kit::note(
            ui,
            &th,
            "Shows the latest 25 events since Credits opened. Your full history is in the tax report.",
        );
    });
}

/// The way to the tax report beside the feed.
fn tax_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    kit::card(ui, &th, "Tax report", |ui| {
        kit::para(
            ui,
            &th,
            "A year's payments in and out with their prices, and the gain or loss on what left, \
             worked out on this computer from your encrypted history. Nothing is sent anywhere.",
        );
        ui.add_space(space::SM);
        if kit::secondary(ui, &th, Icon::Report, "Open the tax report").clicked() {
            cx.go = Some(crate::nav::Target::segment(Screen::Activity, 1));
        }
    });
}
