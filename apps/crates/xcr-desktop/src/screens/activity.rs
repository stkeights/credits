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

//! Activity: persistent searchable history from the wallet's encrypted `AccountBook`, live
//! session updates, warranties held, and the year's tax report (`screens/tax.rs`).

use eframe::egui;
use xcr_sdk::ActivityEntry;
use xcr_ui::{ActivityKind, ActivityRow, EmptyState, Icon, TextField, space};

use crate::backend::{UserCommand, format_utc_moment};
use crate::kit;
use crate::nav::{ACTIVITY_SEGMENTS, Screen};
use crate::shell::Cx;

use super::event_line;
use super::tax::TaxUi;

/// What Activity remembers between frames.
#[derive(Default)]
pub struct ActivityUi {
    pub segment: usize,
    pub search: String,
    /// 0 = All, 1 = Money in, 2 = Money out, 3 = Session feed.
    pub filter: usize,
    pub tax: TaxUi,
    /// The warranty cards this wallet holds (`warranty_tab`).
    pub warranty: crate::warranty_tab::HeldUi,
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ActivityUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Activity", Screen::Activity.blurb(), |_| {});
    if kit::segments(ui, &th, &mut st.segment, &ACTIVITY_SEGMENTS).changed() && st.segment == 1 {
        st.tax.reopen();
    }
    ui.add_space(space::SM);
    if st.segment == 1 {
        super::tax::show(ui, cx, &mut st.tax);
        return;
    }
    kit::split_ratio(
        ui,
        0.64,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, st)| history_card(ui, cx, st),
        |ui, (cx, _)| tax_card(ui, cx),
    );
    crate::warranty_tab::render_held(ui, cx, &mut st.warranty);
}

fn entry_direction(kind: &str) -> (ActivityKind, &'static str, i8) {
    let k = kind.to_ascii_lowercase();
    if k.contains("sent") || k.contains("voucher_out") || k.contains("fee") {
        (ActivityKind::Sent, "Payment out", -1)
    } else if k.contains("shield") && !k.contains("unshield") {
        (ActivityKind::Held, "Shielded deposit", 0)
    } else if k.contains("unshield") {
        (ActivityKind::Received, "Unshielded", 1)
    } else if k.contains("vault") {
        (ActivityKind::Held, "Safety Vault", 0)
    } else if k.contains("swap") {
        (ActivityKind::Swapped, "Trade", 0)
    } else if k.contains("received") || k.contains("voucher_in") || k.contains("earned") {
        (ActivityKind::Received, "Payment in", 1)
    } else {
        (ActivityKind::Other(Icon::Info), "Activity", 0)
    }
}

fn entry_matches(entry: &ActivityEntry, query: &str, filter: usize) -> bool {
    let (_, _, dir) = entry_direction(&entry.kind);
    let kind_ok = match filter {
        1 => dir > 0,
        2 => dir < 0,
        _ => true,
    };
    if !kind_ok {
        return false;
    }
    let q = query.trim();
    if q.is_empty() {
        return true;
    }
    let date = format_utc_moment(entry.timestamp_unix);
    let hay = format!(
        "{} {} {} {} {}",
        entry.kind,
        entry.reference,
        entry.memo,
        entry.amount.format_display(),
        date
    );
    crate::nav::matches(q, &hay)
}

fn history_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ActivityUi) {
    let th = cx.th;
    let snap = cx.snap;
    let (_, refresh) = kit::card_with_action(ui, &th, "History", "Refresh", |ui| {
        TextField::new("Search history", &mut st.search)
            .hint("Filter by memo, reference, type, amount, or date")
            .show(ui, &th);
        ui.add_space(space::XS);
        kit::segments(
            ui,
            &th,
            &mut st.filter,
            &["All", "Money in", "Money out", "This session"],
        );
        ui.add_space(space::SM);

        let show_session_only = st.filter == 3 || snap.activity_history.is_empty();
        if !show_session_only {
            let matching: Vec<&ActivityEntry> = snap
                .activity_history
                .iter()
                .filter(|e| entry_matches(e, &st.search, st.filter))
                .collect();
            if matching.is_empty() {
                EmptyState::new(
                    Icon::Activity,
                    "No matching history",
                    "Try clearing your search or choosing another filter.",
                )
                .show(ui, &th);
            } else {
                for entry in matching.iter().take(200) {
                    let (kind, what, dir) = entry_direction(&entry.kind);
                    let raw_amt = if snap.hide_figures {
                        String::from("•••• XCR")
                    } else {
                        entry.amount.format_display()
                    };
                    let signed = match dir {
                        d if d > 0 => format!("+{raw_amt}"),
                        d if d < 0 => format!("\u{2212}{raw_amt}"),
                        _ => raw_amt,
                    };
                    let mut desc = if !entry.memo.trim().is_empty() {
                        kit::clean(&entry.memo)
                    } else if !entry.reference.trim().is_empty() {
                        kit::clean(&entry.reference)
                    } else {
                        what.to_owned()
                    };
                    if desc.is_empty() {
                        desc = what.to_owned();
                    }
                    let date = format_utc_moment(entry.timestamp_unix);
                    let sub = format!("{what} \u{00b7} {date}");
                    ActivityRow::new(kind, &desc, &sub, &signed).show(ui, &th);
                }
                ui.add_space(space::XS);
                kit::note(
                    ui,
                    &th,
                    &format!(
                        "Showing {} of {} saved entries from your encrypted history.",
                        matching.len().min(200),
                        snap.activity_history.len()
                    ),
                );
            }
            return;
        }

        // Session feed (either selected explicitly, or before the persistent book has entries).
        let q = st.search.trim();
        let filtered_events: Vec<&String> = snap
            .recent_events
            .iter()
            .filter(|ev| q.is_empty() || crate::nav::matches(q, ev))
            .collect();
        if filtered_events.is_empty() {
            EmptyState::new(
                Icon::Activity,
                "No activity yet",
                "Payments, trades and your 60-second earnings show up here as they happen.",
            )
            .show(ui, &th);
            return;
        }
        xcr_ui::day_header(ui, &th, "This session");
        for ev in filtered_events {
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
            "Persistent payments are stored in your encrypted history book on this computer.",
        );
    });
    if refresh {
        cx.send(UserCommand::RefreshActivityHistory);
    }
}

/// The way to the tax report beside the history card.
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
