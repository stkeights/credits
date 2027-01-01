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

//! The report's payments: the ones that still need a price first, each opening in place to
//! add or correct its price. Each row is one payment with its own key, so a later step that
//! shares chosen payments with someone (for example a tax agent) can add a way to pick rows
//! here without changing how the report is worked out.

use egui::Ui;
use xcr_ui::{Card, Icon, StatusChip, Tone as KitTone};

use super::{Filter, State, fiat, plural};
use crate::core::controller::tax::{Flow, PriceSource, Report, Row, TaxCommand, report};
use crate::core::{Command, Controller, Snapshot, untrusted};
use crate::ui::theme::Palette;
use crate::ui::widgets::{self, Leading};

/// Rows drawn before "Show more": enough for most years without a long first draw.
const PAGE: usize = 30;

pub(super) fn list(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    rep: &Report,
) {
    let theme = widgets::th(ui, pal);
    let missing = rep.missing_count();
    // Open on what needs doing, until the person picks; with nothing missing, show all.
    if !st.filter_picked {
        st.filter = if missing > 0 {
            Filter::Missing
        } else {
            Filter::All
        };
    }
    let _ = Card::new().title("Payments").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        if rep.rows.is_empty() && rep.earlier.is_empty() {
            widgets::note(
                ui,
                pal,
                "Payments show here once this wallet has sent or received XCR in this year.",
            );
            return;
        }
        let need = format!("Needs a price ({missing})");
        let all = format!("All ({})", rep.rows.len());
        if widgets::segmented(
            ui,
            pal,
            &mut st.filter,
            &[
                (Filter::Missing, need.as_str()),
                (Filter::All, all.as_str()),
            ],
        ) {
            st.filter_picked = true;
            st.shown = 0;
            st.editing = None;
        }
        let shown = if st.shown == 0 { PAGE } else { st.shown };
        let mut drawn = 0usize;
        let mut more = false;
        let groups: [(&[Row], Option<String>); 2] = [
            (
                &rep.earlier,
                Some(format!(
                    "From before {}: XCR still held when the year began, so its cost counts now",
                    rep.year
                )),
            ),
            (&rep.rows, None),
        ];
        for (rows, heading) in groups {
            let mut first = true;
            for r in rows.iter().rev() {
                let wanted = match st.filter {
                    Filter::Missing => r.flow.needs_price() && r.price.is_none(),
                    Filter::All => heading.is_none(),
                };
                if !wanted {
                    continue;
                }
                if drawn == shown {
                    more = true;
                    break;
                }
                if first {
                    if let Some(h) = &heading {
                        widgets::label(ui, pal, h);
                    }
                    first = false;
                }
                drawn += 1;
                row(ui, pal, snap, ctrl, st, rep, r);
            }
        }
        if drawn == 0 {
            // A calm completion state: the careful part is done.
            widgets::ok_line(ui, pal, "Every payment has a price.");
        }
        if more && widgets::secondary(ui, pal, "Show more").clicked() {
            st.shown = shown + PAGE;
        }
    });
}

/// "2.50 USD per XCR, from the network" and the like.
fn price_line(r: &Row, currency: &str) -> String {
    match &r.price {
        Some(p) => {
            let whose = if p.entered() {
                "entered by you"
            } else {
                "from the network"
            };
            format!(
                "{} {currency} per XCR, {whose}",
                report::price_text(p.micros)
            )
        }
        None if r.flow.needs_price() => String::from("No price yet"),
        None => String::from("No price needed: the cost moves with it"),
    }
}

fn row(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    rep: &Report,
    r: &Row,
) {
    let theme = widgets::th(ui, pal);
    let date = xcr_sdk::utc_date_string(r.timestamp_unix);
    let sub = format!("{date} · {}", price_line(r, &rep.currency));
    let sign = match r.flow {
        Flow::In | Flow::OwnIn => "+",
        _ => "-",
    };
    let amount = format!("{sign}{}", snap.show(r.amount));
    let open = st.editing.as_deref() == Some(r.key.as_str());
    // Status in a word and an icon, never colour alone.
    let chip = match &r.price {
        Some(p) if p.entered() => StatusChip::new(KitTone::Info, Icon::Edit, "Yours"),
        Some(_) => StatusChip::new(KitTone::Success, Icon::Check, "Priced"),
        None if r.flow.needs_price() => {
            StatusChip::new(KitTone::Warning, Icon::Alert, "Needs a price")
        }
        None => StatusChip::new(KitTone::Neutral, Icon::Swap, "Own move"),
    };
    let tapped = ui
        .push_id(("tax-row", &r.key), |ui| {
            widgets::status_row(
                ui,
                pal,
                Leading::Icon(
                    match r.flow {
                        Flow::In | Flow::OwnIn => Icon::Receive,
                        Flow::Fee => Icon::Receipt,
                        _ => Icon::Send,
                    },
                    KitTone::Neutral,
                ),
                r.flow.label(),
                &sub,
                &amount,
                chip,
            )
        })
        .inner
        .clicked();
    if tapped {
        if open {
            st.editing = None;
        } else {
            st.editing = Some(r.key.clone());
            st.price_text = r
                .price
                .as_ref()
                .map(|p| report::price_text(p.micros))
                .unwrap_or_default();
            st.price_error = None;
        }
    }
    if open {
        editor(ui, pal, snap, ctrl, st, rep, r, &theme);
    }
}

/// The open row: what is known about the payment, and its price to add, correct or remove.
#[allow(clippy::too_many_arguments)]
fn editor(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    rep: &Report,
    r: &Row,
    theme: &xcr_ui::Theme,
) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        let cur = rep.currency.as_str();
        widgets::kv(
            ui,
            pal,
            "When",
            xcr_sdk::format_utc_minute(r.timestamp_unix),
        );
        // Written by this wallet, or by someone who paid it: one plain line either way.
        let reference = untrusted::shown(&r.reference, 40);
        if !reference.is_empty() {
            widgets::kv(ui, pal, "Reference", reference);
        }
        let memo = untrusted::shown(&r.memo, 60);
        if !memo.is_empty() {
            widgets::kv(ui, pal, "Note", memo);
        }
        if let Some(v) = r.value {
            widgets::kv(ui, pal, "Worth", fiat(snap, v, cur));
        }
        if let Some(g) = r.gain {
            let label = if g < 0 { "Loss" } else { "Gain" };
            widgets::kv(ui, pal, label, fiat(snap, g.abs(), cur));
        } else if r.flow.disposes() && !r.cost_unknown.is_zero() {
            widgets::note(
                ui,
                pal,
                &format!(
                    "{} of it has no known cost, so its gain isn't worked out.",
                    snap.show(r.cost_unknown)
                ),
            );
        }
        match &r.price {
            Some(p) => match p.source {
                PriceSource::Recorded {
                    reporters,
                    updated_unix,
                } => widgets::note(
                    ui,
                    pal,
                    &format!(
                        "The network's reference price when this app wrote the payment down: the \
                         middle of what {reporters} independent reporter{} said, updated {}.",
                        plural(reporters as usize),
                        xcr_sdk::format_utc_minute(updated_unix)
                    ),
                ),
                PriceSource::Entered => widgets::note(
                    ui,
                    pal,
                    "You entered this price. It's marked as yours in the spreadsheet.",
                ),
            },
            None if r.flow == Flow::OwnOut => {
                widgets::note(
                    ui,
                    pal,
                    "Moving XCR to your own wallet isn't a sale. What it cost goes with it.",
                );
                return;
            }
            None => widgets::note(
                ui,
                pal,
                "This app had no price for XCR when it wrote this payment down. Enter the price \
                 per XCR on that day from a source you trust, such as an exchange's history.",
            ),
        }
        if r.flow == Flow::OwnIn {
            widgets::note(
                ui,
                pal,
                "This came from your own old wallet. If your country carries the original cost \
                 over, enter what it cost you per XCR.",
            );
        }
        let label = format!("Price per XCR in {cur}");
        let resp = ui
            .push_id(("tax-price", &r.key), |ui| {
                xcr_ui::TextField::new(&label, &mut st.price_text)
                    .hint("e.g. 2.50")
                    .error(st.price_error.as_deref())
                    .show(ui, theme)
            })
            .inner;
        if resp.changed() {
            st.price_error = None;
        }
        let parsed = report::parse_price(&st.price_text);
        let unchanged = r
            .price
            .as_ref()
            .is_some_and(|p| p.entered() && parsed == Ok(p.micros));
        // The button names what is missing instead of greying out silently.
        let (text, can) = match (&parsed, unchanged) {
            (_, true) => ("Saved", false),
            (Ok(_), false) => ("Save price", true),
            (Err(_), _) if st.price_text.trim().is_empty() => ("Enter a price", false),
            (Err(_), _) => ("Check the price", false),
        };
        if widgets::primary(ui, pal, text, can).clicked()
            && let Ok(m) = parsed
        {
            ctrl.send(Command::Tax(TaxCommand::SetPrice {
                year: rep.year,
                key: r.key.clone(),
                micros: Some(m),
            }));
            st.editing = None;
        }
        if let Err(e) = parsed
            && !st.price_text.trim().is_empty()
        {
            st.price_error = Some(e.to_owned());
        }
        if r.price.as_ref().is_some_and(|p| p.entered()) {
            if widgets::tertiary(ui, pal, "Remove my price").clicked() {
                ctrl.send(Command::Tax(TaxCommand::SetPrice {
                    year: rep.year,
                    key: r.key.clone(),
                    micros: None,
                }));
                st.editing = None;
            }
            widgets::note(
                ui,
                pal,
                "Removing it brings back the network's price, if the app had one.",
            );
        }
    });
}
