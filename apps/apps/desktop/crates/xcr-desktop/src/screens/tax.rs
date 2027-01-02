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

//! Activity, Tax report: a year's money in and out, what it was worth, and the gain or loss on
//! what left, worked out on this computer from the encrypted history. Nothing is sent anywhere
//! and nothing here signs. Says and does the same as Credits Mobile's tax report
//! (`xcr-mobile`, `ui/tax`); laid out for a wide window: the choices, the summary and the
//! spreadsheet on the left, the year's payments as a sortable table on the right, and the
//! payment being priced above the table, so the list stays in view while typing (recognition
//! over recall).

use std::time::{Duration, Instant};

use eframe::egui;
use xcr_ui::{Banner, Icon, TextField, TextRole, Theme, Tone, space};

use crate::backend::tax::{
    CURRENCIES, Flow, Method, PriceSource, Report, Row, TaxCommand, csv, report,
};
use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::kit::{self, Col, SortKey};
use crate::shell::Cx;
use crate::theme_qr::primary_button;
use crate::untrusted;

/// Which payments the table shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Filter {
    /// Only the payments that still need a price.
    #[default]
    Missing,
    All,
}

#[derive(Default)]
pub struct TaxUi {
    /// The year being looked at; this year until the person picks another.
    year: Option<i64>,
    filter: Filter,
    /// The person changed the filter, so it no longer follows whether prices are missing.
    filter_picked: bool,
    /// The payment whose price is open for editing, by its key.
    editing: Option<String>,
    price_text: String,
    /// When the spreadsheet was copied, and how many payments it held.
    copied: Option<(Instant, usize)>,
    /// The report last asked for (wallet, network, year), so it is asked for once.
    requested: Option<(xcr_primitives::Address, ActiveNetworkMode, i64)>,
}

impl TaxUi {
    /// Forget what was asked for, so the report is worked out again: new payments may have
    /// arrived since it was last shown.
    pub fn reopen(&mut self) {
        self.requested = None;
        self.editing = None;
        self.copied = None;
    }
}

/// Money in the report's currency, hidden like balances when figures are hidden.
fn fiat(snap: &UiSnapshot, micros: i128, currency: &str) -> String {
    if snap.hide_figures {
        format!("•••• {currency}")
    } else {
        format!("{} {currency}", report::money(micros))
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut TaxUi) {
    let snap = cx.snap;
    let this_year = xcr_sdk::current_utc_year();
    let year = st.year.unwrap_or(this_year);
    let view = &snap.tax;
    let current = view.owner == Some((snap.account_address, snap.active_mode))
        && view.report.as_ref().is_some_and(|r| r.year == year);
    let ask = (snap.account_address, snap.active_mode, year);
    if !current && st.requested != Some(ask) {
        st.requested = Some(ask);
        cx.send(UserCommand::Tax(TaxCommand::Load { year }));
    }
    // Said first and plainly, before any figure, so nobody reads the totals as advice.
    let _ = Banner::info("A record of your payments, not tax advice.")
        .message(
            "Tax rules differ by country, including which cost method you may use. Check with \
             your tax office or an adviser.",
        )
        .show(ui, &cx.th);
    ui.add_space(space::CARD_GAP);
    let Some(rep) = view.report.clone().filter(|_| current) else {
        kit::note(ui, &cx.th, "Working out your report on this computer…");
        return;
    };
    let left = |ui: &mut egui::Ui, (cx, st): &mut (&mut Cx, &mut TaxUi)| {
        choices(ui, cx, st, &rep, this_year);
        summary(ui, cx, &rep);
        export(ui, cx, st, &rep);
    };
    let right = |ui: &mut egui::Ui, (cx, st): &mut (&mut Cx, &mut TaxUi)| {
        if let Some(key) = st.editing.clone()
            && let Some(r) = rep.row(&key)
        {
            editor(ui, cx, st, &rep, r);
        }
        payments(ui, cx, st, &rep);
    };
    let mut both = (cx, st);
    // The payments table has seven columns and needs about 700 px for a date and an amount to
    // show whole; with less room beside the choices it goes under them instead.
    if ui.available_width() >= SIDE_BY_SIDE {
        kit::split_ratio(ui, 0.4, &mut both, left, right);
    } else {
        left(ui, &mut both);
        right(ui, &mut both);
    }
}

/// The content width from which the payments table sits beside the choices.
const SIDE_BY_SIDE: f32 = 1180.0;

/// Year, currency and method.
fn choices(ui: &mut egui::Ui, cx: &mut Cx, st: &mut TaxUi, rep: &Report, this_year: i64) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Year and method", |ui| {
        // The three latest years with payments: recognition over recall, and few choices.
        let mut years: Vec<i64> = snap.tax.years.iter().copied().take(3).collect();
        if !years.contains(&rep.year) {
            years.push(rep.year);
        }
        let labels: Vec<String> = years.iter().map(i64::to_string).collect();
        let names: Vec<&str> = labels.iter().map(String::as_str).collect();
        let mut i = years.iter().position(|y| *y == rep.year).unwrap_or(0);
        if kit::segments(ui, &th, &mut i, &names).changed() {
            st.year = years.get(i).copied();
            st.editing = None;
            st.copied = None;
        }
        let span = if rep.year == this_year {
            format!("1 January to today, {}, in UTC.", rep.year)
        } else {
            format!("1 January to 31 December {}, in UTC.", rep.year)
        };
        kit::note(
            ui,
            &th,
            &format!("{span} Records start from when this app first saw your balance."),
        );
        ui.add_space(space::SM);
        kit::subheading(ui, &th, "Currency");
        let mut cur = CURRENCIES
            .iter()
            .position(|c| *c == rep.currency)
            .unwrap_or(0);
        if kit::segments(ui, &th, &mut cur, &CURRENCIES).changed() {
            choose(cx, st, rep.year, CURRENCIES[cur], rep.method);
        }
        if !snap.tax.currency_chosen {
            kit::note(
                ui,
                &th,
                "Pick the currency you report in. Prices are kept in every currency the network \
                 reports, so you can change it later.",
            );
        }
        ui.add_space(space::SM);
        kit::subheading(ui, &th, "Cost method");
        let labels: Vec<&str> = Method::ALL.iter().map(|m| m.label()).collect();
        let mut m = Method::ALL
            .iter()
            .position(|m| *m == rep.method)
            .unwrap_or(0);
        if kit::segments(ui, &th, &mut m, &labels).changed() {
            choose(cx, st, rep.year, &rep.currency, Method::ALL[m]);
        }
        kit::note(ui, &th, Method::ALL[m].explain());
    });
}

fn choose(cx: &Cx, st: &mut TaxUi, year: i64, currency: &str, method: Method) {
    st.editing = None;
    st.copied = None;
    cx.send(UserCommand::Tax(TaxCommand::Choose {
        year,
        currency: currency.to_owned(),
        method,
    }));
}

/// The year's totals, and what they leave out.
fn summary(ui: &mut egui::Ui, cx: &mut Cx, rep: &Report) {
    let th = cx.th;
    let snap = cx.snap;
    let cur = rep.currency.as_str();
    let title = format!("{} in {cur}", rep.year);
    kit::card(ui, &th, &title, |ui| {
        if rep.rows.is_empty() {
            kit::note(ui, &th, "No payments in or out this year.");
            return;
        }
        let t = &rep.totals;
        kit::kv(ui, &th, "Received", &fiat(snap, t.received, cur));
        kit::kv(ui, &th, "Sent", &fiat(snap, t.sent, cur));
        kit::kv(
            ui,
            &th,
            "Fees and other money out",
            &fiat(snap, t.fees, cur),
        );
        kit::kv(ui, &th, "Gains", &fiat(snap, t.gains, cur));
        kit::kv(ui, &th, "Losses", &fiat(snap, t.losses, cur));
        let net = t.net();
        let net_label = if net < 0 { "Net loss" } else { "Net gain" };
        kit::kv(ui, &th, net_label, &fiat(snap, net.abs(), cur));
        ui.add_space(space::SM);
        kit::note(
            ui,
            &th,
            &format!(
                "Gains and losses are what XCR sold, sent or spent on fees was worth, less what it \
                 cost you, worked out by {}. Received is what XCR was worth when it arrived, and \
                 becomes its cost.",
                rep.method.label().to_lowercase()
            ),
        );
        ui.add_space(space::XS);
        let missing = rep.missing_count();
        let incomplete = rep.incomplete_gains();
        if missing > 0 {
            let title = format!(
                "{missing} payment{} still need{} a price.",
                plural(missing),
                if missing == 1 { "s" } else { "" }
            );
            let message = format!(
                "The totals leave {} out until you add one in the table.",
                if missing == 1 { "it" } else { "them" }
            );
            let _ = Banner::warning(&title).message(&message).show(ui, &th);
        } else if incomplete > 0 {
            kit::note(
                ui,
                &th,
                &format!(
                    "The gain on {incomplete} payment{} isn't in the totals, because part of the \
                     XCR that left has no known cost.",
                    plural(incomplete)
                ),
            );
        } else if rep.complete() {
            // A calm completion state for a careful habit; nothing about spending.
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Check,
                "Every payment this year has a price.",
            );
        }
        if !rep.before_records.is_zero() {
            kit::note(
                ui,
                &th,
                &format!(
                    "{} that left this year came from before this app's records start, so its \
                     cost isn't known. Your own records of what you paid for it count here.",
                    snap.display_amount(rep.before_records)
                ),
            );
        }
        let entered = rep.entered_count();
        if entered > 0 {
            kit::note(
                ui,
                &th,
                &format!(
                    "{entered} price{} {} entered by you, and marked so in the spreadsheet.",
                    plural(entered),
                    if entered == 1 { "was" } else { "were" }
                ),
            );
        }
    });
}

/// Saving or copying the spreadsheet.
fn export(ui: &mut egui::Ui, cx: &mut Cx, st: &mut TaxUi, rep: &Report) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Spreadsheet", |ui| {
        kit::para(
            ui,
            &th,
            "Every payment of the year with its price, where the price came from, its cost and \
             its gain or loss, as a CSV file. Built on this computer; nothing is sent.",
        );
        if snap.active_mode == ActiveNetworkMode::PracticeTestnet {
            kit::note(
                ui,
                &th,
                "You're on the practice network, so this report is for testing only.",
            );
        }
        ui.add_space(space::SM);
        if primary_button(ui, &th.pal, "Save as spreadsheet (CSV)", true).clicked() {
            cx.send(UserCommand::Tax(TaxCommand::Save { year: rep.year }));
        }
        let copied = st
            .copied
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(6));
        kit::button_row(ui, |ui| {
            let label = if copied.is_some() { "Copied" } else { "Copy" };
            if kit::secondary(ui, &th, Icon::Copy, label).clicked() {
                ui.ctx().copy_text(csv::report_csv(rep));
                st.copied = Some((Instant::now(), rep.rows.len()));
                ui.ctx().request_repaint_after(Duration::from_secs(6));
            }
            // The plain list of every year, as before the report had prices: kept for people
            // who already use it, as a quiet text button.
            if kit::tertiary(ui, &th, "Save every year, without prices").clicked() {
                cx.send(UserCommand::ExportTaxRecords { year: None });
            }
        });
        if let Some((_, rows)) = copied {
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Check,
                &format!(
                    "Copied {rows} payment{} for {}. It lists your payments, so keep it somewhere \
                     private.",
                    plural(rows),
                    rep.year
                ),
            );
        }
        if !snap.last_tax_export.is_empty() {
            ui.add_space(space::XS);
            kit::copy_field(ui, &th, "Last saved", &snap.last_tax_export, true);
        }
    });
}

/// "2.50 USD, from the network" and the like.
fn price_cell(r: &Row, currency: &str) -> String {
    match &r.price {
        Some(p) => {
            let whose = if p.entered() { "yours" } else { "network" };
            format!("{} {currency}, {whose}", report::price_text(p.micros))
        }
        None if r.flow.needs_price() => String::from("No price yet"),
        None => String::from("Not needed"),
    }
}

/// The year's payments (and earlier ones still needing a price) as a sortable table.
fn payments(ui: &mut egui::Ui, cx: &mut Cx, st: &mut TaxUi, rep: &Report) {
    let th = cx.th;
    let snap = cx.snap;
    let missing = rep.missing_count();
    // Open on what needs doing, until the person picks; with nothing missing, show all.
    if !st.filter_picked {
        st.filter = if missing > 0 {
            Filter::Missing
        } else {
            Filter::All
        };
    }
    kit::card(ui, &th, "Payments", |ui| {
        if rep.rows.is_empty() && rep.earlier.is_empty() {
            kit::note(
                ui,
                &th,
                "Payments show here once this wallet has sent or received XCR in this year.",
            );
            return;
        }
        let need = format!("Needs a price ({missing})");
        let all = format!("All ({})", rep.rows.len());
        let mut i = usize::from(st.filter == Filter::All);
        if kit::segments(ui, &th, &mut i, &[need.as_str(), all.as_str()]).changed() {
            st.filter = if i == 0 { Filter::Missing } else { Filter::All };
            st.filter_picked = true;
        }
        let rows: Vec<&Row> = match st.filter {
            Filter::Missing => rep.missing().collect(),
            Filter::All => rep.rows.iter().collect(),
        };
        if rows.is_empty() {
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Check,
                "Every payment has a price.",
            );
            return;
        }
        if st.filter == Filter::Missing && !rep.earlier.is_empty() {
            kit::note(
                ui,
                &th,
                &format!(
                    "Payments from before {} are listed when their XCR was still held as the year \
                     began, so their cost counts now.",
                    rep.year
                ),
            );
        }
        let cols = [
            // Wide enough at 1024 px for a whole date and an amount in the thousands.
            Col::text("Date", 1.4),
            Col::text("What", 1.3),
            Col::num("Amount", 1.4),
            Col {
                sortable: false,
                ..Col::text("Price per XCR", 1.4)
            },
            Col::num("Worth", 1.2),
            Col::num("Gain or loss", 1.2),
            Col::actions("", 0.9),
        ];
        let mut open = None;
        kit::table(
            ui,
            &th,
            ("tax-payments", rep.year, st.filter == Filter::All),
            &cols,
            rows.len(),
            560.0,
            |row, col| tax_row_sort_key(rows[row], col),
            |ui, row, col| {
                let r = rows[row];
                match col {
                    0 => kit::cell_text(ui, &th, &xcr_sdk::utc_date_string(r.timestamp_unix)),
                    1 => kit::cell_text(ui, &th, r.flow.label()),
                    2 => {
                        let sign = if matches!(r.flow, Flow::In | Flow::OwnIn) {
                            "+"
                        } else {
                            "-"
                        };
                        kit::cell_amount(
                            ui,
                            &th,
                            &format!("{sign}{}", snap.display_amount(r.amount)),
                            None,
                        );
                    }
                    3 => {
                        let text = price_cell(r, &rep.currency);
                        let color = if r.price.is_none() && r.flow.needs_price() {
                            th.pal.warning
                        } else {
                            th.pal.text
                        };
                        ui.add(
                            egui::Label::new(TextRole::Subhead.text(text).color(color)).truncate(),
                        );
                    }
                    4 => kit::cell_amount(
                        ui,
                        &th,
                        &r.value
                            .map(|v| fiat(snap, v, &rep.currency))
                            .unwrap_or_default(),
                        None,
                    ),
                    5 => {
                        let text = match r.gain {
                            Some(g) => fiat(snap, g, &rep.currency),
                            None if r.gain_incomplete() => String::from("Not known yet"),
                            None => String::new(),
                        };
                        kit::cell_amount(ui, &th, &text, None);
                    }
                    _ => {
                        if r.flow.needs_price() {
                            let label = if r.price.is_some() {
                                "Edit"
                            } else {
                                "Add price"
                            };
                            if ui
                                .push_id(("tax-edit", &r.key), |ui| kit::tertiary(ui, &th, label))
                                .inner
                                .clicked()
                            {
                                open = Some(r);
                            }
                        }
                    }
                }
            },
        );
        if let Some(r) = open {
            st.editing = Some(r.key.clone());
            st.price_text = r
                .price
                .as_ref()
                .map(|p| report::price_text(p.micros))
                .unwrap_or_default();
        }
    });
}

/// The payment being priced: what is known about it, and its price to add, correct or remove.
fn editor(ui: &mut egui::Ui, cx: &mut Cx, st: &mut TaxUi, rep: &Report, r: &Row) {
    let th = cx.th;
    let snap = cx.snap;
    let cur = rep.currency.as_str();
    let title = format!(
        "{} on {}",
        r.flow.label(),
        xcr_sdk::utc_date_string(r.timestamp_unix)
    );
    kit::card(ui, &th, &title, |ui| {
        kit::form(ui, |ui| {
            kit::kv(ui, &th, "Amount", &snap.display_amount(r.amount));
            kit::kv(
                ui,
                &th,
                "When",
                &xcr_sdk::format_utc_minute(r.timestamp_unix),
            );
            // Written by this wallet, or by someone who paid it: one plain line either way.
            let reference = untrusted::shown(&r.reference, 48);
            if !reference.is_empty() {
                kit::kv(ui, &th, "Reference", &reference);
            }
            let memo = untrusted::shown(&r.memo, 64);
            if !memo.is_empty() {
                kit::kv(ui, &th, "Note", &memo);
            }
            if r.flow.disposes() && !r.cost_unknown.is_zero() {
                kit::note(
                    ui,
                    &th,
                    &format!(
                        "{} of it has no known cost, so its gain isn't worked out.",
                        snap.display_amount(r.cost_unknown)
                    ),
                );
            }
            ui.add_space(space::XS);
            price_source(ui, &th, r);
            let label = format!("Price per XCR in {cur}");
            let resp = ui
                .push_id(("tax-price", &r.key), |ui| {
                    let parsed = report::parse_price(&st.price_text);
                    let err = match &parsed {
                        Err(e) if !st.price_text.trim().is_empty() => Some(*e),
                        _ => None,
                    };
                    TextField::new(&label, &mut st.price_text)
                        .hint("e.g. 2.50")
                        .error(err)
                        .show(ui, &th)
                })
                .inner;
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
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let save = primary_button(ui, &th.pal, text, can).clicked() || (enter && can);
            if save && let Ok(m) = parsed {
                cx.send(UserCommand::Tax(TaxCommand::SetPrice {
                    year: rep.year,
                    key: r.key.clone(),
                    micros: Some(m),
                }));
                st.editing = None;
            }
            kit::button_row(ui, |ui| {
                if r.price.as_ref().is_some_and(|p| p.entered())
                    && kit::secondary(ui, &th, Icon::Undo, "Remove my price").clicked()
                {
                    cx.send(UserCommand::Tax(TaxCommand::SetPrice {
                        year: rep.year,
                        key: r.key.clone(),
                        micros: None,
                    }));
                    st.editing = None;
                }
                if kit::tertiary(ui, &th, "Close").clicked() {
                    st.editing = None;
                }
            });
        });
    });
}

/// Where the payment's price came from, or why it has none.
fn price_source(ui: &mut egui::Ui, th: &Theme, r: &Row) {
    match &r.price {
        Some(p) => match p.source {
            PriceSource::Recorded {
                reporters,
                updated_unix,
            } => kit::note(
                ui,
                th,
                &format!(
                    "The network's reference price when this app wrote the payment down: the \
                     middle of what {reporters} independent reporter{} said, updated {}.",
                    plural(reporters as usize),
                    xcr_sdk::format_utc_minute(updated_unix)
                ),
            ),
            PriceSource::Entered => kit::note(
                ui,
                th,
                "You entered this price. It's marked as yours in the spreadsheet. Removing it \
                 brings back the network's price, if the app had one.",
            ),
        },
        None => kit::note(
            ui,
            th,
            "This app had no price for XCR when it wrote this payment down. Enter the price per \
             XCR on that day from a source you trust, such as an exchange's history.",
        ),
    };
    if r.flow == Flow::OwnIn {
        kit::note(
            ui,
            th,
            "This came from your own old wallet. If your country carries the original cost over, \
             enter what it cost you per XCR.",
        );
    }
}

fn tax_row_sort_key(r: &Row, col: usize) -> SortKey {
    match col {
        0 => SortKey::U128(u128::from(r.timestamp_unix)),
        1 => SortKey::Text(r.flow.label().to_owned()),
        2 => SortKey::U128(r.amount.bits()),
        4 => SortKey::I128(r.value.unwrap_or(0)),
        5 => SortKey::I128(r.gain.unwrap_or(0)),
        _ => SortKey::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Amount;

    fn sample_row(bits: u128, value: Option<i128>, gain: Option<i128>) -> Row {
        Row {
            key: String::from("k"),
            timestamp_unix: 1_800_000_000,
            kind: String::from("received"),
            flow: Flow::In,
            amount: Amount::from_bits(bits),
            reference: String::new(),
            memo: String::new(),
            price: None,
            value,
            cost: None,
            cost_unknown: Amount::ZERO,
            gain,
        }
    }

    #[test]
    fn tax_table_sorts_amounts_and_gains_exactly_above_2_to_53() {
        let low = sample_row(
            9_007_199_254_740_992,
            Some(9_007_199_254_740_992),
            Some(-9_007_199_254_740_993),
        );
        let high = sample_row(
            9_007_199_254_740_993,
            Some(9_007_199_254_740_993),
            Some(-9_007_199_254_740_992),
        );
        assert!(tax_row_sort_key(&low, 2) < tax_row_sort_key(&high, 2));
        assert!(tax_row_sort_key(&low, 4) < tax_row_sort_key(&high, 4));
        assert!(tax_row_sort_key(&low, 5) < tax_row_sort_key(&high, 5));
    }
}
