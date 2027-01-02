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

//! The tax report (You, Advanced, Tax report; or Home, Activity, Tax report): a year's money in
//! and out, what it was worth, and the gain or loss on what left, worked out on this phone from
//! the encrypted history. Nothing is sent anywhere, and nothing here signs.
//!
//! The order follows what a person does with it: pick the year (and, once, the currency and
//! method), read the summary, fill in any missing prices, copy the spreadsheet. Each step is
//! one card, so only a few choices are in view at a time (Hick's law, progressive disclosure).

use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use xcr_ui::{Card, Icon};

use crate::core::controller::tax::{CURRENCIES, Method, Report, TaxCommand, csv, report};
use crate::core::{Command, Controller, Network, Snapshot};
use crate::ui::theme::Palette;
use crate::ui::widgets::{self, Tone};

mod payments;

/// Which payments the list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Filter {
    /// Only the payments that still need a price.
    #[default]
    Missing,
    All,
}

#[derive(Default)]
pub struct State {
    /// The year being looked at; this year until the person picks another.
    year: Option<i64>,
    filter: Filter,
    /// The person changed the filter, so it no longer follows whether prices are missing.
    filter_picked: bool,
    /// The payment whose price is open for editing, by its key.
    editing: Option<String>,
    price_text: String,
    price_error: Option<String>,
    /// How many rows the list shows; more on "Show more".
    shown: usize,
    /// When the spreadsheet was copied, and how many payments it held.
    copied: Option<(Instant, usize)>,
    /// When every year's plain list was copied, and how many payments it held.
    copied_all: Option<(Instant, usize)>,
    /// The report last asked for (wallet, network, year), so it is asked for once.
    requested: Option<(xcr_primitives::Address, Network, i64)>,
}

impl State {
    /// Forget what was asked for, so the report is worked out again when the screen opens:
    /// new payments may have arrived since.
    pub(crate) fn reopen(&mut self) {
        self.requested = None;
        self.editing = None;
        self.copied = None;
        self.copied_all = None;
    }
}

/// Money in the report's currency, hidden like balances when figures are hidden.
fn fiat(snap: &Snapshot, micros: i128, currency: &str) -> String {
    if snap.hide_figures {
        format!("•••• {currency}")
    } else {
        format!("{} {currency}", report::money(micros))
    }
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let this_year = xcr_sdk::current_utc_year();
    let year = st.year.unwrap_or(this_year);
    let view = &snap.tax;
    let current = view.owner == Some((snap.address, snap.network))
        && view.report.as_ref().is_some_and(|r| r.year == year);
    let ask = (snap.address, snap.network, year);
    if !current && st.requested != Some(ask) {
        st.requested = Some(ask);
        ctrl.send(Command::Tax(TaxCommand::Load { year }));
    }

    // Said first and plainly, before any figure, so nobody reads the totals as advice.
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "A record of your payments, not tax advice. Tax rules differ by country, including \
         which cost method you may use. Check with your tax office or an adviser.",
    );

    let Some(rep) = view.report.as_ref().filter(|_| current) else {
        widgets::note(ui, pal, "Working out your report on this phone…");
        return;
    };
    choices(ui, pal, snap, ctrl, st, rep, this_year);
    summary(ui, pal, snap, rep);
    payments::list(ui, pal, snap, ctrl, st, rep);
    export(ui, pal, snap, ctrl, st, rep);
}

/// Year, currency and method.
fn choices(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    rep: &Report,
    this_year: i64,
) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().title("Year").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        // The three latest years with payments: recognition over recall, and few choices.
        let mut years: Vec<i64> = snap.tax.years.iter().copied().take(3).collect();
        if !years.contains(&rep.year) {
            years.push(rep.year);
        }
        let labels: Vec<String> = years.iter().map(i64::to_string).collect();
        let options: Vec<(i64, &str)> = years
            .iter()
            .copied()
            .zip(labels.iter().map(String::as_str))
            .collect();
        let mut year = rep.year;
        if widgets::segmented(ui, pal, &mut year, &options) {
            st.year = Some(year);
            st.editing = None;
            st.copied = None;
            st.shown = 0;
        }
        let span = if rep.year == this_year {
            format!("1 January to today, {}, in UTC.", rep.year)
        } else {
            format!("1 January to 31 December {}, in UTC.", rep.year)
        };
        let span = format!("{span} Records start from when this app first saw your balance.");
        widgets::note(ui, pal, &span);

        widgets::label(ui, pal, "Currency");
        let names: Vec<String> = CURRENCIES.iter().map(|c| (*c).to_owned()).collect();
        if let Some(i) = widgets::chip_picker(ui, pal, "tax-currency", &rep.currency, &names) {
            choose(ctrl, st, rep.year, CURRENCIES[i], rep.method);
        }
        if !snap.tax.currency_chosen {
            widgets::note(
                ui,
                pal,
                "Pick the currency you report in. Prices are kept in every currency the network \
                 reports, so you can change it later.",
            );
        }

        widgets::label(ui, pal, "Cost method");
        let mut method = rep.method;
        let options: Vec<(Method, &str)> = Method::ALL.iter().map(|m| (*m, m.label())).collect();
        if widgets::segmented(ui, pal, &mut method, &options) {
            choose(ctrl, st, rep.year, &rep.currency, method);
        }
        widgets::note(ui, pal, method.explain());
    });
}

fn choose(ctrl: &Controller, st: &mut State, year: i64, currency: &str, method: Method) {
    st.editing = None;
    st.copied = None;
    ctrl.send(Command::Tax(TaxCommand::Choose {
        year,
        currency: currency.to_owned(),
        method,
    }));
}

/// The year's totals, and what they leave out.
fn summary(ui: &mut Ui, pal: &Palette, snap: &Snapshot, rep: &Report) {
    let theme = widgets::th(ui, pal);
    let cur = rep.currency.as_str();
    let title = format!("{} in {cur}", rep.year);
    let _ = Card::new().title(&title).show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        if rep.rows.is_empty() {
            widgets::note(ui, pal, "No payments in or out this year.");
            return;
        }
        let t = &rep.totals;
        widgets::kv(ui, pal, "Received", fiat(snap, t.received, cur));
        widgets::kv(ui, pal, "Sent", fiat(snap, t.sent, cur));
        widgets::kv(ui, pal, "Fees and other money out", fiat(snap, t.fees, cur));
        widgets::kv(ui, pal, "Gains", fiat(snap, t.gains, cur));
        widgets::kv(ui, pal, "Losses", fiat(snap, t.losses, cur));
        let net = t.net();
        let net_label = if net < 0 { "Net loss" } else { "Net gain" };
        widgets::kv(
            ui,
            pal,
            net_label,
            RichText::new(fiat(snap, net.abs(), cur)).strong(),
        );
        ui.add_space(xcr_ui::space::SM);
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            &format!(
                "Gains and losses are what XCR sold, sent or spent on fees was worth, less what it \
                 cost you, worked out by {}. Received is what XCR was worth when it arrived, and \
                 becomes its cost.",
                rep.method.label().to_lowercase()
            ),
        );
        let missing = rep.missing_count();
        let incomplete = rep.incomplete_gains();
        if missing > 0 {
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                &format!(
                    "{missing} payment{} still need{} a price. The totals leave {} out until you \
                     add one below.",
                    plural(missing),
                    if missing == 1 { "s" } else { "" },
                    if missing == 1 { "it" } else { "them" },
                ),
            );
        } else if incomplete > 0 {
            widgets::note(
                ui,
                pal,
                &format!(
                    "The gain on {incomplete} payment{} isn't in the totals, because part of the \
                     XCR that left has no known cost.",
                    plural(incomplete)
                ),
            );
        } else {
            // A calm completion state for a careful habit; nothing about spending.
            widgets::ok_line(ui, pal, "Every payment this year has a price.");
        }
        if !rep.before_records.is_zero() {
            widgets::note(
                ui,
                pal,
                &format!(
                    "{} that left this year came from before this app's records start, so its \
                     cost isn't known. Your own records of what you paid for it count here.",
                    snap.show(rep.before_records)
                ),
            );
        }
        let entered = rep.entered_count();
        if entered > 0 {
            widgets::note(
                ui,
                pal,
                &format!(
                    "{entered} price{} {} entered by you, and marked so in the spreadsheet.",
                    plural(entered),
                    if entered == 1 { "was" } else { "were" }
                ),
            );
        }
    });
}

/// "Copy as spreadsheet": the primary action, last and full width, where the thumb is (Fitts).
fn export(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    rep: &Report,
) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().title("Spreadsheet").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            "Every payment of the year with its price, where the price came from, its cost and \
             its gain or loss, as a CSV file's text. Built on this phone; nothing is sent.",
        );
        let copied = st
            .copied
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(6));
        let label = if copied.is_some() {
            "Copied"
        } else {
            "Copy as spreadsheet (CSV)"
        };
        let b = xcr_ui::Button::primary(label)
            .icon(if copied.is_some() {
                Icon::Check
            } else {
                Icon::Copy
            })
            .full_width()
            .show(ui, &theme);
        if b.clicked() {
            ui.ctx().copy_text(csv::report_csv(rep));
            st.copied = Some((Instant::now(), rep.rows.len()));
            ui.ctx().request_repaint_after(Duration::from_secs(6));
        }
        if let Some((_, rows)) = copied {
            widgets::ok_line(
                ui,
                pal,
                &format!(
                    "Copied {rows} payment{} for {}. Paste it into a spreadsheet or a note to \
                     yourself. It lists your payments, so keep it somewhere private.",
                    plural(rows),
                    rep.year
                ),
            );
        } else if snap.network == Network::Testnet {
            widgets::note(
                ui,
                pal,
                "You're on the practice network, so this report is for testing only.",
            );
        }
        // The plain list of every year, as before the report had prices: kept for people who
        // already use it, as a quiet text button so it doesn't compete with the main action.
        let all = st
            .copied_all
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(6));
        let label = if all.is_some() {
            "Copied every year"
        } else {
            "Copy every year, without prices"
        };
        if widgets::tertiary(ui, pal, label).clicked()
            && let Some((text, rows)) = ctrl.tax_csv(None)
        {
            ui.ctx().copy_text(text);
            st.copied_all = Some((Instant::now(), rows));
            ui.ctx().request_repaint_after(Duration::from_secs(6));
        }
        if let Some((_, rows)) = all {
            widgets::ok_line(
                ui,
                pal,
                &format!(
                    "Copied {rows} payment{} from every year. Money out is negative and times \
                     are UTC.",
                    plural(rows)
                ),
            );
        }
    });
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}
