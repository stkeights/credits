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

//! Settings for other assets: on or off, local currency and where prices come from, the
//! owner's own servers, tax records, and taking the keys to another wallet.

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_multichain::ChainId;
use xcr_multichain::app::{Action, View};
use xcr_multichain::keys::KeyExport;
use xcr_multichain::net::endpoints::defaults;
use xcr_multichain::rates::{FIAT_CURRENCIES, RateSource};
use xcr_multichain::tax::{TaxClock, TaxPeriod};
use xcr_ui::{Banner, Button, Card, Icon, TextField};

use crate::core::{Controller, now_secs};
use crate::ui::sheet::hold_to_confirm;
use crate::ui::theme::Palette;
use crate::ui::widgets;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Span {
    #[default]
    ThisFinancialYear,
    LastFinancialYear,
    ThisCalendarYear,
    Everything,
}

#[derive(Default)]
pub(super) struct State {
    node_chain: Option<ChainId>,
    node_url: String,
    rates_url: String,
    span: Span,
    copied: Option<(Instant, usize)>,
    export_chain: Option<ChainId>,
    export: Option<KeyExport>,
    key_copied: Option<Instant>,
}

impl State {
    pub(super) fn scrub_secrets(&mut self) {
        self.export = None;
    }
}

pub(super) fn show(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, view: &View) {
    let theme = widgets::th(ui, pal);
    let engine = ctrl.external();

    let _ = Card::new().show(ui, &theme, |ui| {
        let mut on = view.enabled;
        if widgets::switch_row(
            ui,
            pal,
            "Other assets",
            "Bitcoin, Ether, USDC, USDT, Solana, XRP and Litecoin",
            &mut on,
        ) {
            engine.act(Action::SetEnabled(on));
        }
        if !view.enabled {
            widgets::note(
                ui,
                pal,
                "While this is off, the wallet asks no server about these chains.",
            );
        }
    });

    let _ = Card::new().title("Local currency").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        ui.horizontal_wrapped(|ui| {
            for code in FIAT_CURRENCIES {
                if widgets::chip(ui, pal, code, view.currency == code).clicked() {
                    engine.act(Action::SetCurrency(code.to_owned()));
                }
            }
        });
        widgets::label(ui, pal, "Prices from");
        let custom = matches!(view.rate_source, RateSource::Custom(_));
        ui.horizontal_wrapped(|ui| {
            for (source, name) in [
                (RateSource::Coinbase, "Coinbase"),
                (RateSource::CoinGecko, "CoinGecko"),
                (RateSource::Off, "No prices"),
            ] {
                if widgets::chip(ui, pal, name, view.rate_source == source).clicked() {
                    engine.act(Action::SetRateSource(source));
                }
            }
            if widgets::chip(ui, pal, "My own server", custom).clicked() && !custom {
                st.rates_url = String::from("https://");
            }
        });
        if custom || !st.rates_url.is_empty() {
            if st.rates_url.is_empty()
                && let RateSource::Custom(url) = &view.rate_source
            {
                st.rates_url = url.clone();
            }
            let _ = TextField::new("Price server address", &mut st.rates_url)
                .helper("It is asked for one asset at a time and must answer in Coinbase's exchange-rates format.")
                .mono()
                .show(ui, &theme);
            if widgets::secondary(ui, pal, "Use this server").clicked() {
                engine.act(Action::SetRateSource(RateSource::Custom(
                    st.rates_url.trim().to_owned(),
                )));
            }
        }
        widgets::note(
            ui,
            pal,
            "Prices value your balances and are saved with each payment for your tax records. The price source sees which assets you ask about, not your addresses.",
        );
    });

    servers(ui, pal, ctrl, st, view);
    tax(ui, pal, ctrl, st, view);
    export(ui, pal, ctrl, st, view);
}

fn chain_picker(
    ui: &mut Ui,
    pal: &Palette,
    id: &str,
    view: &View,
    current: &mut Option<ChainId>,
) -> bool {
    let chains: Vec<ChainId> = view.chains.iter().map(|c| c.chain).collect();
    let names: Vec<String> = chains
        .iter()
        .map(|c| c.display_name(view.network).to_owned())
        .collect();
    let shown = current
        .and_then(|c| chains.iter().position(|x| *x == c))
        .map_or("Choose a network", |i| names[i].as_str());
    match widgets::chip_picker(ui, pal, id, shown, &names) {
        Some(i) => {
            *current = Some(chains[i]);
            true
        }
        None => false,
    }
}

fn servers(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, view: &View) {
    let theme = widgets::th(ui, pal);
    let engine = ctrl.external();
    let _ = Card::new().title("Servers").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            "Balances and payments go through public servers for each chain. To keep your addresses to yourself, point a chain at your own node.",
        );
        if chain_picker(ui, pal, "ext_node", view, &mut st.node_chain) {
            st.node_url = st
                .node_chain
                .and_then(|c| view.endpoints.override_for(c, view.network))
                .unwrap_or_default()
                .to_owned();
        }
        let Some(chain) = st.node_chain else { return };
        let own = view.endpoints.override_for(chain, view.network);
        let usual = defaults(chain, view.network).join(", ");
        widgets::kv(
            ui,
            pal,
            "In use",
            own.map_or(usual.clone(), str::to_owned),
        );
        let kind = match chain {
            ChainId::Bitcoin | ChainId::Litecoin => "An Esplora server address",
            ChainId::Xrpl => "A rippled JSON-RPC address",
            ChainId::Solana => "A Solana RPC address",
            _ => "An Ethereum JSON-RPC address",
        };
        let _ = TextField::new("Your own server", &mut st.node_url)
            .hint("https://")
            .helper(kind)
            .mono()
            .show(ui, &theme);
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Use my server").clicked() && !st.node_url.trim().is_empty()
            {
                engine.act(Action::SetEndpoint {
                    chain,
                    url: st.node_url.trim().to_owned(),
                });
            }
            if own.is_some() && widgets::pill(ui, pal, "Go back to the usual servers").clicked() {
                st.node_url.clear();
                engine.act(Action::SetEndpoint {
                    chain,
                    url: String::new(),
                });
            }
        });
    });
}

fn tax(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, view: &View) {
    let theme = widgets::th(ui, pal);
    let engine = ctrl.external();
    let _ = Card::new().title("Tax records").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            &format!(
                "Every payment on other chains is kept on this phone, encrypted, with its value in your currency at the time: {} so far. Nothing is sent anywhere.",
                match view.history_len {
                    1 => String::from("1 record"),
                    n => format!("{n} records"),
                }
            ),
        );
        widgets::label(ui, pal, "Dates and tax years on the clock of");
        let labels: Vec<String> = TaxClock::ALL.iter().map(|c| c.label().to_owned()).collect();
        // A short name on the chip, so it fits a phone; the list spells each one out.
        let short = match view.tax_clock {
            TaxClock::Utc => "UTC",
            TaxClock::AustraliaEastern => "Sydney and Melbourne",
            TaxClock::Queensland => "Brisbane",
            TaxClock::SouthAustralia => "Adelaide",
            TaxClock::NorthernTerritory => "Darwin",
            TaxClock::WesternAustralia => "Perth",
        };
        if let Some(i) = widgets::chip_picker(ui, pal, "ext_clock", short, &labels) {
            engine.act(Action::SetTaxClock(TaxClock::ALL[i]));
            st.copied = None;
        }
        let before = st.span;
        ui.horizontal_wrapped(|ui| {
            for (span, name) in [
                (Span::ThisFinancialYear, "This financial year"),
                (Span::LastFinancialYear, "Last financial year"),
                (Span::ThisCalendarYear, "This calendar year"),
                (Span::Everything, "Everything"),
            ] {
                if widgets::chip(ui, pal, name, st.span == span).clicked() {
                    st.span = span;
                }
            }
        });
        if st.span != before {
            st.copied = None;
        }
        let now = now_secs();
        let this_fy = TaxPeriod::financial_year_of(now, view.tax_clock);
        let period = match (st.span, this_fy) {
            (Span::ThisFinancialYear, p) => p,
            (Span::LastFinancialYear, TaxPeriod::AustralianFinancialYear(y)) => {
                TaxPeriod::AustralianFinancialYear(y - 1)
            }
            (Span::ThisCalendarYear, _) => TaxPeriod::CalendarYear(view.tax_clock.local(now).0),
            _ => TaxPeriod::All,
        };
        widgets::note(ui, pal, &format!("Covers {}.", period.label()));
        let copied = st
            .copied
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(4));
        let label = match copied {
            Some((_, 1)) => String::from("Copied 1 record"),
            Some((_, n)) => format!("Copied {n} records"),
            None => String::from("Copy tax records"),
        };
        let r = Button::secondary(&label)
            .icon(if copied.is_some() { Icon::Check } else { Icon::Copy })
            .full_width()
            .show(ui, &theme);
        if r.clicked() {
            let (csv, rows) = engine.tax_csv(period);
            ui.ctx().copy_text(csv);
            st.copied = Some((Instant::now(), rows));
            ui.ctx().request_repaint_after(Duration::from_secs(4));
        }
        widgets::note(
            ui,
            pal,
            "Paste it into a spreadsheet or give it to your accountant. Money that arrived while the app was closed is listed without a value; look up the price for the day it arrived.",
        );
    });
}

fn export(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, view: &View) {
    let theme = widgets::th(ui, pal);
    let engine = ctrl.external();
    let _ = Card::new().title("Use these funds in another wallet").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            "Your recovery phrase restores everything in this app. Other apps can't read it, so each chain has a key in the form its own wallets import. You are never locked in.",
        );
        if chain_picker(ui, pal, "ext_export", view, &mut st.export_chain) {
            st.export = None;
        }
        let Some(chain) = st.export_chain else { return };
        match &st.export {
            None => {
                if hold_to_confirm(ui, pal, "Hold to show the key", true) {
                    st.export = engine.export_keys(chain);
                    st.key_copied = None;
                }
            }
            Some(key) => {
                let _ = Banner::danger("Anyone with this key can take these funds.")
                    .message("Make sure nobody can see your screen. Never type it into a website.")
                    .show(ui, &theme);
                widgets::label(ui, pal, key.format);
                widgets::address_groups(ui, pal, &key.secret);
                if let Some(extra) = &key.extra {
                    widgets::label(ui, pal, key.extra_label);
                    widgets::address_groups(ui, pal, extra);
                }
                widgets::note(ui, pal, key.note);
                let copied = st
                    .key_copied
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                let mut hide = false;
                ui.horizontal(|ui| {
                    let label = if copied { "Copied" } else { "Copy key" };
                    if widgets::pill_icon(ui, pal, Icon::Copy, label).clicked() {
                        ui.ctx().copy_text(key.secret.clone());
                        st.key_copied = Some(Instant::now());
                    }
                    hide = widgets::pill_icon(ui, pal, Icon::Hide, "Hide").clicked();
                });
                if hide {
                    st.export = None;
                }
            }
        }
    });
}
