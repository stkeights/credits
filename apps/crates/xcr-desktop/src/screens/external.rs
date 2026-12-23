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

//! Other assets: Bitcoin, held by the same
//! recovery phrase. Holdings on the left, one asset's Receive and Send on the right, and the
//! settings under them.
//!
//! Everything here draws `xcr_multichain::app::View` and asks its engine to act; the engine
//! does the network work and the signing on its own thread. A payment is signed only from
//! the review window, which shows exactly what the fee check returned.

use std::time::{Duration, Instant};

use eframe::egui;
use xcr_multichain::app::{Action, QuoteState, QuoteView, View, asset_label};
use xcr_multichain::keys::KeyExport;
use xcr_multichain::net::endpoints::defaults;
use xcr_multichain::rates::{FIAT_CURRENCIES, RateSource};
use xcr_multichain::scan::{PaymentRequest, Scanned, classify};
use xcr_multichain::tax::{TaxClock, TaxPeriod};
use xcr_multichain::wallet::{Amount, SendRequest};
use xcr_multichain::{ChainId, ExternalAsset, format_units, parse_units};
use xcr_ui::{
    AmountInput, Avatar, Banner, Button, Icon, ListRow, TextField, TextRole, Tone, space,
};

use super::external_amounts::amount_text;
use crate::backend::UserCommand;
use crate::backend::external::{engine, external_network};
use crate::kit;
use crate::nav::Screen;
use crate::review::{self, Review};
use crate::shell::Cx;

#[derive(Default)]
pub struct ExternalUi {
    asset: Option<ExternalAsset>,
    /// 0: Receive, 1: Send.
    mode: usize,
    to: String,
    amount: String,
    tag: String,
    memo: String,
    send_all: bool,
    /// Solana Pay reference keys from a pasted request, passed on unchanged.
    references: Vec<[u8; 32]>,
    requested_by: String,
    /// The form as it was when the fee was last checked; an edit after that drops the check.
    checked_form: String,
    was_sending: bool,
    /// Why a pasted code can't be paid from here.
    message: Option<String>,
    /// A Lightning invoice pasted here, handed to Pay, More, Lightning invoices, where it's
    /// paid with XCR through someone who has Lightning (`lightning_tab`).
    lightning: Option<String>,
    qr: Option<(String, xcr_sdk::QrCode)>,
    notice_seen: u64,
    node_chain: Option<ChainId>,
    node_url: String,
    rates_url: String,
    span: usize,
    exported: Option<(Instant, usize)>,
    export_chain: Option<ChainId>,
    export: Option<KeyExport>,
    ask_export_password: bool,
    export_password: String,
    export_password_wrong: bool,
}

impl ExternalUi {
    /// Forgets anything secret on screen (an exported key) when the wallet locks or leaves screen.
    pub fn scrub_secrets(&mut self) {
        self.export = None;
        self.ask_export_password = false;
        self.export_password_wrong = false;
        crate::recovery::scrub(&mut self.export_password);
    }

    /// Shows the engine's newest message once, where every other message shows.
    pub fn forward_notice(&mut self, cx: &Cx) {
        let view = engine().view();
        if let Some(n) = &view.notice
            && n.serial != self.notice_seen
        {
            self.notice_seen = n.serial;
            cx.send(UserCommand::Notify {
                text: n.text.clone(),
                ok: n.ok,
            });
        }
    }

    /// The Lightning invoice last pasted here, once.
    pub fn take_lightning(&mut self) -> Option<String> {
        self.lightning.take()
    }

    /// Takes pasted text if it is an address or payment request on another chain.
    fn accept_code(&mut self, text: &str, view: &View) -> bool {
        match classify(text, view.network) {
            Scanned::Payment(request) => {
                self.fill(request);
                true
            }
            Scanned::Unsupported(why) => {
                self.message = Some(why);
                true
            }
            Scanned::Lightning(invoice) => {
                self.message = None;
                self.lightning = Some(invoice);
                true
            }
            Scanned::Credits(_) => {
                self.message = Some(
                    "That is a Credits address or code. Pay it from the Pay screen.".to_owned(),
                );
                true
            }
            Scanned::Unknown => false,
            _ => false,
        }
    }

    fn fill(&mut self, request: PaymentRequest) {
        self.message = None;
        if !request.offered_at_launch() {
            self.message = Some(
                "This wallet offers Bitcoin and Litecoin. Other coins are not available yet."
                    .to_owned(),
            );
            return;
        }
        let asset = request
            .asset
            .or_else(|| request.chain.map(ChainId::native_asset));
        let Some(asset) = asset else {
            self.message = Some(
                "This wallet offers Bitcoin and Litecoin. Other coins are not available yet."
                    .to_owned(),
            );
            return;
        };
        self.asset = Some(asset);
        self.mode = 1;
        self.to = request.recipient;
        if let Some(units) = request.amount {
            self.amount = format_units(units, asset.decimals());
            self.send_all = false;
        }
        if let Some(tag) = request.destination_tag {
            self.tag = tag.to_string();
        }
        if let Some(memo) = request.memo {
            self.memo = memo;
        }
        self.references = request.references;
        self.requested_by = [request.label, request.message]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(": ");
    }

    fn clear_form(&mut self) {
        self.to.clear();
        self.amount.clear();
        self.tag.clear();
        self.memo.clear();
        self.send_all = false;
        self.references.clear();
        self.requested_by.clear();
        self.checked_form.clear();
    }

    fn form_key(&self, asset: ExternalAsset) -> String {
        format!(
            "{:?}|{}|{}|{}|{}|{}",
            asset, self.to, self.amount, self.tag, self.memo, self.send_all
        )
    }
}

/// An amount, or dots while figures are hidden.
fn shown(cx: &Cx, text: String) -> String {
    if cx.snap.hide_figures {
        String::from("••••")
    } else {
        text
    }
}

fn short(address: &str) -> String {
    let n = address.chars().count();
    if n <= 20 {
        return address.to_owned();
    }
    let head: String = address.chars().take(10).collect();
    let tail: String = address.chars().skip(n - 6).collect();
    format!("{head}…{tail}")
}

/// The line for Home: how many assets are held and what they are worth.
pub fn home_summary(hide: bool) -> (String, String) {
    let view = engine().view();
    if !view.enabled {
        return (
            String::from(
                "Bitcoin and Litecoin, off until you turn them on. Other coins are not available yet.",
            ),
            String::new(),
        );
    }
    let held = view
        .holdings
        .iter()
        .filter(|h| h.units.is_some_and(|u| u > 0))
        .count();
    let sub = match held {
        0 => String::from("Nothing held yet"),
        1 => String::from("1 asset"),
        n => format!("{n} assets"),
    };
    let value = match view.total_cents() {
        Some(_) if hide => String::from("••••"),
        Some(cents) if held > 0 => view.fiat(cents),
        _ => String::new(),
    };
    (sub, value)
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ExternalUi) {
    let th = cx.th;
    let view = engine().view();
    kit::page_header(ui, &th, "Other assets", Screen::OtherAssets.blurb(), |_| {});
    if cx.snap.seed_outdated {
        let _ = Banner::warning("Move to your new wallet first.")
            .message("This wallet's recovery phrase was made by an earlier version and can be guessed, so it gets no addresses on other chains.")
            .show(ui, &th);
        return;
    }
    if !view.unlocked {
        st.scrub_secrets();
        kit::note(ui, &th, "Unlock your wallet to see your other assets.");
        return;
    }
    debug_assert_eq!(view.network, external_network(cx.snap.active_mode));
    if let Some(m) = &st.message {
        let _ = Banner::warning(m).show(ui, &th);
        ui.add_space(space::SM);
    }
    if !view.enabled {
        kit::plain_card(ui, &th, |ui| {
            ui.label(
                TextRole::Title2
                    .text("Hold other assets with the same recovery phrase")
                    .color(th.pal.text),
            );
            kit::para(
                ui,
                &th,
                "Bitcoin and Litecoin. Only you hold the keys, and your recovery phrase restores them. Other coins are not available yet.",
            );
            let _ = Banner::info("Turning this on asks public servers for your balances.")
                .message("They can see your Bitcoin address and where you connect from. You can point Bitcoin at your own server instead, below.")
                .show(ui, &th);
            ui.add_space(space::SM);
            if Button::primary("Turn on").show(ui, &th).clicked() {
                cx.send(UserCommand::External(Action::SetEnabled(true)));
            }
        });
        servers(ui, cx, st, &view);
        return;
    }

    kit::split(
        ui,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, st)| {
            holdings(ui, cx, st, &view);
            pending(ui, cx, &view);
        },
        |ui, (cx, st)| match st.asset {
            Some(asset) => one_asset(ui, cx, st, &view, asset),
            None => {
                kit::plain_card(ui, &cx.th, |ui| {
                    kit::note(
                        ui,
                        &cx.th,
                        "Choose an asset to see its address or send it. You can also paste an address or payment request here.",
                    );
                    paste_box(ui, cx, st, &view);
                });
            }
        },
    );
    kit::split(
        ui,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, st)| {
            money(ui, cx, st, &view);
            servers(ui, cx, st, &view);
        },
        |ui, (cx, st)| {
            tax(ui, cx, st, &view);
            export(ui, cx, st, &view);
        },
    );
}

/// A box that takes a pasted address or payment request and opens the right asset's Send.
fn paste_box(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View) {
    let th = cx.th;
    let r = TextField::new("Address or payment request", &mut st.to)
        .hint("bitcoin:…, ethereum:…, solana:…, an XRP address")
        .mono()
        .show(ui, &th);
    if r.changed() && !st.to.trim().is_empty() {
        let text = std::mem::take(&mut st.to);
        if !st.accept_code(&text, view) {
            st.to = text;
        }
    }
}

fn holdings(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View) {
    let th = cx.th;
    kit::plain_card(ui, &th, |ui| {
        let practice = view.network == xcr_multichain::Network::Practice;
        let (caption, total) = match view.total_cents() {
            _ if practice => ("Practice network", String::from("Test coins")),
            Some(cents) => ("Value of other assets", shown(cx, view.fiat(cents))),
            None => ("Value of other assets", String::from("\u{2014}")),
        };
        ui.label(TextRole::Caption.text(caption).color(th.pal.text_muted));
        ui.label(TextRole::Title1.text(total).color(th.pal.text));
        if practice {
            kit::note(
                ui,
                &th,
                "These are test coins on Bitcoin's test network. They have no value.",
            );
        }
        kit::button_row(ui, |ui| {
            if kit::secondary(ui, &th, Icon::Refresh, "Refresh").clicked() {
                cx.send(UserCommand::External(Action::Refresh));
            }
        });
    });
    kit::card(ui, &th, "Assets", |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for h in &view.holdings {
            let chain = view.chain(h.asset.chain());
            let failed = chain.and_then(|c| c.error.as_ref());
            let label = asset_label(h.asset, view.network);
            let sub = match failed {
                Some(_) => String::from("Couldn't update. Showing the last balance."),
                None => h.asset.chain().display_name(view.network).to_owned(),
            };
            let units = match h.units {
                Some(u) => shown(cx, amount_text(h.asset, u)),
                None if failed.is_some() => String::from("—"),
                None => String::from("…"),
            };
            let fiat = h
                .cents
                .filter(|_| h.units.is_some_and(|u| u > 0))
                .map(|c| shown(cx, view.fiat(c)));
            let mut row = ListRow::new(&label)
                .avatar(Avatar::Token(h.asset.ticker().to_owned()))
                .subtitle(&sub)
                .value(&units);
            if let Some(f) = &fiat {
                row = row.detail(f);
            }
            if row.show(ui, &th).clicked() && st.asset != Some(h.asset) {
                st.clear_form();
                st.asset = Some(h.asset);
                cx.send(UserCommand::External(Action::DropQuote));
            }
        }
    });
}

fn pending(ui: &mut egui::Ui, cx: &Cx, view: &View) {
    if view.pending.is_empty() {
        return;
    }
    let th = cx.th;
    kit::card(ui, &th, "On the way", |ui| {
        for p in &view.pending {
            let what = shown(cx, amount_text(p.asset, p.amount));
            let title = format!("Sending {what}");
            let sub = format!("To {}", short(&p.recipient));
            let _ = ListRow::new(&title)
                .avatar(Avatar::Icon(Icon::Pending, Tone::Info))
                .subtitle(&sub)
                .static_row()
                .show(ui, &th);
            kit::note(
                ui,
                &th,
                if p.unacknowledged {
                    "The network hasn't confirmed receiving it. The wallet is checking. Don't send it again yet."
                } else {
                    "Waiting for the network to confirm."
                },
            );
            kit::copy_field(ui, &th, "Transaction", &p.tx_id, true);
            // A way out for a payment the network never confirms (a fee set too low that
            // was dropped): after an hour, the owner may stop waiting.
            if !p.unacknowledged && kit::now_unix().saturating_sub(p.sent_unix) > 3600 {
                kit::note(
                    ui,
                    &th,
                    "Still not confirmed after an hour. If you stop waiting, it is taken out of your history; should it confirm later, your balance will still be right.",
                );
                if kit::tertiary(ui, &th, "Stop waiting for this payment").clicked() {
                    cx.send(UserCommand::External(Action::ForgetPending {
                        tx_id: p.tx_id.clone(),
                    }));
                }
            }
        }
    });
}

fn one_asset(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View, asset: ExternalAsset) {
    let th = cx.th;
    let chain = asset.chain();
    let label = asset_label(asset, view.network);
    let holding = view.holding(asset);
    let units = holding.and_then(|h| h.units);
    kit::plain_card(ui, &th, |ui| {
        ui.label(TextRole::Caption.text(&label).color(th.pal.text_muted));
        let balance = match units {
            Some(u) => shown(cx, amount_text(asset, u)),
            None => String::from("…"),
        };
        ui.label(TextRole::Title1.text(balance).color(th.pal.text));
        if let Some(c) = holding
            .and_then(|h| h.cents)
            .filter(|_| units.is_some_and(|u| u > 0))
        {
            kit::note(ui, &th, &shown(cx, view.fiat(c)));
        }
        if let Some(c) = view.chain(chain) {
            if asset.is_native() && c.unconfirmed > 0 {
                kit::note(
                    ui,
                    &th,
                    &format!(
                        "{} of it is still waiting for its first confirmation.",
                        shown(cx, amount_text(asset, c.unconfirmed))
                    ),
                );
            }
            if asset.is_native() && c.locked > 0 {
                kit::note(
                    ui,
                    &th,
                    &format!(
                        "{} of it is the reserve the XRP Ledger makes every account keep. It can't be sent.",
                        amount_text(asset, c.locked)
                    ),
                );
            }
            if let Some(e) = &c.error {
                let _ = Banner::warning("Couldn't update just now.")
                    .message(&format!("{e}. It will try again by itself."))
                    .show(ui, &th);
            }
        }
        ui.add_space(space::XS);
        let _ = kit::segments(ui, &th, &mut st.mode, &["Receive", "Send"]);
    });
    if st.mode == 0 {
        receive(ui, cx, st, view, asset);
    } else {
        send(ui, cx, st, view, asset);
    }
}

fn receive(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View, asset: ExternalAsset) {
    let th = cx.th;
    let chain = asset.chain();
    let chain_name = chain.display_name(view.network);
    let address = view
        .chain(chain)
        .map(|c| c.address.clone())
        .unwrap_or_default();
    if st.qr.as_ref().is_none_or(|(p, _)| *p != address) {
        st.qr = xcr_sdk::QrCode::encode_str(&address)
            .ok()
            .map(|q| (address.clone(), q));
    }
    kit::card(ui, &th, &format!("Receive {}", asset.ticker()), |ui| {
        ui.vertical_centered(|ui| {
            xcr_ui::qr(
                ui,
                st.qr.as_ref().map(|(_, c)| c),
                200.0,
                th.pal.border,
                xcr_ui::radius::CARD,
            );
        });
        ui.add_space(space::XS);
        kit::copy_field(ui, &th, "Your address", &address, true);
        let _ = Banner::warning(&format!(
            "Send only {} on {chain_name} to this address.",
            asset.ticker()
        ))
        .message("Anything else sent here, or sent on another network, may be lost.")
        .show(ui, &th);
        match chain {
            ChainId::Bitcoin | ChainId::Litecoin => {
                kit::note(
                    ui,
                    &th,
                    "A fresh address is shown after each payment arrives, for privacy. Earlier ones keep working.",
                );
            }
            _ => {}
        }
    });
}

fn send(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View, asset: ExternalAsset) {
    let th = cx.th;
    let chain = asset.chain();
    let units = view.holding(asset).and_then(|h| h.units);
    let sending = matches!(view.quote, QuoteState::Sending);
    // Once a payment has gone, the form is done with.
    if st.was_sending && matches!(view.quote, QuoteState::None) {
        st.clear_form();
    }
    st.was_sending = sending;

    kit::card(
        ui,
        &th,
        &format!("Send {}", asset_label(asset, view.network)),
        |ui| {
            if !st.requested_by.is_empty() {
                kit::note(ui, &th, &format!("Requested by {}", st.requested_by));
            }
            let hint = format!(
                "{} address or payment request",
                chain.display_name(view.network)
            );
            let to = TextField::new("To", &mut st.to)
                .hint(&hint)
                .mono()
                .show(ui, &th);
            // A pasted payment request fills the form in (and may change the asset).
            if to.changed() && st.to.contains(':') {
                let text = st.to.clone();
                if let Scanned::Payment(request) = classify(&text, view.network) {
                    st.fill(request);
                }
            }
            let typed = st.amount.trim().to_owned();
            let parsed = parse_units(&typed, asset.decimals());
            let amount_error = (!st.send_all && !typed.is_empty() && parsed.is_none_or(|u| u == 0))
                .then(|| {
                    format!(
                        "Enter an amount like 5 or 0.25 (up to {} decimal places)",
                        asset.decimals()
                    )
                });
            let available = match units {
                Some(u) => shown(cx, amount_text(asset, u)),
                None => String::from("…"),
            };
            let before = st.amount.clone();
            let amt = AmountInput::new("Amount", &mut st.amount, asset.ticker())
                .max()
                .available(&available)
                .error(amount_error.as_deref())
                .show(ui, &th);
            if amt.max_clicked {
                // Everything that can be sent: the engine works out what is left after the fee.
                st.send_all = true;
                st.amount = units
                    .map(|u| format_units(u, asset.decimals()))
                    .unwrap_or_default();
            } else if st.amount != before {
                st.send_all = false;
            }
            if st.send_all {
                kit::note(
                    ui,
                    &th,
                    "Sending everything: the exact amount is worked out after the fee and shown before you confirm.",
                );
            }
            let key = st.form_key(asset);
            if !st.checked_form.is_empty()
                && st.checked_form != key
                && !matches!(view.quote, QuoteState::None | QuoteState::Sending)
            {
                st.checked_form.clear();
                cx.send(UserCommand::External(Action::DropQuote));
            }
            let parsed = parse_units(st.amount.trim(), asset.decimals());
            let waiting = matches!(view.quote, QuoteState::Working | QuoteState::Sending);
            let blocked = if st.to.trim().is_empty() {
                Some("Enter who to pay")
            } else if !(st.send_all || parsed.is_some_and(|u| u > 0)) {
                Some("Enter an amount")
            } else if waiting {
                Some("Please wait…")
            } else {
                None
            };
            let already = matches!(view.quote, QuoteState::Ready(_)) && st.checked_form == key;
            if !already
                && Button::primary("Review")
                    .blocked(blocked)
                    .full_width()
                    .show(ui, &th)
                    .clicked()
                && blocked.is_none()
            {
                let amount = match (st.send_all, parsed) {
                    (true, _) => Some(Amount::All),
                    (false, Some(u)) => Some(Amount::Exact(u)),
                    (false, None) => None,
                };
                if let Some(amount) = amount {
                    let mut request = SendRequest::new(asset, &st.to, amount);
                    request.destination_tag = st.tag.trim().parse().ok();
                    let memo = st.memo.trim().to_owned();
                    request.memo = (!memo.is_empty()).then(|| memo.clone());
                    request.references = st.references.clone();
                    st.checked_form = key;
                    cx.send(UserCommand::External(Action::Quote { request, memo }));
                }
            }
            ui.add_space(space::XS);
            match &view.quote {
                QuoteState::None => {}
                QuoteState::Working => {
                    kit::note(ui, &th, "Checking the network fee…");
                }
                QuoteState::Sending => {
                    kit::note(ui, &th, "Sending…");
                }
                QuoteState::Failed(why) => {
                    kit::status_line(ui, &th, Tone::Danger, Icon::Failed, why);
                }
                QuoteState::Ready(q) if q.quote.asset == asset => checked(ui, cx, st, view, q),
                QuoteState::Ready(_) => {}
                _ => {}
            }
        },
    );
}

/// The fee check's result, and the way into the review window that signs it.
fn checked(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View, q: &QuoteView) {
    let th = cx.th;
    let quote = &q.quote;
    let with_fiat = |text: String, cents: Option<u64>| match cents {
        Some(c) => format!("{text} (about {})", view.fiat(c)),
        None => text,
    };
    let extra = quote.extra_cost.map_or(0, |(u, _)| u);
    let they_get = with_fiat(amount_text(quote.asset, quote.amount), q.amount_cents);
    let fee = with_fiat(
        amount_text(quote.fee_asset, quote.fee),
        q.fee_cents.filter(|_| extra == 0),
    );
    kit::divider(ui, &th);
    kit::kv(ui, &th, "They get", &shown(cx, they_get.clone()));
    kit::kv(ui, &th, "Network fee", &fee);
    if let Some(w) = &q.fee_warning {
        let _ = Banner::warning(w).show(ui, &th);
    }
    if kit::now_unix() > quote.expires_unix {
        kit::note(ui, &th, "Fees have moved on since this check.");
        if Button::primary("Check again").show(ui, &th).clicked() {
            st.checked_form.clear();
            cx.send(UserCommand::External(Action::DropQuote));
        }
        return;
    }
    ui.ctx().request_repaint_after(Duration::from_secs(1));
    kit::button_row(ui, |ui| {
        if Button::primary("Review and send").show(ui, &th).clicked() {
            let mut r = Review::new(
                "Check before you send",
                format!("Send {}", amount_text(quote.asset, quote.amount)),
                UserCommand::External(Action::ConfirmSend),
            )
            .summary(format!(
                "You send {} on {}.",
                amount_text(quote.asset, quote.amount),
                quote.asset.chain().display_name(view.network)
            ))
            .detail("Payments on other chains can't be cancelled or reversed. Check the address and the network.")
            .address("To", quote.recipient.clone())
            .line("They get", they_get)
            .line("Network", quote.asset.chain().display_name(view.network))
            .line("Network fee", fee.clone());
            if let Some(tag) = quote.destination_tag {
                r = r.line("Destination tag", tag.to_string());
            }
            if quote.max_fee > quote.fee {
                r = r.line("Fee at most", amount_text(quote.fee_asset, quote.max_fee));
            }
            if let Some((units, what)) = quote.extra_cost {
                r = r.line(
                    "One-off cost",
                    with_fiat(amount_text(quote.fee_asset, units), q.fee_cents),
                );
                r = r.warn(format!("{what}. Its value is shown together with the fee."));
            }
            if !q.memo.is_empty() {
                r = r.line("Note", q.memo.clone());
            }
            if q.amount_cents.is_none() {
                r = r.warn("No price is available right now, so this payment will be recorded without a local-currency value.");
            }
            if let Some(w) = &q.fee_warning {
                r = r.warn_first(w.clone()).require_hold();
            }
            review::request(ui.ctx(), r);
        }
        if kit::tertiary(ui, &th, "Cancel").clicked() {
            st.checked_form.clear();
            cx.send(UserCommand::External(Action::DropQuote));
        }
    });
}

fn money(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View) {
    let th = cx.th;
    kit::card(ui, &th, "Local currency and prices", |ui| {
        let mut on = view.enabled;
        if kit::toggle_row(
            ui,
            &th,
            &mut on,
            "Other assets",
            "While this is off, the wallet asks no server about these chains.",
        )
        .changed()
        {
            cx.send(UserCommand::External(Action::SetEnabled(on)));
        }
        kit::divider(ui, &th);
        kit::subheading(ui, &th, "Currency");
        let mut sel = FIAT_CURRENCIES
            .iter()
            .position(|c| *c == view.currency)
            .unwrap_or(0);
        if kit::segments(ui, &th, &mut sel, &FIAT_CURRENCIES).changed() {
            cx.send(UserCommand::External(Action::SetCurrency(
                FIAT_CURRENCIES[sel].to_owned(),
            )));
        }
        kit::subheading(ui, &th, "Prices from");
        let custom = matches!(view.rate_source, RateSource::Custom(_)) || !st.rates_url.is_empty();
        let mut sel = match (&view.rate_source, custom) {
            (_, true) => 3,
            (RateSource::CoinGecko, _) => 1,
            (RateSource::Off, _) => 2,
            _ => 0,
        };
        let options = ["Coinbase", "CoinGecko", "No prices", "My own server"];
        if kit::segments(ui, &th, &mut sel, &options).changed() {
            st.rates_url.clear();
            match sel {
                0 => cx.send(UserCommand::External(Action::SetRateSource(
                    RateSource::Coinbase,
                ))),
                1 => cx.send(UserCommand::External(Action::SetRateSource(
                    RateSource::CoinGecko,
                ))),
                2 => cx.send(UserCommand::External(Action::SetRateSource(
                    RateSource::Off,
                ))),
                _ => st.rates_url = String::from("https://"),
            }
        }
        if sel == 3 {
            if st.rates_url.is_empty()
                && let RateSource::Custom(url) = &view.rate_source
            {
                st.rates_url = url.clone();
            }
            let _ = TextField::new("Price server address", &mut st.rates_url)
                .helper("It is asked for one asset at a time and must answer in Coinbase's exchange-rates format.")
                .mono()
                .show(ui, &th);
            if kit::secondary(ui, &th, Icon::Check, "Use this server").clicked() {
                cx.send(UserCommand::External(Action::SetRateSource(
                    RateSource::Custom(st.rates_url.trim().to_owned()),
                )));
            }
        }
        kit::note(
            ui,
            &th,
            "Prices value your balances and are saved with each payment for your tax records. The price source sees which assets you ask about, not your addresses.",
        );
    });
}

/// A drop-down of the chains. Returns `true` when the choice changed.
fn chain_picker(ui: &mut egui::Ui, id: &str, view: &View, current: &mut Option<ChainId>) -> bool {
    let before = *current;
    let shown = current.map_or("Choose a network", |c| c.display_name(view.network));
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            for c in &view.chains {
                ui.selectable_value(current, Some(c.chain), c.chain.display_name(view.network));
            }
        });
    *current != before
}

fn servers(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View) {
    let th = cx.th;
    kit::card(ui, &th, "Servers", |ui| {
        kit::note(
            ui,
            &th,
            "Balances and payments go through public Bitcoin and Litecoin servers. To keep your address to yourself, point each coin at your own node.",
        );
        if chain_picker(ui, "ext_node", view, &mut st.node_chain) {
            st.node_url = st
                .node_chain
                .and_then(|c| view.endpoints.override_for(c, view.network))
                .unwrap_or_default()
                .to_owned();
        }
        let Some(chain) = st.node_chain else { return };
        let own = view.endpoints.override_for(chain, view.network);
        let usual = defaults(chain, view.network).join(", ");
        kit::kv(ui, &th, "In use", own.unwrap_or(&usual));
        let kind = "An Esplora server address";
        let _ = TextField::new("Your own server", &mut st.node_url)
            .hint("https://")
            .helper(kind)
            .mono()
            .show(ui, &th);
        kit::button_row(ui, |ui| {
            if kit::secondary(ui, &th, Icon::Check, "Use my server").clicked()
                && !st.node_url.trim().is_empty()
            {
                cx.send(UserCommand::External(Action::SetEndpoint {
                    chain,
                    url: st.node_url.trim().to_owned(),
                }));
            }
            if own.is_some() && kit::tertiary(ui, &th, "Go back to the usual servers").clicked() {
                st.node_url.clear();
                cx.send(UserCommand::External(Action::SetEndpoint {
                    chain,
                    url: String::new(),
                }));
            }
        });
    });
}

fn tax(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View) {
    let th = cx.th;
    kit::card(ui, &th, "Tax records", |ui| {
        kit::note(
            ui,
            &th,
            &format!(
                "Every payment on other chains is kept on this computer, encrypted, with its value in your currency at the time: {} so far. Nothing is sent anywhere.",
                match view.history_len {
                    1 => String::from("1 record"),
                    n => format!("{n} records"),
                }
            ),
        );
        kit::subheading(ui, &th, "Dates and tax years on the clock of");
        let mut clock = view.tax_clock;
        egui::ComboBox::from_id_salt("ext_clock")
            .selected_text(clock.label())
            .show_ui(ui, |ui| {
                for c in TaxClock::ALL {
                    ui.selectable_value(&mut clock, c, c.label());
                }
            });
        if clock != view.tax_clock {
            cx.send(UserCommand::External(Action::SetTaxClock(clock)));
            st.exported = None;
        }
        ui.add_space(space::XS);
        let options = [
            "This financial year",
            "Last financial year",
            "This calendar year",
            "Everything",
        ];
        if kit::segments(ui, &th, &mut st.span, &options).changed() {
            st.exported = None;
        }
        let now = kit::now_unix();
        let period = match (st.span, TaxPeriod::financial_year_of(now, view.tax_clock)) {
            (0, p) => p,
            (1, TaxPeriod::AustralianFinancialYear(y)) => TaxPeriod::AustralianFinancialYear(y - 1),
            (2, _) => TaxPeriod::CalendarYear(view.tax_clock.local(now).0),
            _ => TaxPeriod::All,
        };
        kit::note(ui, &th, &format!("Covers {}.", period.label()));
        let copied = st
            .exported
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(4));
        let label = match copied {
            Some((_, 1)) => String::from("Copied 1 record"),
            Some((_, n)) => format!("Copied {n} records"),
            None => String::from("Copy tax records"),
        };
        if kit::secondary(ui, &th, Icon::Copy, &label).clicked() {
            let (csv, rows) = engine().tax_csv(period);
            ui.ctx().copy_text(csv);
            st.exported = Some((Instant::now(), rows));
            ui.ctx().request_repaint_after(Duration::from_secs(4));
        }
        kit::note(
            ui,
            &th,
            "Paste it into a spreadsheet or give it to your accountant. Money that arrived while the app was closed is listed without a value; look up the price for the day it arrived.",
        );
    });
}

fn export(ui: &mut egui::Ui, cx: &Cx, st: &mut ExternalUi, view: &View) {
    let th = cx.th;
    kit::card(ui, &th, "Use these funds in another wallet", |ui| {
        kit::note(
            ui,
            &th,
            "Your recovery phrase restores everything in this app. Other apps can't read it, so Bitcoin has a key in the form other Bitcoin wallets import. You are never locked in.",
        );
        if chain_picker(ui, "ext_export", view, &mut st.export_chain) {
            st.scrub_secrets();
        }
        let Some(chain) = st.export_chain else { return };
        match &st.export {
            None => {
                if st.ask_export_password {
                    let err = st
                        .export_password_wrong
                        .then_some("That password didn't match this wallet.");
                    let resp = TextField::new("Wallet password", &mut st.export_password)
                        .id_salt("reveal_external_key_password")
                        .password()
                        .error(err)
                        .show(ui, &th);
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.add_space(space::XS);
                    kit::button_row(ui, |ui| {
                        let can = !st.export_password.is_empty();
                        if Button::primary("Confirm")
                            .compact()
                            .blocked((!can).then_some("Enter your password"))
                            .show(ui, &th)
                            .clicked()
                            || (enter && can)
                        {
                            if cx.host.secrets.verify_passphrase(&st.export_password) {
                                st.export = engine().export_keys(chain);
                                st.ask_export_password = false;
                                st.export_password_wrong = false;
                            } else {
                                st.export_password_wrong = true;
                            }
                            crate::recovery::scrub(&mut st.export_password);
                        }
                        if Button::tertiary("Cancel").compact().show(ui, &th).clicked() {
                            st.ask_export_password = false;
                            st.export_password_wrong = false;
                            crate::recovery::scrub(&mut st.export_password);
                        }
                    });
                } else if kit::secondary(ui, &th, Icon::Key, "Show the key").clicked() {
                    if cx.snap.encrypted_on_disk {
                        st.ask_export_password = true;
                        st.export_password_wrong = false;
                    } else {
                        st.export = engine().export_keys(chain);
                    }
                }
            }
            Some(key) => {
                let _ = Banner::danger("Anyone with this key can take these funds.")
                    .message("Make sure nobody can see your screen. Never type it into a website.")
                    .show(ui, &th);
                kit::copy_secret_field(ui, &th, key.format, &key.secret, true);
                if let Some(extra) = &key.extra {
                    kit::copy_secret_field(ui, &th, key.extra_label, extra, true);
                }
                kit::note(ui, &th, key.note);
                if kit::secondary(ui, &th, Icon::Hide, "Hide").clicked() {
                    st.scrub_secrets();
                }
            }
        }
    });
}
