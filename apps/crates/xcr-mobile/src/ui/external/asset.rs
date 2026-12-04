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

//! One asset on another chain: its balance, the address to receive at, and sending with the
//! fee checked and shown before anything is signed.

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_multichain::app::{Action, QuoteState, QuoteView, View, amount_text, asset_label};
use xcr_multichain::wallet::{Amount, SendRequest};
use xcr_multichain::{ChainId, ExternalAsset, format_units, parse_units};
use xcr_ui::{Button, Card, Icon, TextField, TextRole};

use super::{Mode, Page, State, shown};
use crate::core::{Controller, Snapshot, now_secs};
use crate::ui::sheet::hold_to_confirm;
use crate::ui::theme::Palette;
use crate::ui::widgets::{self, Tone};

#[allow(clippy::too_many_arguments)]
pub(super) fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    view: &View,
    asset: ExternalAsset,
) {
    let theme = widgets::th(ui, pal);
    let chain = asset.chain();
    let chain_name = chain.display_name(view.network);
    let label = asset_label(asset, view.network);
    let holding = view.holding(asset);
    let units = holding.and_then(|h| h.units);
    let chain_view = view.chain(chain);

    if widgets::pill_icon(ui, pal, Icon::Back, "All assets").clicked() {
        st.page = Page::List;
        return;
    }

    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        ui.label(TextRole::Caption.text(&label).color(pal.text_muted));
        let balance = match units {
            Some(u) => shown(snap, amount_text(asset, u)),
            None => String::from("…"),
        };
        ui.label(TextRole::Title1.text(balance).color(pal.text));
        if let Some(c) = holding
            .and_then(|h| h.cents)
            .filter(|_| units.is_some_and(|u| u > 0))
        {
            ui.label(
                TextRole::Body
                    .text(shown(snap, view.fiat(c)))
                    .color(pal.text_muted),
            );
        }
        if let Some(c) = chain_view {
            if asset.is_native() && c.unconfirmed > 0 {
                widgets::note(
                    ui,
                    pal,
                    &format!(
                        "{} of it is still waiting for its first confirmation.",
                        shown(snap, amount_text(asset, c.unconfirmed))
                    ),
                );
            }
            if asset.is_native() && c.locked > 0 {
                widgets::note(
                    ui,
                    pal,
                    &format!(
                        "{} of it is the reserve the XRP Ledger makes every account keep. It can't be sent.",
                        amount_text(asset, c.locked)
                    ),
                );
            }
            if let Some(e) = &c.error {
                widgets::callout(
                    ui,
                    pal,
                    Tone::Warning,
                    &format!("Couldn't update just now: {e}. It will try again by itself."),
                );
            }
        }
        widgets::segmented(
            ui,
            pal,
            &mut st.mode,
            &[(Mode::Receive, "Receive"), (Mode::Send, "Send")],
        );
    });

    match st.mode {
        Mode::Receive => receive(ui, pal, st, view, asset, chain_name),
        Mode::Send => send(ui, pal, snap, ctrl, st, view, asset),
    }
}

fn receive(
    ui: &mut Ui,
    pal: &Palette,
    st: &mut State,
    view: &View,
    asset: ExternalAsset,
    chain_name: &str,
) {
    let theme = widgets::th(ui, pal);
    let address = view
        .chain(asset.chain())
        .map(|c| c.address.clone())
        .unwrap_or_default();
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        if st.qr.as_ref().is_none_or(|(p, _)| *p != address) {
            st.qr = xcr_sdk::QrCode::encode_str(&address)
                .ok()
                .map(|q| (address.clone(), q));
        }
        ui.vertical_centered(|ui| {
            let size = ui.available_width().min(240.0);
            widgets::qr(ui, st.qr.as_ref().map(|(_, q)| q), size, pal.border);
        });
        let copied = st
            .copied_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
        let copy = Button::primary(if copied { "Copied" } else { "Copy address" })
            .icon(if copied { Icon::Check } else { Icon::Copy })
            .full_width()
            .show(ui, &theme);
        if copy.clicked() {
            ui.ctx().copy_text(address.clone());
            st.copied_at = Some(Instant::now());
            ui.ctx().request_repaint_after(Duration::from_secs(2));
        }
        widgets::address_groups(ui, pal, &address);
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            &format!(
                "Send only {} on {chain_name} to this address. Anything else sent here, or sent on another network, may be lost.",
                asset.ticker()
            ),
        );
        match asset.chain() {
            ChainId::Bitcoin | ChainId::Litecoin => widgets::note(
                ui,
                pal,
                "A fresh address is shown after each payment arrives, for privacy. Earlier ones keep working.",
            ),
            ChainId::Xrpl => widgets::note(
                ui,
                pal,
                "No destination tag is needed. A new XRP address must first receive at least the ledger's reserve before it can hold anything.",
            ),
            ChainId::Solana if !asset.is_native() => widgets::note(
                ui,
                pal,
                "Senders use this same Solana address for your tokens.",
            ),
            _ => {}
        }
    });
}

/// The form's fields in one string, to tell when it was edited after a fee check.
fn form_key(st: &State, asset: ExternalAsset) -> String {
    format!(
        "{:?}|{}|{}|{}|{}|{}",
        asset, st.to, st.amount, st.tag, st.memo, st.send_all
    )
}

#[allow(clippy::too_many_arguments)]
fn send(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    view: &View,
    asset: ExternalAsset,
) {
    let theme = widgets::th(ui, pal);
    let engine = ctrl.external();
    let chain = asset.chain();
    let units = view.holding(asset).and_then(|h| h.units);
    let sending = matches!(view.quote, QuoteState::Sending);
    // Once a payment has gone, the form is done with.
    if st.was_sending && matches!(view.quote, QuoteState::None) {
        st.clear_form();
    }
    st.was_sending = sending;

    let mut check = false;
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        if !st.requested_by.is_empty() {
            widgets::note(ui, pal, &format!("Requested by {}", st.requested_by));
        }
        let _ = TextField::new("To", &mut st.to)
            .hint(&format!(
                "{} address",
                chain.display_name(view.network)
            ))
            .mono()
            .show(ui, &theme);
        ui.horizontal(|ui| {
            if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
                st.paste_requested = true;
            }
            if st.can_scan && widgets::pill_icon(ui, pal, Icon::Scan, "Scan QR code").clicked() {
                st.scan_requested = true;
            }
        });

        let typed = st.amount.trim();
        let parsed = parse_units(typed, asset.decimals());
        let amount_error = (!st.send_all && !typed.is_empty() && parsed.is_none_or(|u| u == 0))
            .then(|| format!("Enter an amount like 5 or 0.25 (up to {} decimal places)", asset.decimals()));
        let available = match units {
            Some(u) => format!("Available: {}", shown(snap, amount_text(asset, u))),
            None => String::from("Reading your balance…"),
        };
        let before = st.amount.clone();
        let (_, max) = widgets::amount_full(
            ui,
            pal,
            "Amount",
            &mut st.amount,
            asset.ticker(),
            &available,
            amount_error.as_deref(),
            units.is_some_and(|u| u > 0),
        );
        if max {
            // Everything that can be sent: the engine works out what is left after the fee.
            st.send_all = true;
            st.amount = units
                .map(|u| format_units(u, asset.decimals()))
                .unwrap_or_default();
        } else if st.amount != before {
            st.send_all = false;
        }
        if st.send_all {
            widgets::note(
                ui,
                pal,
                "Sending everything: the exact amount is worked out after the fee and shown before you confirm.",
            );
        }

        let mut tag_error = None;
        if chain == ChainId::Xrpl {
            let t = st.tag.trim();
            tag_error = (!t.is_empty() && t.parse::<u32>().is_err())
                .then_some("A destination tag is a whole number");
            let _ = TextField::new("Destination tag (if the recipient gave you one)", &mut st.tag)
                .hint("Exchanges usually need one")
                .error(tag_error)
                .show(ui, &theme);
        }
        if matches!(chain, ChainId::Xrpl | ChainId::Solana) {
            let _ = TextField::new("Note for the recipient (optional)", &mut st.memo)
                .helper("Anyone can read it on the network.")
                .show(ui, &theme);
        }

        let key = form_key(st, asset);
        if !st.checked_form.is_empty()
            && st.checked_form != key
            && !matches!(view.quote, QuoteState::None | QuoteState::Sending)
        {
            st.checked_form.clear();
            engine.act(Action::DropQuote);
        }

        let ready = !st.to.trim().is_empty()
            && (st.send_all || parsed.is_some_and(|u| u > 0))
            && tag_error.is_none();
        let waiting = matches!(view.quote, QuoteState::Working | QuoteState::Sending);
        let label = if st.to.trim().is_empty() {
            "Enter who to pay"
        } else if !ready {
            "Enter an amount"
        } else if waiting {
            "Please wait…"
        } else {
            "Review"
        };
        let already = matches!(view.quote, QuoteState::Ready(_)) && st.checked_form == key;
        if !already && widgets::primary(ui, pal, label, ready && !waiting).clicked() {
            check = true;
        }
    });

    if check {
        let amount = match (st.send_all, parse_units(st.amount.trim(), asset.decimals())) {
            (true, _) => Amount::All,
            (false, Some(u)) => Amount::Exact(u),
            (false, None) => return,
        };
        let mut request = SendRequest::new(asset, &st.to, amount);
        request.destination_tag = st.tag.trim().parse().ok();
        let memo = st.memo.trim().to_owned();
        request.memo = (!memo.is_empty()).then(|| memo.clone());
        request.references = st.references.clone();
        st.checked_form = form_key(st, asset);
        engine.act(Action::Quote { request, memo });
    }

    match &view.quote {
        QuoteState::None => {}
        QuoteState::Working => widgets::note(ui, pal, "Checking the network fee…"),
        QuoteState::Sending => widgets::note(ui, pal, "Sending…"),
        QuoteState::Failed(why) => widgets::error(ui, pal, why),
        QuoteState::Ready(q) if q.quote.asset == asset => {
            review(ui, pal, snap, ctrl, st, view, q);
        }
        QuoteState::Ready(_) => {}
    }
}

/// The review card: exactly what will be signed, what it costs, and the hold to confirm.
fn review(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    view: &View,
    q: &QuoteView,
) {
    let theme = widgets::th(ui, pal);
    let engine = ctrl.external();
    let quote = &q.quote;
    let with_fiat = |text: String, cents: Option<u64>| match cents {
        Some(c) => format!("{text} (about {})", view.fiat(c)),
        None => text,
    };
    let _ = Card::new().title("Check before you send").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::label(ui, pal, "To");
        widgets::address_groups(ui, pal, &quote.recipient);
        if let Some(tag) = quote.destination_tag {
            widgets::kv(ui, pal, "Destination tag", tag.to_string());
        }
        widgets::kv(
            ui,
            pal,
            "They get",
            shown(
                snap,
                with_fiat(amount_text(quote.asset, quote.amount), q.amount_cents),
            ),
        );
        widgets::kv(
            ui,
            pal,
            "Network",
            quote.asset.chain().display_name(view.network),
        );
        let extra = quote.extra_cost.map_or(0, |(u, _)| u);
        widgets::kv(
            ui,
            pal,
            "Network fee",
            with_fiat(
                amount_text(quote.fee_asset, quote.fee),
                q.fee_cents.filter(|_| extra == 0),
            ),
        );
        if quote.max_fee > quote.fee {
            widgets::kv(
                ui,
                pal,
                "Fee at most",
                amount_text(quote.fee_asset, quote.max_fee),
            );
        }
        if let Some((units, what)) = quote.extra_cost {
            widgets::kv(
                ui,
                pal,
                "One-off cost",
                with_fiat(amount_text(quote.fee_asset, units), q.fee_cents),
            );
            widgets::note(ui, pal, &format!("{what}. Shown with the fee, in total."));
        }
        if !q.memo.is_empty() {
            widgets::kv(ui, pal, "Note", q.memo.clone());
        }
        if q.amount_cents.is_none() {
            widgets::note(
                ui,
                pal,
                "No price is available right now, so this payment will be recorded without a local-currency value.",
            );
        }
        if let Some(w) = &q.fee_warning {
            widgets::callout(ui, pal, Tone::Warning, w);
        }
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Payments on other chains can't be cancelled or reversed. Check the address and the network.",
        );
        if now_secs() > quote.expires_unix {
            widgets::note(ui, pal, "Fees have moved on since this check.");
            if widgets::primary(ui, pal, "Check again", true).clicked() {
                st.checked_form.clear();
                engine.act(Action::DropQuote);
            }
        } else {
            let label = format!("Press and hold to send {}", amount_text(quote.asset, quote.amount));
            if hold_to_confirm(ui, pal, &label, snap.busy.is_none()) {
                engine.act(Action::ConfirmSend);
            }
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        if widgets::tertiary(ui, pal, "Cancel").clicked() {
            st.checked_form.clear();
            engine.act(Action::DropQuote);
        }
    });
}
