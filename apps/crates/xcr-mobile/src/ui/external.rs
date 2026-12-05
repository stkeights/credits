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
//! recovery phrase. The list of holdings, one asset's Receive and Send, and their settings.
//!
//! Everything here draws `xcr_multichain::app::View` and asks its engine to act; the engine
//! does the network work and the signing on its own thread. Nothing is signed that was not
//! shown on the review card first.

mod asset;
mod settings;

use std::time::Instant;

use egui::Ui;
use xcr_multichain::app::{Action, View, amount_text, asset_label};
use xcr_multichain::scan::{PaymentRequest, Scanned, classify};
use xcr_multichain::{ChainId, ExternalAsset, format_units};
use xcr_ui::{Card, Icon, TextRole};

use super::theme::Palette;
use super::widgets::{self, Leading, Tone};
use crate::core::controller::external_network;
use crate::core::{Command, Controller, Snapshot, now_secs};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Page {
    #[default]
    List,
    Asset(ExternalAsset),
    Settings,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Receive,
    Send,
}

#[derive(Default)]
pub struct State {
    page: Page,
    mode: Mode,
    to: String,
    amount: String,
    tag: String,
    memo: String,
    send_all: bool,
    /// Solana Pay reference keys from a scanned request, passed on unchanged.
    references: Vec<[u8; 32]>,
    /// Who a scanned request says it is from, shown on the send form.
    requested_by: String,
    /// The form as it was when the fee was last checked; an edit after that drops the check.
    checked_form: String,
    was_sending: bool,
    /// A scanned `0x…` address, which is valid on several chains: the user picks the asset.
    choosing: Option<PaymentRequest>,
    /// Why a scanned code can't be paid from here.
    message: Option<String>,
    /// A Lightning invoice scanned or pasted here, handed to Pay, Lightning invoices, where
    /// it's paid with XCR through someone who has Lightning (`ui::lightning`).
    lightning: Option<String>,
    qr: Option<(String, xcr_sdk::QrCode)>,
    copied_at: Option<Instant>,
    notice_seen: u64,
    pub(super) paste_requested: bool,
    pub(super) scan_requested: bool,
    pub(super) can_scan: bool,
    settings: settings::State,
}

impl State {
    /// Back inside the screen: from an asset or the settings to the list. `false` when already
    /// on the list, so the shell pops the screen.
    pub(super) fn back(&mut self) -> bool {
        if self.page == Page::List {
            return false;
        }
        self.page = Page::List;
        true
    }

    /// Forgets anything secret on screen (an exported key) when the wallet locks.
    pub(super) fn scrub_secrets(&mut self) {
        self.settings.scrub_secrets();
    }

    /// Shows the engine's newest message once, where every other message shows.
    pub(super) fn forward_notice(&mut self, ctrl: &Controller) {
        let view = ctrl.external().view();
        if let Some(n) = &view.notice
            && n.serial != self.notice_seen
        {
            self.notice_seen = n.serial;
            ctrl.send(Command::Notify {
                text: n.text.clone(),
                ok: n.ok,
            });
        }
    }

    /// Takes a scanned or pasted code if it is an address or payment request on another
    /// chain. `false` for anything of Credits' own, which goes where it always went.
    pub(super) fn accept_code(&mut self, text: &str, snap: &Snapshot) -> bool {
        match classify(text, external_network(snap.network)) {
            Scanned::Payment(request) => {
                self.fill(request);
                true
            }
            Scanned::Unsupported(why) => {
                self.page = Page::List;
                self.message = Some(why);
                true
            }
            Scanned::Lightning(invoice) => {
                self.page = Page::List;
                self.message = None;
                self.lightning = Some(invoice);
                true
            }
            Scanned::Credits(_) | Scanned::Unknown => false,
        }
    }

    /// The Lightning invoice last scanned or pasted here, once.
    pub(super) fn take_lightning(&mut self) -> Option<String> {
        self.lightning.take()
    }

    pub(super) fn deliver_paste(&mut self, text: &str, snap: &Snapshot) {
        if !self.accept_code(text, snap) {
            self.to = text.trim().to_owned();
        }
    }

    pub(super) fn open_at(&mut self, asset: Option<ExternalAsset>, send: bool) {
        self.page = asset.map_or(Page::List, Page::Asset);
        self.mode = if send { Mode::Send } else { Mode::Receive };
    }

    pub(super) fn open_settings(&mut self) {
        self.page = Page::Settings;
    }

    /// The send form's recipient and amount, for tests of where a scanned code lands.
    #[cfg(test)]
    pub(super) fn form(&self) -> (Option<ExternalAsset>, &str, &str) {
        let asset = match self.page {
            Page::Asset(a) => Some(a),
            _ => None,
        };
        (asset, &self.to, &self.amount)
    }

    fn fill(&mut self, request: PaymentRequest) {
        self.message = None;
        if !request.offered_at_launch() {
            self.page = Page::List;
            self.choosing = None;
            self.message = Some(
                "This wallet offers Bitcoin. Other coins are not available yet.".to_owned(),
            );
            return;
        }
        let Some(asset) = request
            .asset
            .or_else(|| request.chain.map(ChainId::native_asset))
        else {
            self.page = Page::List;
            self.choosing = Some(request);
            return;
        };
        self.choosing = None;
        self.page = Page::Asset(asset);
        self.mode = Mode::Send;
        self.to = request.recipient;
        self.amount = request
            .amount
            .map(|u| format_units(u, asset.decimals()))
            .unwrap_or_default();
        self.send_all = false;
        self.tag = request
            .destination_tag
            .map(|t| t.to_string())
            .unwrap_or_default();
        self.memo = request.memo.unwrap_or_default();
        self.references = request.references;
        self.requested_by = [request.label, request.message]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(": ");
    }

    fn open_asset(&mut self, asset: ExternalAsset) {
        if let Some(mut request) = self.choosing.take() {
            request.asset = Some(asset);
            self.fill(request);
            return;
        }
        if self.page != Page::Asset(asset) {
            self.clear_form();
        }
        self.page = Page::Asset(asset);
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
}

/// An amount, or dots while figures are hidden.
fn shown(snap: &Snapshot, text: String) -> String {
    if snap.hide_figures {
        String::from("•••")
    } else {
        text
    }
}

/// The one-line summary for Home: the total value, or an invitation.
pub fn home_summary(snap: &Snapshot, view: &View) -> (String, String) {
    if !view.enabled {
        return (
            String::from("Bitcoin. Other coins are not available yet."),
            String::from("›"),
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
        Some(cents) if held > 0 => shown(snap, view.fiat(cents)),
        _ => String::from("›"),
    };
    (sub, value)
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let view = ctrl.external().view();
    if snap.seed_outdated {
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "Move to your new wallet first. This wallet's recovery phrase was made by an earlier version and can be guessed, so it gets no addresses on other chains.",
        );
        return;
    }
    if !view.unlocked {
        widgets::note(ui, pal, "Getting your addresses ready…");
        return;
    }
    match st.page {
        Page::List => list(ui, pal, snap, ctrl, st, &view),
        Page::Asset(a) => asset::show(ui, pal, snap, ctrl, st, &view, a),
        Page::Settings => settings::show(ui, pal, ctrl, &mut st.settings, &view),
    }
}

fn list(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    view: &View,
) {
    let theme = widgets::th(ui, pal);
    let engine = ctrl.external();
    if let Some(m) = &st.message {
        widgets::callout(ui, pal, Tone::Warning, m);
    }
    if !view.enabled {
        let _ = Card::new().show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            ui.label(
                TextRole::Title2
                    .text("Hold other assets with the same recovery phrase")
                    .color(pal.text),
            );
            widgets::note(
                ui,
                pal,
                "Bitcoin. Only you hold the keys, and your recovery phrase restores them. Other coins are not available yet.",
            );
            widgets::callout(
                ui,
                pal,
                Tone::Info,
                "Turning this on asks public servers for your balance. They can see your Bitcoin address and where you connect from. You can use your own server instead, in the settings here.",
            );
            if widgets::primary(ui, pal, "Turn on", true).clicked() {
                engine.act(Action::SetEnabled(true));
            }
            if widgets::tertiary(ui, pal, "Settings").clicked() {
                st.page = Page::Settings;
            }
        });
        return;
    }

    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        let total = match view.total_cents() {
            Some(cents) => shown(snap, view.fiat(cents)),
            None => String::from("—"),
        };
        ui.label(TextRole::Caption.text("Value of other assets").color(pal.text_muted));
        ui.label(TextRole::Title1.text(total).color(pal.text));
        if view.network == xcr_multichain::Network::Practice {
            widgets::note(
                ui,
                pal,
                "Practice network: these are test coins on Bitcoin's test network. They have no value.",
            );
        }
        ui.horizontal(|ui| {
            if widgets::pill_icon(ui, pal, Icon::Refresh, "Refresh").clicked() {
                engine.act(Action::Refresh);
            }
            if widgets::pill_icon(ui, pal, Icon::Settings, "Settings").clicked() {
                st.page = Page::Settings;
            }
        });
    });

    if let Some(request) = &st.choosing {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            &format!(
                "Choose what to send to {}.",
                short(&request.recipient)
            ),
        );
    }

    let mut open = None;
    let _ = Card::new().title("Assets").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for h in &view.holdings {
            if st.choosing.is_some() && !h.asset.chain().is_evm() {
                continue;
            }
            let chain = view.chain(h.asset.chain());
            let failed = chain.and_then(|c| c.error.as_ref());
            let sub = match failed {
                Some(_) => String::from("Couldn't update. Showing the last balance."),
                None => h.asset.chain().display_name(view.network).to_owned(),
            };
            let units = match h.units {
                Some(u) => shown(snap, amount_text(h.asset, u)),
                None if failed.is_some() => String::from("—"),
                None => String::from("…"),
            };
            let fiat = h
                .cents
                .filter(|_| h.units.is_some_and(|u| u > 0))
                .map(|c| shown(snap, view.fiat(c)));
            if widgets::list_row(
                ui,
                pal,
                Leading::Token(h.asset.ticker()),
                &asset_label(h.asset, view.network),
                &sub,
                &units,
                fiat.as_deref(),
            )
            .clicked()
            {
                open = Some(h.asset);
            }
        }
    });
    if let Some(a) = open {
        st.open_asset(a);
    }

    if !view.pending.is_empty() {
        let _ = Card::new().title("On the way").show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            for p in &view.pending {
                let what = shown(snap, amount_text(p.asset, p.amount));
                let state = if p.unacknowledged {
                    "The network hasn't confirmed receiving it. The wallet is checking. Don't send it again yet."
                } else {
                    "Waiting for the network to confirm."
                };
                let _ = widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(Icon::Pending, xcr_ui::Tone::Info),
                    &format!("Sending {what}"),
                    &format!("To {}", short(&p.recipient)),
                    "",
                    None,
                );
                widgets::note(ui, pal, state);
                // A way out for a payment the network never confirms (a fee set too low
                // that was dropped): after an hour, the owner may stop waiting.
                if !p.unacknowledged && now_secs().saturating_sub(p.sent_unix) > 3600 {
                    widgets::note(
                        ui,
                        pal,
                        "Still not confirmed after an hour. If you stop waiting, it is taken out of your history; should it confirm later, your balance will still be right.",
                    );
                    if widgets::tertiary(ui, pal, "Stop waiting for this payment").clicked() {
                        engine.act(Action::ForgetPending {
                            tx_id: p.tx_id.clone(),
                        });
                    }
                }
            }
        });
    }
}

/// An address shortened for a sentence: its first and last characters.
fn short(address: &str) -> String {
    let n = address.chars().count();
    if n <= 16 {
        return address.to_owned();
    }
    let head: String = address.chars().take(8).collect();
    let tail: String = address.chars().skip(n - 6).collect();
    format!("{head}…{tail}")
}
