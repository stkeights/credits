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

//! Lightning invoices (Pay › Lightning invoices): paying one with XCR through someone who has
//! Lightning, and paying someone else's for XCR (`core::lightning`,
//! `core::controller::lightning`).
//!
//! Why it looks the way it does:
//!
//! - Two sides, one choice at the top (Hick's law): "Pay an invoice" for the person with XCR,
//!   "Pay for someone" for the person with Lightning. A scanned invoice opens the first, a
//!   scanned code the second, so nobody has to know which is which (recognition over recall).
//! - Each step says who acts next and until when (feedback, Nielsen 1): waiting for them until
//!   a date, paid, or back with you on a date. The way back (the time limit) is named before
//!   the lock and right after it (loss aversion: what can't be undone is said plainly).
//! - The person with Lightning sees what the network says before paying, and is refused when
//!   paying wouldn't be safe (error prevention, Nielsen 5); the proof is checked on the phone
//!   before it's sent.
//! - The privacy cost is said once, plainly, where the lock is made: the lock is public and
//!   carries the invoice's payment hash. No promise of speed: the screen names time limits,
//!   never how fast anything is.

mod maker;
mod payer;

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_ui::{Icon, StatusChip, TextRole, Tone as KitTone};

use super::Review;
use super::theme::Palette;
use super::widgets::{self, Leading};
use crate::core::lightning::{self as ln, LnItem, LnState};
use crate::core::{Controller, Snapshot};

/// Which side of a Lightning payment the screen shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Side {
    /// You have XCR and an invoice to pay.
    #[default]
    Pay,
    /// You have Lightning and pay someone's invoice for their XCR.
    Help,
}

/// Which box a Paste button fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    Invoice,
    Maker,
    Code,
    Proof,
}

#[derive(Default)]
pub struct State {
    pub side: Side,
    /// The invoice scanned or pasted (payer).
    invoice: String,
    /// The Credits address of the person with Lightning (payer).
    maker: String,
    /// The XCR agreed with them (payer).
    xcr: String,
    /// A payer's code (person with Lightning).
    code: String,
    /// The payment proof from their Lightning wallet (person with Lightning).
    proof: String,
    /// The payment opened in the list.
    open: Option<xcr_primitives::Hash32>,
    /// The invoice is shown as a QR code for a Lightning wallet on another device.
    invoice_qr_shown: bool,
    qr: Option<(String, xcr_sdk::QrCode)>,
    copied_at: Option<Instant>,
    pub(super) can_scan: bool,
    pub(super) scan_requested: bool,
    pub(super) paste: Option<PasteField>,
}

impl State {
    /// Takes a payer's code scanned or pasted anywhere, or (pasted into Send) an invoice.
    /// Scanned invoices come through Other assets' reader ([`State::open_invoice`]).
    pub fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if t.len() >= ln::CODE_PREFIX.len()
            && t[..ln::CODE_PREFIX.len()].eq_ignore_ascii_case(ln::CODE_PREFIX)
        {
            self.open_code(t);
            true
        } else if looks_like_invoice(t) {
            self.open_invoice(t);
            true
        } else {
            false
        }
    }

    /// Opens "Pay an invoice" on `invoice`.
    pub fn open_invoice(&mut self, invoice: &str) {
        self.side = Side::Pay;
        self.invoice = invoice.trim().to_owned();
        self.open = None;
    }

    /// Opens "Pay for someone" on a payer's code.
    pub fn open_code(&mut self, code: &str) {
        self.side = Side::Help;
        self.code = code.trim().to_owned();
        super::backup::scrub_string(&mut self.proof);
        self.open = None;
    }

    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::Invoice => self.invoice = t,
            PasteField::Maker => self.maker = t,
            PasteField::Code => self.code = t,
            PasteField::Proof => self.proof = t,
        }
    }

    /// Forgets a typed payment proof when the wallet locks or leaves the screen.
    pub(super) fn scrub_secrets(&mut self) {
        super::backup::scrub_string(&mut self.proof);
    }
}

/// `lnbc…`, `lntb…` or `lightning:` text: an invoice to open here.
fn looks_like_invoice(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    let lower = lower.strip_prefix("lightning:").unwrap_or(&lower);
    lower.starts_with("lnbc") || lower.starts_with("lntb")
}

/// The row under Pay › More ways to pay that opens this screen.
pub const ENTRY: (&str, &str) = (
    "Lightning invoices",
    "Pay one with XCR through someone who has Lightning",
);

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    widgets::segmented(
        ui,
        pal,
        &mut st.side,
        &[
            (Side::Pay, "Pay an invoice"),
            (Side::Help, "Pay for someone"),
        ],
    );
    let items = snap
        .lightning
        .items_for(snap.address, snap.network)
        .to_vec();
    if snap.lightning.unreadable {
        widgets::callout(
            ui,
            pal,
            widgets::Tone::Warning,
            "This wallet's list of Lightning payments can't be read on this phone. Locks you made still come back to you after their time limit; nothing new is kept in the list.",
        );
    }
    match st.side {
        Side::Pay => {
            let r = payer::show(ui, pal, snap, st);
            list(ui, pal, snap, ctrl, st, &items, ln::Role::Payer).or(r)
        }
        Side::Help => {
            let r = maker::show(ui, pal, snap, ctrl, st);
            list(ui, pal, snap, ctrl, st, &items, ln::Role::Maker).or(r)
        }
    }
}

/// Scan and Paste buttons under a field.
fn scan_paste(ui: &mut Ui, pal: &Palette, st: &mut State, field: PasteField, scan: bool) {
    ui.horizontal(|ui| {
        if scan && st.can_scan && widgets::pill_icon(ui, pal, Icon::Scan, "Scan").clicked() {
            st.scan_requested = true;
        }
        if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
            st.paste = Some(field);
        }
    });
}

/// A QR code of `text` and a Copy button with `label`.
fn qr_and_copy(ui: &mut Ui, pal: &Palette, st: &mut State, text: &str, label: &str) {
    if st.qr.as_ref().is_none_or(|(t, _)| t != text) {
        st.qr = xcr_sdk::QrCode::encode_str(text)
            .ok()
            .map(|q| (text.to_owned(), q));
    }
    ui.vertical_centered(|ui| {
        widgets::qr(ui, st.qr.as_ref().map(|(_, q)| q), 220.0, pal.border);
    });
    let copied = st
        .copied_at
        .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
    if widgets::pill_icon(ui, pal, Icon::Copy, if copied { "Copied" } else { label }).clicked() {
        ui.ctx().copy_text(text.to_owned());
        st.copied_at = Some(Instant::now());
        ui.ctx().request_repaint_after(Duration::from_secs(2));
    }
}

/// The chip for a lock's state, from one side.
fn chip(state: LnState, role: ln::Role) -> StatusChip {
    match (state, role) {
        (LnState::NotSeen, _) => StatusChip::new(KitTone::Neutral, Icon::Pending, "Not seen yet"),
        (LnState::Waiting { .. }, ln::Role::Payer) => {
            StatusChip::new(KitTone::Info, Icon::Waiting, "Waiting for them")
        }
        (LnState::Waiting { .. }, ln::Role::Maker) => {
            StatusChip::new(KitTone::Warning, Icon::Waiting, "Your turn")
        }
        (LnState::Paid, ln::Role::Payer) => {
            StatusChip::new(KitTone::Success, Icon::Confirmed, "Paid")
        }
        (LnState::Paid, ln::Role::Maker) => {
            StatusChip::new(KitTone::Success, Icon::Confirmed, "Claimed")
        }
        (LnState::ComingBack, _) => StatusChip::new(KitTone::Neutral, Icon::Undo, "Coming back"),
        (LnState::Returned, _) => StatusChip::new(KitTone::Neutral, Icon::Undo, "Returned"),
    }
}

/// The payments of one side, each opening in place.
#[allow(clippy::too_many_arguments)]
fn list(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    items: &[LnItem],
    role: ln::Role,
) -> Option<Review> {
    let mine: Vec<&LnItem> = items.iter().filter(|i| i.role == role).collect();
    if mine.is_empty() {
        return None;
    }
    let theme = widgets::th(ui, pal);
    let title = match role {
        ln::Role::Payer => "Invoices you're paying",
        ln::Role::Maker => "Invoices you're paying for others",
    };
    let now = crate::core::now_secs();
    let mut review = None;
    let _ = xcr_ui::Card::new().title(title).show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        for item in mine {
            let state = ln::state_of(item, &snap.swaps.htlcs, now);
            let inv = ln::decode_invoice(&item.invoice, snap.network).ok();
            let title = inv.as_ref().map_or_else(
                || String::from("Lightning invoice"),
                |i| i.description_shown(),
            );
            let sub = inv.as_ref().map(|i| i.sats_words()).unwrap_or_default();
            if widgets::status_row(
                ui,
                pal,
                Leading::Icon(Icon::Fast, KitTone::Info),
                &title,
                &sub,
                &snap.show(item.xcr),
                chip(state, role),
            )
            .clicked()
            {
                st.open = (st.open != Some(item.escrow_id)).then_some(item.escrow_id);
                st.invoice_qr_shown = false;
            }
            if st.open == Some(item.escrow_id) {
                let r = match role {
                    ln::Role::Payer => {
                        payer::item(ui, pal, ctrl, st, item, state);
                        None
                    }
                    ln::Role::Maker => maker::item(ui, pal, snap, ctrl, st, item, state),
                };
                if r.is_some() {
                    review = r;
                }
            }
        }
    });
    review
}

/// The invoice in a few lines: how much, what for, until when.
fn invoice_lines(ui: &mut Ui, pal: &Palette, inv: &ln::Invoice) {
    widgets::kv(ui, pal, "Invoice amount", inv.sats_words());
    widgets::kv(ui, pal, "The shop says it's for", inv.description_shown());
    widgets::kv(
        ui,
        pal,
        "Can be paid until",
        ln::date_words(inv.expires_unix),
    );
}

/// The agreed rate, and the network's reference price as a sanity check, with a warning when
/// they're far apart.
fn rate_lines(ui: &mut Ui, pal: &Palette, snap: &Snapshot, msat: u64, xcr: xcr_primitives::Amount) {
    let Some(agreed) = ln::centisats_per_xcr(msat, xcr) else {
        return;
    };
    widgets::kv(ui, pal, "Rate", ln::rate_words(agreed));
    match ln::reference_centisats(&snap.market.feeds, crate::core::now_secs()) {
        Some(reference) => {
            widgets::kv(
                ui,
                pal,
                "Network reference price",
                ln::rate_words(reference),
            );
            if let Some(w) = ln::rate_check(agreed, reference).warning() {
                widgets::callout(ui, pal, widgets::Tone::Warning, &w);
            }
        }
        None => widgets::note(
            ui,
            pal,
            "The network has no reference price for Bitcoin right now, so compare the rate yourself before you go on.",
        ),
    }
}

/// The caption under a QR code of a long code.
fn code_text(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.add(
        egui::Label::new(
            TextRole::Caption
                .text(text)
                .monospace()
                .color(pal.text_muted),
        )
        .wrap(),
    );
}

#[cfg(test)]
mod tests;
