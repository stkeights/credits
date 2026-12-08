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

//! Lightning invoices on Pay, More: paying one with XCR through someone who has Lightning, and
//! paying someone else's for XCR (`crate::lightning`, `backend::lightning`). It says and does
//! what Credits Mobile's Lightning invoices screen does, laid out for a wide window: the form on
//! the left, the invoices and where each stands on the right.
//!
//! Why it looks the way it does:
//!
//! - Two sides, one choice at the top (Hick's law): "Pay an invoice" for the person with XCR,
//!   "Pay for someone" for the person with Lightning. A pasted invoice opens the first, a pasted
//!   code the second, so nobody has to know which is which (recognition over recall).
//! - Each step says who acts next and until when (feedback, Nielsen 1): waiting for them until
//!   a date, paid, or back with you on a date. The way back (the time limit) is named before
//!   the lock and right after it (loss aversion: what can't be undone is said plainly).
//! - The person with Lightning sees what the network says before paying, and is refused when
//!   paying wouldn't be safe (error prevention, Nielsen 5); the proof is checked on this
//!   computer before it's sent.
//! - The privacy cost is said once, plainly, where the lock is made: the lock is public and
//!   carries the invoice's payment hash. No promise of speed: the card names time limits, never
//!   how fast anything is.

mod maker;
mod payer;
#[cfg(test)]
pub mod sample;
#[cfg(test)]
mod tests;

use eframe::egui;
use xcr_primitives::{Amount, Hash32};
use xcr_ui::{Icon, StatusChip, TextRole, Tone};

use crate::backend::UiSnapshot;
use crate::kit;
use crate::lightning::{self as ln, LnItem, LnState};
use crate::shell::Cx;

/// The card's title, which search and a pasted invoice bring into view.
pub const TITLE: &str = "Lightning invoices";

const SIDES: [&str; 2] = ["Pay an invoice", "Pay for someone"];

#[derive(Default)]
pub struct LightningUi {
    /// 0: Pay an invoice (you have XCR). 1: Pay for someone (you have Lightning).
    side: usize,
    /// The invoice pasted (payer).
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
    open: Option<Hash32>,
    /// The invoice is shown as a QR code for a Lightning wallet on a phone.
    invoice_qr_shown: bool,
    qr: Option<(String, xcr_sdk::QrCode)>,
}

impl LightningUi {
    /// Opens "Pay an invoice" on `invoice`.
    pub fn open_invoice(&mut self, invoice: &str) {
        self.side = 0;
        self.invoice = invoice.trim().to_owned();
        self.open = None;
    }

    /// Opens "Pay for someone" on a payer's code.
    pub fn open_code(&mut self, code: &str) {
        self.side = 1;
        self.code = code.trim().to_owned();
        self.proof.clear();
        self.open = None;
    }

    /// Takes a payer's code or a Lightning invoice pasted into Pay's Send box. `true` when it
    /// took it.
    pub fn take_code_from_send_box(&mut self, send_to: &mut String) -> bool {
        let t = send_to.trim();
        if t.len() >= ln::CODE_PREFIX.len()
            && t[..ln::CODE_PREFIX.len()].eq_ignore_ascii_case(ln::CODE_PREFIX)
        {
            let code = std::mem::take(send_to);
            self.open_code(&code);
            true
        } else if looks_like_invoice(t) {
            let invoice = std::mem::take(send_to);
            self.open_invoice(&invoice);
            true
        } else {
            false
        }
    }

    /// Forgets a typed payment proof when the wallet locks.
    pub fn scrub_secrets(&mut self) {
        self.proof.clear();
    }
}

/// `lnbc…`, `lntb…` or `lightning:` text: an invoice to open here.
fn looks_like_invoice(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    let lower = lower.strip_prefix("lightning:").unwrap_or(&lower);
    lower.starts_with("lnbc") || lower.starts_with("lntb")
}

/// Draws the Lightning invoices section of Pay, More.
pub fn render(ui: &mut egui::Ui, cx: &mut Cx, st: &mut LightningUi) {
    let snap = cx.snap;
    if !snap.initialized || snap.locked {
        return;
    }
    let th = cx.th;
    kit::card(ui, &th, TITLE, |ui| {
        kit::para(
            ui,
            &th,
            "Pay a shop's Lightning invoice with XCR: someone who has Lightning pays it for you, and gets the XCR you lock only by paying it. Or be that someone.",
        );
        kit::segments(ui, &th, &mut st.side, &SIDES);
        if snap.lightning.unreadable {
            kit::status_line(
                ui,
                &th,
                Tone::Danger,
                Icon::Alert,
                "This wallet's list of Lightning payments can't be read on this computer. Locks you made still come back to you after their time limit; nothing new is kept in the list.",
            );
        }
    });
    kit::split(
        ui,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, st)| {
            if st.side == 0 {
                payer::show(ui, cx, st);
            } else {
                maker::show(ui, cx, st);
            }
        },
        |ui, (cx, st)| list(ui, cx, st),
    );
}

/// The reference prices as the rules read them: (feed, micros, reporters, updated).
fn feeds(snap: &UiSnapshot) -> Vec<(String, u64, u32, u64)> {
    snap.exchange
        .price_feeds
        .iter()
        .map(|f| {
            (
                f.feed_id.clone(),
                f.median_micros,
                f.reporter_count,
                f.updated_unix,
            )
        })
        .collect()
}

/// The chip for a lock's state, from one side.
fn chip(state: LnState, role: ln::Role) -> StatusChip {
    match (state, role) {
        (LnState::NotSeen, _) => StatusChip::new(Tone::Neutral, Icon::Pending, "Not seen yet"),
        (LnState::Waiting { .. }, ln::Role::Payer) => {
            StatusChip::new(Tone::Info, Icon::Waiting, "Waiting for them")
        }
        (LnState::Waiting { .. }, ln::Role::Maker) => {
            StatusChip::new(Tone::Warning, Icon::Waiting, "Your turn")
        }
        (LnState::Paid, ln::Role::Payer) => StatusChip::new(Tone::Success, Icon::Confirmed, "Paid"),
        (LnState::Paid, ln::Role::Maker) => {
            StatusChip::new(Tone::Success, Icon::Confirmed, "Claimed")
        }
        (LnState::ComingBack, _) => StatusChip::new(Tone::Neutral, Icon::Undo, "Coming back"),
        (LnState::Returned, _) => StatusChip::new(Tone::Neutral, Icon::Undo, "Returned"),
    }
}

/// The payments of the side shown, each opening in place.
fn list(ui: &mut egui::Ui, cx: &mut Cx, st: &mut LightningUi) {
    let (th, snap) = (cx.th, cx.snap);
    let role = if st.side == 0 {
        ln::Role::Payer
    } else {
        ln::Role::Maker
    };
    let title = match role {
        ln::Role::Payer => "Invoices you're paying",
        ln::Role::Maker => "Invoices you're paying for others",
    };
    let items: Vec<LnItem> = snap
        .lightning
        .items_for(snap.account_address, snap.active_mode)
        .iter()
        .filter(|i| i.role == role)
        .cloned()
        .collect();
    let now = kit::now_unix();
    kit::card(ui, &th, title, |ui| {
        if items.is_empty() {
            kit::note(
                ui,
                &th,
                match role {
                    ln::Role::Payer => {
                        "Invoices you lock XCR for show here, with where each stands and the code to send."
                    }
                    ln::Role::Maker => {
                        "Locks you check show here, with the invoice to pay and where to paste the proof."
                    }
                },
            );
        }
        for item in &items {
            let state = ln::state_of(item, &snap.atomic_swaps.htlcs, now);
            let inv = ln::decode_invoice(&item.invoice, snap.active_mode).ok();
            let what = inv.as_ref().map_or_else(
                || String::from("Lightning invoice"),
                ln::Invoice::description_shown,
            );
            let opened = st.open == Some(item.escrow_id);
            ui.horizontal_top(|ui| {
                let left = (ui.available_width() * 0.6).max(200.0);
                ui.vertical(|ui| {
                    ui.set_width(left);
                    kit::subheading(ui, &th, &what);
                    let sats = inv.as_ref().map(|i| i.sats_words()).unwrap_or_default();
                    kit::note(
                        ui,
                        &th,
                        &format!("{sats} for {}", snap.display_amount(item.xcr)),
                    );
                });
                ui.vertical(|ui| {
                    chip(state, role).show(ui, &th);
                    let label = if opened { "Close" } else { "Open" };
                    if kit::tertiary(ui, &th, label).clicked() {
                        st.open = (!opened).then_some(item.escrow_id);
                        st.invoice_qr_shown = false;
                    }
                });
            });
            if opened {
                match role {
                    ln::Role::Payer => payer::item(ui, cx, st, item, state),
                    ln::Role::Maker => maker::item(ui, cx, st, item, state),
                }
            }
            kit::divider(ui, &th);
        }
    });
}

/// The invoice in a few lines: how much, what for, until when.
fn invoice_lines(ui: &mut egui::Ui, th: &xcr_ui::Theme, inv: &ln::Invoice) {
    kit::kv(ui, th, "Invoice amount", &inv.sats_words());
    kit::kv(ui, th, "The shop says it's for", &inv.description_shown());
    kit::kv(
        ui,
        th,
        "Can be paid until",
        &ln::date_words(inv.expires_unix),
    );
}

/// The agreed rate, and the network's reference price as a sanity check, with a warning when
/// they're far apart.
fn rate_lines(ui: &mut egui::Ui, cx: &Cx, msat: u64, xcr: Amount) {
    let th = cx.th;
    let Some(agreed) = ln::centisats_per_xcr(msat, xcr) else {
        return;
    };
    kit::kv(ui, &th, "Rate", &ln::rate_words(agreed));
    match ln::reference_centisats(&feeds(cx.snap), kit::now_unix()) {
        Some(reference) => {
            kit::kv(
                ui,
                &th,
                "Network reference price",
                &ln::rate_words(reference),
            );
            if let Some(w) = ln::rate_check(agreed, reference).warning() {
                let _ = xcr_ui::Banner::warning(&w).show(ui, &th);
            }
        }
        None => {
            kit::note(
                ui,
                &th,
                "The network has no reference price for Bitcoin right now, so compare the rate yourself before you go on.",
            );
        }
    }
}

/// A QR code of `text` with the text and a Copy button under it.
fn qr_and_copy(ui: &mut egui::Ui, cx: &Cx, st: &mut LightningUi, text: &str, label: &str) {
    let th = cx.th;
    if st.qr.as_ref().is_none_or(|(t, _)| t != text) {
        st.qr = xcr_sdk::QrCode::encode_str(text)
            .ok()
            .map(|q| (text.to_owned(), q));
    }
    ui.vertical_centered(|ui| {
        crate::theme_qr::draw_qr_code(ui, st.qr.as_ref().map(|(_, q)| q), 240.0, th.pal.border);
    });
    kit::copy_field(ui, &th, label, text, true);
}

/// A line in the danger colour with its icon: why not.
fn refusal(ui: &mut egui::Ui, th: &xcr_ui::Theme, text: &str) {
    kit::status_line(ui, th, Tone::Danger, Icon::Alert, text);
}

/// A line in the success colour with its icon.
fn fine(ui: &mut egui::Ui, th: &xcr_ui::Theme, text: &str) {
    kit::status_line(ui, th, Tone::Success, Icon::Confirmed, text);
}

/// A small heading inside a card.
fn step(ui: &mut egui::Ui, th: &xcr_ui::Theme, text: &str) {
    ui.add_space(6.0);
    ui.label(TextRole::Headline.text(text).color(th.pal.text));
}
