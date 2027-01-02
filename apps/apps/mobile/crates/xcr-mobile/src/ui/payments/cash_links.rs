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

//! Cash links: making one, claiming one someone sent, and the ones this wallet made.
//!
//! What the screen says about a PIN follows `xcr_sdk::cash_links`: a short PIN stops link
//! previews and passers-by, not someone who has the link and tries every PIN.

use egui::{RichText, Ui};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::cash_links::normalize_cash_link_pin;
use xcr_sdk::{QrCode, format_utc_minute, parse_decimal_xcr};
use xcr_wallet::cash_links::cash_link_needs_take_back;
use xcr_wallet::community::{HeldPaymentView, HeldStatus};

use super::State;
use super::shared::when;
use crate::core::controller::cash_links::{CashLinkCommand, MAX_DAYS, PIN_DIGITS, PinChoice};
use crate::core::{Command, Controller, Snapshot, fee, now_secs};
use crate::ui::Review;
use crate::ui::theme::{Palette, SPACE_S, TITLE};
use crate::ui::widgets::{self, Leading, Tone};

mod claim;

use claim::claim;

/// Which part of Cash links is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CashMode {
    #[default]
    Make,
    Claim,
    Mine,
}

/// The PIN a new link gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum PinKind {
    #[default]
    Made,
    Own,
    NoPin,
}

/// How long a new link stays claimable, in days. Four presets rather than a free number (Hick's
/// law: few choices per step), and a week by default, long enough to reach someone, short enough
/// that unclaimed money comes back soon.
const DAYS: [u32; 4] = [1, 3, 7, 30];

pub(in crate::ui) struct CashState {
    pub(in crate::ui) mode: CashMode,
    pub(super) amount: String,
    pin_kind: PinKind,
    own_pin: String,
    days: u32,
    /// A link someone sent, pasted or scanned.
    pub(super) link_in: String,
    pub(super) pin_in: String,
    /// The received link the network was last asked about.
    looked_for: Option<Hash32>,
    qr: Option<(String, QrCode)>,
}

impl Default for CashState {
    fn default() -> Self {
        Self {
            mode: CashMode::Make,
            amount: String::new(),
            // A made PIN is the safe default; "No PIN" is never preselected (no pre-ticked
            // risky options).
            pin_kind: PinKind::Made,
            own_pin: String::new(),
            days: 7,
            link_in: String::new(),
            pin_in: String::new(),
            looked_for: None,
            qr: None,
        }
    }
}

impl CashState {
    /// A link that arrived by scan or paste: open Claim on it.
    pub(super) fn open_claim(&mut self, link: &str) {
        self.link_in = link.trim().to_owned();
        self.pin_in.clear();
        self.mode = CashMode::Claim;
    }

    /// Whoever has a link and its PIN has the money: neither stays on screen once the wallet
    /// locks.
    pub(super) fn scrub(&mut self) {
        self.link_in.clear();
        self.pin_in.clear();
        self.own_pin.clear();
        self.looked_for = None;
        self.qr = None;
    }
}

fn send(ctrl: &Controller, c: CashLinkCommand) {
    ctrl.send(Command::CashLinks(c));
}

pub(super) fn cash_links(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "Send money as a link in a message, even to someone with no wallet yet. Tell them the PIN \
         another way, and only the person with both can claim it.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [
            (CashMode::Make, "Make a link"),
            (CashMode::Claim, "Claim a link"),
            (CashMode::Mine, "My links"),
        ] {
            if widgets::chip(ui, pal, label, st.cash.mode == m).clicked() {
                st.cash.mode = m;
            }
        }
    });
    match st.cash.mode {
        CashMode::Make => make(ui, pal, snap, ctrl, &mut st.cash),
        CashMode::Claim => claim(ui, pal, snap, ctrl, st),
        CashMode::Mine => mine(ui, pal, snap),
    }
}

/// The link just made: the link and the PIN, apart, each with how to pass it on.
///
/// Shown in place of the form until the sender says both were passed on: the link exists only
/// here, so a second form on the same screen would invite making another by mistake (Nielsen 5,
/// error prevention). The PIN is large and separate from the link's copy buttons so it is read
/// out, not pasted into the same chat (recognition over recall: what to do with it is written
/// beside it).
fn new_link(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut CashState) {
    let Some(new) = &snap.cash_links.latest else {
        return;
    };
    widgets::callout(
        ui,
        pal,
        Tone::Warning,
        "Send this link now. It isn't shown again and isn't saved on this phone.",
    );
    if st.qr.as_ref().is_none_or(|(s, _)| *s != new.text) {
        st.qr = QrCode::encode_str(&new.text)
            .ok()
            .map(|q| (new.text.clone(), q));
    }
    ui.vertical_centered(|ui| {
        widgets::qr(ui, st.qr.as_ref().map(|(_, q)| q), 220.0, pal.border);
    });
    ui.horizontal_wrapped(|ui| {
        if widgets::pill(ui, pal, "Copy link").clicked() {
            ui.ctx().copy_text(new.url.clone());
        }
        if widgets::pill(ui, pal, "Copy as code").clicked() {
            ui.ctx().copy_text(new.text.clone());
        }
    });
    widgets::note(
        ui,
        pal,
        "The link opens in a browser. The code is the same link for a wallet's Paste or Scan.",
    );
    ui.add_space(SPACE_S);
    match &new.pin {
        Some(pin) => {
            widgets::group_header(ui, pal, "The PIN, told another way");
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(pin)
                        .size(TITLE)
                        .monospace()
                        .strong()
                        .color(pal.text),
                );
            });
            widgets::callout(
                ui,
                pal,
                Tone::Info,
                "Say the PIN aloud, on a call or in person, or send it in a different app. Never \
                 put it in the same chat as the link.",
            );
            if widgets::pill(ui, pal, "Copy PIN").clicked() {
                ui.ctx().copy_text(pin.clone());
            }
        }
        None => widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "This link has no PIN. Anyone who sees it can take the money.",
        ),
    }
    ui.add_space(SPACE_S);
    widgets::kv(ui, pal, "They receive", snap.show(new.gift));
    widgets::kv(ui, pal, "You paid", snap.show(new.total_cost));
    widgets::kv(
        ui,
        pal,
        "Claimable until",
        format_utc_minute(new.expiry_unix),
    );
    widgets::note(
        ui,
        pal,
        "If nobody claims it by then, the network returns the money to you by itself. Until then \
         it can't be taken back.",
    );
    let done = if new.pin.is_some() {
        "Done, I've passed both on"
    } else {
        "Done, I've sent it"
    };
    if widgets::secondary(ui, pal, done).clicked() {
        send(ctrl, CashLinkCommand::DismissNew);
    }
}

fn make(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut CashState,
) -> Option<Review> {
    if snap.cash_links.latest.is_some() {
        new_link(ui, pal, snap, ctrl, st);
        return None;
    }
    widgets::amount(ui, pal, "They receive", &mut st.amount, "XCR", None);
    widgets::label(ui, pal, "PIN");
    ui.horizontal_wrapped(|ui| {
        for (k, label) in [
            (PinKind::Made, "Make one for me"),
            (PinKind::Own, "My own"),
            (PinKind::NoPin, "No PIN"),
        ] {
            if widgets::chip(ui, pal, label, st.pin_kind == k).clicked() {
                st.pin_kind = k;
            }
        }
    });
    let own = match st.pin_kind {
        PinKind::Own => {
            widgets::field(
                ui,
                pal,
                "Your PIN or passphrase",
                &mut st.own_pin,
                "At least 4 characters",
            );
            let checked = normalize_cash_link_pin(&st.own_pin).map(str::to_owned);
            if let Err(e) = &checked
                && !st.own_pin.trim().is_empty()
            {
                widgets::error(ui, pal, &e.to_string());
            }
            widgets::note(
                ui,
                pal,
                "A few words are much harder to guess than a few digits. Use them for larger amounts.",
            );
            Some(checked)
        }
        PinKind::Made => {
            widgets::note(
                ui,
                pal,
                &format!("You'll get a {PIN_DIGITS}-digit PIN to tell them when the link is made."),
            );
            None
        }
        PinKind::NoPin => {
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                "Without a PIN, anyone who sees the link can take the money.",
            );
            None
        }
    };
    widgets::label(ui, pal, "Claimable for");
    ui.horizontal_wrapped(|ui| {
        for d in DAYS {
            let label = if d == 1 {
                String::from("1 day")
            } else {
                format!("{d} days")
            };
            if widgets::chip(ui, pal, &label, st.days == d).clicked() {
                st.days = d;
            }
        }
    });

    let amount = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
    let total = amount.map(|a| a.saturating_add(fee()).saturating_add(fee()));
    let pin_missing = matches!(&own, Some(Err(_)));
    // The button says what is missing instead of greying out silently (Nielsen 5 and 9).
    let (label, can) = if amount.is_none() {
        ("Enter an amount", false)
    } else if pin_missing {
        ("Enter a PIN of 4 characters or more", false)
    } else if total.is_some_and(|t| t > snap.available()) {
        ("Not enough XCR", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review link", true)
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let (amount, total) = (amount?, total?);
    let days = st.days.clamp(1, MAX_DAYS);
    let (pin, pin_line) = match (st.pin_kind, own) {
        (PinKind::Own, Some(Ok(p))) => (PinChoice::Own(p), String::from("Your own")),
        (PinKind::NoPin, _) => (PinChoice::NoPin, String::from("None")),
        _ => (
            PinChoice::Made,
            format!("{PIN_DIGITS} digits, made for you"),
        ),
    };
    let no_pin = pin == PinChoice::NoPin;
    let r = Review::new(
        "You're making a cash link",
        "Make link",
        Command::CashLinks(CashLinkCommand::Create { amount, pin, days }),
    )
    .hero(format!("−{}", snap.show(total)))
    .summary(format!(
        "Whoever claims the link receives {}.",
        snap.show(amount)
    ))
    .line("They receive", snap.show(amount))
    .line("Their fee to collect it", snap.show(fee()))
    .line("Network fee", snap.show(fee()))
    .total("Total", snap.show(total))
    .line("PIN", pin_line)
    .line(
        "Claimable for",
        if days == 1 {
            String::from("1 day")
        } else {
            format!("{days} days")
        },
    )
    .line("If nobody claims it", "It comes back to you by itself")
    .line("Network", snap.network.label());
    Some(if no_pin {
        r.warn("With no PIN, anyone who sees the link can take the money, and so can a chat app that opens links.")
    } else {
        r.warn("Whoever has both the link and the PIN can take the money. Send the link in a message and tell them the PIN another way.")
            .warn("A short PIN stops link previews and passers-by. It doesn't stop someone who has the link and tries every PIN: for larger amounts use a long passphrase.")
    })
}

/// Each link's state as a word and an icon, never colour alone (`docs/DESIGN.md` §1.3). Only an
/// expired, unclaimed link says it can be tapped, because only that one can be acted on.
fn row_chip(v: &HeldPaymentView, now: u64) -> xcr_ui::StatusChip {
    use xcr_ui::{Icon as I, StatusChip as C, Tone as T};
    match v.status {
        HeldStatus::Claimed => C::new(T::Success, I::Confirmed, "Claimed"),
        HeldStatus::Reclaimed => C::new(T::Neutral, I::Undo, "Came back to you"),
        _ if cash_link_needs_take_back(v, now) => {
            C::new(T::Warning, I::Warning, "Expired · tap to take back")
        }
        HeldStatus::Waiting => C::expires(format!(
            "Unclaimed · expires {}",
            when(v.record.expiry_unix, now)
        )),
        HeldStatus::Unknown => C::new(T::Neutral, I::Info, "Checking…"),
    }
}

fn mine(ui: &mut Ui, pal: &Palette, snap: &Snapshot) -> Option<Review> {
    let mut review = None;
    let now = now_secs();
    if snap.cash_links.mine.is_empty() {
        widgets::empty_state(
            ui,
            pal,
            xcr_ui::Icon::Link,
            "No cash links yet",
            "Links you make show here with whether they were claimed.",
        );
        return None;
    }
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for (i, v) in snap.cash_links.mine.iter().enumerate() {
            if i > 0 {
                widgets::row_divider(ui, pal, 52.0);
            }
            let r = &v.record;
            // The record holds the gift and the fee the claimer pays to collect it.
            let gift = r.amount.checked_sub(fee()).unwrap_or(r.amount);
            let row = widgets::status_row(
                ui,
                pal,
                Leading::Icon(xcr_ui::Icon::Link, xcr_ui::Tone::Info),
                &format!("Link for {}", snap.show(gift)),
                "",
                "",
                row_chip(v, now),
            );
            if row.clicked() && cash_link_needs_take_back(v, now) {
                review = Some(take_back_review(
                    snap,
                    r.claim_id,
                    r.amount,
                    r.expiry_unix,
                    now,
                ));
            }
        }
    });
    widgets::note(
        ui,
        pal,
        "An unclaimed link comes back by itself when it expires, usually within a minute. It can't be taken back before then.",
    );
    widgets::note(
        ui,
        pal,
        "Links and PINs aren't kept on this phone. If you lose one, let it expire and make a new one.",
    );
    review
}

fn take_back_review(
    snap: &Snapshot,
    claim_id: Hash32,
    amount: Amount,
    expiry_unix: u64,
    now: u64,
) -> Review {
    Review::new(
        "You're taking back a cash link",
        "Take back",
        Command::CashLinks(CashLinkCommand::TakeBack(claim_id)),
    )
    .hero(format!("+{}", snap.show(amount)))
    .line("It expired", when(expiry_unix, now))
    .line("Network fee", "None")
    .warn(
        "The network returns an expired link by itself. This only brings it back a little sooner.",
    )
}
