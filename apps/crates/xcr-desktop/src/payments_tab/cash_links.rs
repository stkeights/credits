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

//! Cash links: making one, claiming one someone sent, and the ones this wallet made.
//!
//! What the card says about a PIN follows `xcr_sdk::cash_links`: a short PIN stops link
//! previews and passers-by, not someone who has the link and tries every PIN.

use eframe::egui;
use xcr_cli::cash_links::cash_link_needs_take_back;
use xcr_cli::community::{HeldPaymentView, HeldStatus};
use xcr_sdk::cash_links::normalize_cash_link_pin;
use xcr_sdk::{QrCode, format_utc_minute, parse_decimal_xcr};
use xcr_types::{Amount, Hash32};
use xcr_ui::{Avatar, Banner, Icon, ListRow, StatusChip, TextField, Tone, space};

use crate::backend::cash_links::{CashLinkCommand, MAX_DAYS, PIN_DIGITS, PinChoice};
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::{draw_qr_code, primary_button};

use super::cash_claim::claim;
use super::view::{PaymentsUi, choices, fee, force_open, network_label, now_unix, when};

/// The three parts of the card, as `CashState::mode`.
pub(super) const MAKE: usize = 0;
pub(super) const CLAIM: usize = 1;
pub(super) const MINE: usize = 2;

/// The PIN a new link gets, as `CashState::pin_kind`.
pub(super) const PIN_MADE: usize = 0;
pub(super) const PIN_OWN: usize = 1;
pub(super) const PIN_NONE: usize = 2;

/// How long a new link stays claimable, in days. Four presets rather than a free number (Hick's
/// law: few choices per step), and a week by default, long enough to reach someone, short enough
/// that unclaimed money comes back soon.
const DAYS: [u32; 4] = [1, 3, 7, 30];
const DAY_LABELS: [&str; 4] = ["1 day", "3 days", "7 days", "30 days"];

pub(super) struct CashState {
    pub(super) mode: usize,
    pub(super) amount: String,
    pub(super) pin_kind: usize,
    pub(super) own_pin: String,
    /// An index into [`DAYS`].
    pub(super) days: usize,
    /// A link someone sent, pasted here or into the Send box.
    pub(super) link_in: String,
    pub(super) pin_in: String,
    /// The received link the network was last asked about.
    pub(super) looked_for: Option<Hash32>,
    qr: Option<(String, QrCode)>,
}

impl Default for CashState {
    fn default() -> Self {
        Self {
            mode: MAKE,
            amount: String::new(),
            // A made PIN is the safe default; "No PIN" is never preselected (no pre-ticked
            // risky options).
            pin_kind: PIN_MADE,
            own_pin: String::new(),
            days: 2,
            link_in: String::new(),
            pin_in: String::new(),
            looked_for: None,
            qr: None,
        }
    }
}

impl CashState {
    /// A link arrived through the Send box: open Claim for it, with no PIN typed yet.
    pub(super) fn open_claim(&mut self) {
        self.pin_in.clear();
        self.mode = CLAIM;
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

pub(super) fn send(cx: &Cx, c: CashLinkCommand) {
    cx.send(UserCommand::CashLinks(c));
}

pub(super) fn cash_links_card(ui: &mut egui::Ui, cx: &Cx, st: &mut PaymentsUi) {
    let th = &cx.th;
    kit::card(ui, th, "Cash links", |ui| {
        // A link pasted into the Send box lands here: bring the card into view.
        if force_open(st, "cash_links").is_some() {
            ui.scroll_to_cursor(Some(egui::Align::TOP));
        }
        kit::note(
            ui,
            th,
            "Send money as a link in a message, even to someone with no wallet yet. Tell them the \
             PIN another way, and only the person with both can claim it.",
        );
        ui.add_space(space::XXS);
        choices(
            ui,
            &mut st.cash.mode,
            &["Make a link", "Claim a link", "My links"],
        );
        ui.add_space(space::XS);
        match st.cash.mode {
            CLAIM => claim(ui, cx, &mut st.cash),
            MINE => mine(ui, cx),
            _ => make(ui, cx, &mut st.cash),
        }
    });
}

/// The link just made: the link and the PIN, apart, each with how to pass it on.
///
/// Shown in place of the form until the sender says both were passed on: the link exists only
/// here, so a second form beside it would invite making another by mistake (Nielsen 5, error
/// prevention). The PIN is large and away from the link's copy buttons so it is read out, not
/// pasted into the same chat (recognition over recall: what to do with it is written beside it).
fn new_link(ui: &mut egui::Ui, cx: &Cx, st: &mut CashState) {
    let (snap, th) = (cx.snap, &cx.th);
    let Some(new) = &snap.cash_links.latest else {
        return;
    };
    let _ = Banner::warning(
        "Send this link now. It isn't shown again and isn't saved on this computer.",
    )
    .show(ui, th);
    if st.qr.as_ref().is_none_or(|(s, _)| *s != new.text) {
        st.qr = QrCode::encode_str(&new.text)
            .ok()
            .map(|q| (new.text.clone(), q));
    }
    ui.vertical_centered(|ui| {
        draw_qr_code(ui, st.qr.as_ref().map(|(_, q)| q), 200.0, th.pal.border);
    });
    kit::button_row(ui, |ui| {
        if kit::secondary(ui, th, Icon::Copy, "Copy link").clicked() {
            ui.ctx().copy_text(new.url.clone());
        }
        if kit::secondary(ui, th, Icon::Copy, "Copy as code").clicked() {
            ui.ctx().copy_text(new.text.clone());
        }
    });
    kit::note(
        ui,
        th,
        "The link opens in a browser. The code is the same link for a wallet's Paste or Scan.",
    );
    ui.add_space(space::SM);
    match &new.pin {
        Some(pin) => {
            kit::subheading(ui, th, "The PIN, told another way");
            ui.vertical_centered(|ui| {
                ui.label(kit::figure(pin.clone(), th.pal.text));
            });
            let _ = Banner::info(
                "Say the PIN aloud, on a call or in person, or send it in a different app. Never \
                 put it in the same chat as the link.",
            )
            .show(ui, th);
            if kit::secondary(ui, th, Icon::Copy, "Copy PIN").clicked() {
                ui.ctx().copy_text(pin.clone());
            }
        }
        None => {
            let _ = Banner::warning("This link has no PIN. Anyone who sees it can take the money.")
                .show(ui, th);
        }
    }
    ui.add_space(space::SM);
    kit::kv(ui, th, "They receive", &snap.display_amount(new.gift));
    kit::kv(ui, th, "You paid", &snap.display_amount(new.total_cost));
    kit::kv(
        ui,
        th,
        "Claimable until",
        &format!("{} UTC", format_utc_minute(new.expiry_unix)),
    );
    kit::note(
        ui,
        th,
        "If nobody claims it by then, the network returns the money to you by itself. Until then \
         it can't be taken back.",
    );
    let done = if new.pin.is_some() {
        "Done, I've passed both on"
    } else {
        "Done, I've sent it"
    };
    if kit::secondary(ui, th, Icon::Check, done).clicked() {
        st.qr = None;
        send(cx, CashLinkCommand::DismissNew);
    }
}

/// What the PIN choice adds up to: `Ok(None)` for a made PIN or none, `Ok(Some)` for the
/// sender's own, and `Err` while their own is too short.
fn own_pin(ui: &mut egui::Ui, cx: &Cx, st: &mut CashState) -> Result<Option<String>, ()> {
    let th = &cx.th;
    match st.pin_kind {
        PIN_OWN => {
            let checked = normalize_cash_link_pin(&st.own_pin).map(str::to_owned);
            let shown_error = match &checked {
                Err(e) if !st.own_pin.trim().is_empty() => Some(e.to_string()),
                _ => None,
            };
            TextField::new("Your PIN or passphrase", &mut st.own_pin)
                .hint("At least 4 characters")
                .error(shown_error.as_deref())
                .show(ui, th);
            kit::note(
                ui,
                th,
                "A few words are much harder to guess than a few digits. Use them for larger \
                 amounts.",
            );
            checked.map(Some).map_err(|_| ())
        }
        PIN_NONE => {
            let _ = Banner::warning("Without a PIN, anyone who sees the link can take the money.")
                .show(ui, th);
            Ok(None)
        }
        _ => {
            kit::note(
                ui,
                th,
                &format!("You'll get a {PIN_DIGITS}-digit PIN to tell them when the link is made."),
            );
            Ok(None)
        }
    }
}

fn make(ui: &mut egui::Ui, cx: &Cx, st: &mut CashState) {
    let (snap, th) = (cx.snap, &cx.th);
    if snap.cash_links.latest.is_some() {
        new_link(ui, cx, st);
        return;
    }
    TextField::new("They receive (XCR)", &mut st.amount)
        .hint("20.00")
        .show(ui, th);
    ui.add_space(space::XS);
    kit::note(ui, th, "PIN");
    choices(
        ui,
        &mut st.pin_kind,
        &["Make one for me", "My own", "No PIN"],
    );
    let own = own_pin(ui, cx, st);
    ui.add_space(space::XS);
    kit::note(ui, th, "Claimable for");
    choices(ui, &mut st.days, &DAY_LABELS);

    let amount = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
    let total = amount.map(|a| a.saturating_add(fee()).saturating_add(fee()));
    // The button says what is missing instead of greying out silently (Nielsen 5 and 9).
    let (label, can) = if amount.is_none() {
        ("Enter an amount", false)
    } else if own.is_err() {
        ("Enter a PIN of 4 characters or more", false)
    } else if total.is_some_and(|t| t > snap.available_wallet_balance()) {
        ("Not enough XCR", false)
    } else {
        ("Review link", true)
    };
    ui.add_space(space::SM);
    if !primary_button(ui, &th.pal, label, can).clicked() {
        return;
    }
    let (Some(amount), Some(total), Ok(own)) = (amount, total, own) else {
        return;
    };
    let days = DAYS[st.days.min(DAYS.len() - 1)].clamp(1, MAX_DAYS);
    let (pin, pin_line) = match (st.pin_kind, own) {
        (PIN_OWN, Some(p)) => (PinChoice::Own(p), String::from("Your own")),
        (PIN_NONE, _) => (PinChoice::NoPin, String::from("None")),
        _ => (
            PinChoice::Made,
            format!("{PIN_DIGITS} digits, made for you"),
        ),
    };
    review::request(
        ui.ctx(),
        make_review(snap, amount, total, pin, pin_line, days),
    );
}

fn make_review(
    snap: &UiSnapshot,
    amount: Amount,
    total: Amount,
    pin: PinChoice,
    pin_line: String,
    days: u32,
) -> Review {
    let no_pin = pin == PinChoice::NoPin;
    let r = Review::new(
        "You're making a cash link",
        "Make link",
        UserCommand::CashLinks(CashLinkCommand::Create { amount, pin, days }),
    )
    .hero(format!("−{}", snap.display_amount(total)))
    .summary(format!(
        "Whoever claims the link receives {}.",
        snap.display_amount(amount)
    ))
    .line("They receive", snap.display_amount(amount))
    .line("Their fee to collect it", snap.display_amount(fee()))
    .line("Network fee", snap.display_amount(fee()))
    .line("Total", snap.display_amount(total))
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
    .line("Network", network_label(snap.active_mode));
    if no_pin {
        r.warn("With no PIN, anyone who sees the link can take the money, and so can a chat app that opens links.")
    } else {
        r.warn("Whoever has both the link and the PIN can take the money. Send the link in a message and tell them the PIN another way.")
            .warn("A short PIN stops link previews and passers-by. It doesn't stop someone who has the link and tries every PIN: for larger amounts use a long passphrase.")
    }
}

/// Each link's state as a word and an icon, never colour alone (`docs/DESIGN.md` §1.3). Only an
/// expired, unclaimed link says it can be clicked, because only that one can be acted on.
fn row_chip(v: &HeldPaymentView, now: u64) -> StatusChip {
    match v.status {
        HeldStatus::Claimed => StatusChip::new(Tone::Success, Icon::Confirmed, "Claimed"),
        HeldStatus::Reclaimed => StatusChip::new(Tone::Neutral, Icon::Undo, "Came back to you"),
        _ if cash_link_needs_take_back(v, now) => {
            StatusChip::new(Tone::Warning, Icon::Warning, "Expired · click to take back")
        }
        HeldStatus::Waiting => StatusChip::expires(format!(
            "Unclaimed · expires {}",
            when(v.record.expiry_unix, now)
        )),
        HeldStatus::Unknown => StatusChip::new(Tone::Neutral, Icon::Info, "Checking…"),
    }
}

fn mine(ui: &mut egui::Ui, cx: &Cx) {
    let (snap, th) = (cx.snap, &cx.th);
    let now = now_unix();
    if snap.cash_links.mine.is_empty() {
        xcr_ui::EmptyState::new(
            Icon::Link,
            if snap.cash_links.loaded {
                "No cash links yet"
            } else {
                "Loading…"
            },
            "Links you make show here with whether they were claimed.",
        )
        .show(ui, th);
        return;
    }
    for v in &snap.cash_links.mine {
        let r = &v.record;
        // The record holds the gift and the fee the claimer pays to collect it.
        let gift = r.amount.checked_sub(fee()).unwrap_or(r.amount);
        let title = format!("Link for {}", snap.display_amount(gift));
        let actionable = cash_link_needs_take_back(v, now);
        let chip = row_chip(v, now);
        let said = chip.text.clone();
        let mut row = ListRow::new(&title)
            .avatar(Avatar::Icon(Icon::Link, Tone::Info))
            .chip(chip);
        // Only a row that does something looks pressable (Nielsen 4, consistency).
        if !actionable {
            row = row.static_row();
        }
        let resp = row.show(ui, th);
        // The chip says whether it was claimed; a screen reader hears that too (WCAG 1.3.1).
        kit::name_row(&resp, actionable, &[&title, &said]);
        if resp.clicked() && actionable {
            review::request(
                ui.ctx(),
                take_back_review(snap, r.claim_id, r.amount, r.expiry_unix, now),
            );
        }
    }
    kit::note(
        ui,
        th,
        "An unclaimed link comes back by itself when it expires, usually within a minute. It \
         can't be taken back before then.",
    );
    kit::note(
        ui,
        th,
        "Links and PINs aren't kept on this computer. If you lose one, let it expire and make a \
         new one.",
    );
}

pub(super) fn take_back_review(
    snap: &UiSnapshot,
    claim_id: Hash32,
    amount: Amount,
    expiry_unix: u64,
    now: u64,
) -> Review {
    Review::new(
        "You're taking back a cash link",
        "Take back",
        UserCommand::CashLinks(CashLinkCommand::TakeBack(claim_id)),
    )
    .hero(format!("+{}", snap.display_amount(amount)))
    .line("It expired", when(expiry_unix, now))
    .line("Network fee", "None")
    .warn(
        "The network returns an expired link by itself. This only brings it back a little sooner.",
    )
}
