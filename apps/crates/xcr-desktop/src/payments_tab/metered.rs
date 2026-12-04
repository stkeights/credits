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

//! Metered cheques. The payer writes a cheque with a ceiling, passes it on, signs the running
//! total as the service goes, and can cancel. The payee opens a cheque and the latest reading,
//! sees what will be paid, and cashes it once.

use eframe::egui;
use xcr_sdk::{Recipient, format_utc_minute, parse_decimal_xcr, parse_recipient};
use xcr_types::{Amount, Hash32};
use xcr_ui::{Icon, TextField, TextRole, Tone, space};

use crate::backend::metered::{ChequeState, MeteredCommand, WrittenCheque};
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::qr_sequence::{QrParts, animated_qr};
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::primary_button;

use super::metered_cash::{Opened, get_paid};
use super::view::{PaymentsUi, choices, fee, force_open, network_label, now_unix, when};

/// The two sides of a cheque, as `MeterState::mode`.
pub(super) const PAY: usize = 0;
pub(super) const GET_PAID: usize = 1;

/// How long a new cheque is good for. A few presets that fit a fill-up, a charge or a ride
/// (Hick's law), six hours by default: an open cheque is open spending power, so it should not
/// outlive the service by much.
const GOOD_FOR: [(&str, u64); 4] = [
    ("1 hour", 3_600),
    ("6 hours", 6 * 3_600),
    ("1 day", 86_400),
    ("7 days", 7 * 86_400),
];

pub(super) struct MeterState {
    pub(super) mode: usize,
    pub(super) payee: String,
    pub(super) ceiling: String,
    /// An index into [`GOOD_FOR`].
    pub(super) good_for: usize,
    /// The cheque a new reading is being typed for.
    pub(super) reading_for: Option<Hash32>,
    pub(super) total: String,
    /// What the payee was handed.
    pub(super) cheque_in: String,
    pub(super) reading_in: String,
    pub(super) opened: Option<Opened>,
    /// The received cheque the network was last asked about.
    pub(super) looked_for: Option<Hash32>,
    qr: QrParts,
}

impl Default for MeterState {
    fn default() -> Self {
        Self {
            mode: PAY,
            payee: String::new(),
            ceiling: String::new(),
            good_for: 1,
            reading_for: None,
            total: String::new(),
            cheque_in: String::new(),
            reading_in: String::new(),
            opened: None,
            looked_for: None,
            qr: Vec::new(),
        }
    }
}

impl MeterState {
    /// A cheque or a reading arrived through the Send box: open Get paid.
    pub(super) fn open_get_paid(&mut self) {
        self.mode = GET_PAID;
    }
}

pub(super) fn send(cx: &Cx, c: MeteredCommand) {
    cx.send(UserCommand::Metered(c));
}

pub(super) fn metered_card(ui: &mut egui::Ui, cx: &Cx, st: &mut PaymentsUi) {
    let th = &cx.th;
    kit::card(ui, th, "Metered cheques", |ui| {
        // A cheque or reading pasted into the Send box lands here: bring the card into view.
        if force_open(st, "metered").is_some() {
            ui.scroll_to_cursor(Some(egui::Align::TOP));
        }
        kit::note(
            ui,
            th,
            "For fuel, charging or a taxi, where the price is only known at the end. The payer \
             sets the most that can be taken and signs the running total as it goes. The payee \
             is paid the last total signed, never more.",
        );
        ui.add_space(space::XXS);
        // Two sides: a person is only ever one of them for a given cheque, so each sees only
        // their own steps (progressive disclosure).
        choices(ui, &mut st.meter.mode, &["Pay", "Get paid"]);
        ui.add_space(space::XS);
        match st.meter.mode {
            PAY => pay(ui, cx, &mut st.meter),
            _ => get_paid(ui, cx, &mut st.meter),
        }
    });
}

/// The cheque or reading to pass to the payee now.
fn shown(ui: &mut egui::Ui, cx: &Cx, m: &mut MeterState) {
    let (snap, th) = (cx.snap, &cx.th);
    let Some(code) = &snap.metered.shown else {
        return;
    };
    let title = match code.reading {
        Some(total) => format!("Reading to pass on: {} so far", snap.display_amount(total)),
        None => String::from("Cheque to pass on"),
    };
    kit::subheading(ui, th, &title);
    animated_qr(ui, &th.pal, &mut m.qr, &code.qr_parts, 260.0);
    if code.qr_parts.len() > 1 {
        kit::note(
            ui,
            th,
            "It's too long for one QR code, so the codes change. The payee keeps their camera on \
             them until all are read. Or copy it across.",
        );
    }
    kit::button_row(ui, |ui| {
        let copy = if code.reading.is_some() {
            "Copy reading"
        } else {
            "Copy cheque"
        };
        if kit::secondary(ui, th, Icon::Copy, copy).clicked() {
            ui.ctx().copy_text(code.text.clone());
        }
        if kit::secondary(ui, th, Icon::Check, "Done").clicked() {
            send(cx, MeteredCommand::DismissShown);
        }
    });
    kit::divider(ui, th);
}

fn pay(ui: &mut egui::Ui, cx: &Cx, m: &mut MeterState) {
    let (snap, th) = (cx.snap, &cx.th);
    shown(ui, cx, m);

    kit::subheading(ui, th, "Write a cheque");
    ui.columns(2, |c| {
        TextField::new("Payee", &mut m.payee)
            .hint("@station or xcr1_…")
            .show(&mut c[0], th);
        TextField::new("The most they can take (XCR)", &mut m.ceiling)
            .hint("60.00")
            .show(&mut c[1], th);
    });
    ui.add_space(space::XS);
    kit::note(ui, th, "Good for");
    let labels: Vec<&str> = GOOD_FOR.iter().map(|(l, _)| *l).collect();
    choices(ui, &mut m.good_for, &labels);
    let payee = m.payee.trim().to_owned();
    let payee_ok = matches!(
        parse_recipient(&payee).map(|p| p.recipient),
        Ok(Recipient::Pocket(_) | Recipient::Handle(_))
    );
    let ceiling = parse_decimal_xcr(m.ceiling.trim()).filter(|a| !a.is_zero());
    let (label, can) = if payee.is_empty() {
        ("Enter the payee", false)
    } else if !payee_ok {
        ("Use an @handle or xcr1_ address", false)
    } else if ceiling.is_none() {
        ("Enter the most they can take", false)
    } else {
        ("Review cheque", true)
    };
    ui.add_space(space::SM);
    if primary_button(ui, &th.pal, label, can).clicked()
        && let Some(ceiling) = ceiling
    {
        let (good_label, secs) = GOOD_FOR[m.good_for.min(GOOD_FOR.len() - 1)];
        review::request(
            ui.ctx(),
            write_review(snap, payee, ceiling, good_label, secs),
        );
    }

    let now = now_unix();
    if !snap.metered.written.is_empty() {
        kit::divider(ui, th);
        kit::subheading(ui, th, "Cheques you've written");
    }
    for c in &snap.metered.written {
        ui.push_id(c.check_id.0, |ui| cheque_row(ui, cx, m, c, now));
    }
}

fn write_review(
    snap: &UiSnapshot,
    payee: String,
    ceiling: Amount,
    good_label: &str,
    secs: u64,
) -> Review {
    let r = Review::new(
        "You're writing a metered cheque",
        "Write cheque",
        UserCommand::Metered(MeteredCommand::Write {
            payee: payee.clone(),
            ceiling,
            valid_secs: secs,
        }),
    )
    .hero(format!("Up to {}", snap.display_amount(ceiling)));
    let r = if payee.starts_with('@') {
        r.recipient(payee)
    } else {
        r.address("Payee", payee)
    };
    r.line("Good for", good_label)
        .line(
            "Good until",
            format!("{} UTC", format_utc_minute(now_unix().saturating_add(secs))),
        )
        .line(
            "Network fee",
            format!("{} when it is cashed", snap.display_amount(fee())),
        )
        .line("Network", network_label(snap.active_mode))
        .warn("Nothing is locked or sent now. The payee can cash at most the latest total you sign, once, before the cheque expires.")
        .warn("If you stop signing, the payee can still cash the last total you signed. Keep this computer at hand: only it can sign this cheque's readings.")
}

/// Where a cheque stands, as a word and an icon (never colour alone).
fn state_line(c: &WrittenCheque) -> (Tone, Icon, &'static str) {
    match c.state {
        ChequeState::Open => (Tone::Success, Icon::Confirmed, "Open"),
        ChequeState::Expired => (Tone::Neutral, Icon::Timer, "Expired"),
        ChequeState::Cancelled => (Tone::Neutral, Icon::Cancelled, "Cancelled"),
        ChequeState::Cashed => (Tone::Neutral, Icon::Check, "Cashed"),
        ChequeState::Unknown => (Tone::Neutral, Icon::Syncing, "Checking…"),
    }
}

fn cheque_row(ui: &mut egui::Ui, cx: &Cx, m: &mut MeterState, c: &WrittenCheque, now: u64) {
    let (snap, th) = (cx.snap, &cx.th);
    th.pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                TextRole::Headline
                    .text(format!("To {}", c.payee.short_hex()))
                    .color(th.pal.text),
            );
            let (tone, icon, word) = state_line(c);
            kit::status_line(ui, th, tone, icon, word);
        });
        let signed = match c.last_reading {
            Some(t) => format!("Signed so far {}", snap.display_amount(t)),
            None => String::from("Nothing signed yet"),
        };
        let until = if now > c.expiry_unix {
            format!("Expired {}", when(c.expiry_unix, now))
        } else {
            format!("Good until {} UTC", format_utc_minute(c.expiry_unix))
        };
        kit::note(
            ui,
            th,
            &format!(
                "Up to {} · {signed} · {until}",
                snap.display_amount(c.max_amount)
            ),
        );
        if c.state == ChequeState::Cashed {
            kit::note(
                ui,
                th,
                "The payee cashed it, for at most the last total you signed.",
            );
        }
        if !c.is_open() {
            return;
        }
        kit::button_row(ui, |ui| {
            if kit::secondary(ui, th, Icon::QrCode, "Show cheque").clicked() {
                send(cx, MeteredCommand::Show(c.check_id));
            }
            if kit::secondary(ui, th, Icon::Edit, "Sign a reading").clicked() {
                m.reading_for = Some(c.check_id);
                m.total.clear();
            }
            if kit::secondary(ui, th, Icon::Close, "Cancel cheque").clicked() {
                review::request(ui.ctx(), cancel_review(snap, c));
            }
        });
        if m.reading_for != Some(c.check_id) {
            return;
        }
        // A reading is the running total, not the step since the last one. The field says so,
        // and totals below the last one or above the ceiling are refused here, before the
        // review (Nielsen 5, error prevention), since a signed total can't be taken back.
        TextField::new("Total owed so far (XCR)", &mut m.total)
            .hint("25.50")
            .show(ui, th);
        let total = parse_decimal_xcr(m.total.trim()).filter(|a| !a.is_zero());
        let below = c
            .last_reading
            .filter(|last| total.is_some_and(|t| t < *last));
        let label = if total.is_none() {
            String::from("Enter the total so far")
        } else if let Some(last) = below {
            format!("Can't be below {}", snap.display_amount(last))
        } else if total.is_some_and(|t| t > c.max_amount) {
            String::from("Above the cheque's limit")
        } else {
            String::from("Review reading")
        };
        let can = label == "Review reading";
        ui.add_space(space::XS);
        if primary_button(ui, &th.pal, &label, can).clicked()
            && let Some(total) = total
        {
            review::request(ui.ctx(), reading_review(snap, c, total));
        }
    });
    ui.add_space(space::XS);
}

/// The review for cancelling a cheque this wallet wrote: from the cheque, and from the toast's
/// Undo right after writing it.
pub(crate) fn cancel_review(snap: &UiSnapshot, c: &WrittenCheque) -> Review {
    Review::new(
        "You're cancelling a metered cheque",
        "Cancel cheque",
        UserCommand::Metered(MeteredCommand::Cancel(c.check_id)),
    )
    .hero(format!("Up to {}", snap.display_amount(c.max_amount)))
    .line("Payee", c.payee.short_hex())
    .line("Network fee", "None")
    .warn("The payee can no longer cash it, not even for totals you already signed. Cancelling fails if they cashed it first.")
}

fn reading_review(snap: &UiSnapshot, c: &WrittenCheque, total: Amount) -> Review {
    let r = Review::new(
        "You're signing a meter reading",
        "Sign reading",
        UserCommand::Metered(MeteredCommand::SignReading {
            check_id: c.check_id,
            total,
        }),
    )
    .hero(snap.display_amount(total))
    .summary(format!(
        "The payee can cash up to {} in all.",
        snap.display_amount(total)
    ))
    .line("Payee", c.payee.short_hex())
    .line("Cheque limit", snap.display_amount(c.max_amount));
    let r = match c.last_reading {
        Some(last) => r.line("Signed before", snap.display_amount(last)),
        None => r,
    };
    r.line("Network fee", "None")
        .warn("This is the whole total so far, not the step since the last reading. You can't sign a lower total afterwards.")
}
