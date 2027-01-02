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

//! Metered cheques. The payer writes a cheque with a ceiling, passes it on, signs the running
//! total as the service goes, and can cancel. The payee opens a cheque and the latest reading,
//! sees what will be paid, and cashes it once.

use egui::{RichText, Ui};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{Recipient, format_utc_minute, parse_decimal_xcr, parse_recipient};

use super::shared::{QrParts, animated_qr, when};
use super::{PasteField, State};
use crate::core::controller::metered::{ChequeState, MeteredCommand, WrittenCheque};
use crate::core::{Command, Controller, Snapshot, fee, now_secs};
use crate::ui::Review;
use crate::ui::theme::{BODY, Palette, SPACE_S, SUBHEAD};
use crate::ui::widgets;

mod cash;

use cash::{Opened, get_paid};

/// Which side of a metered cheque is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MeterMode {
    #[default]
    Pay,
    GetPaid,
}

/// How long a new cheque is good for. A few presets that fit a fill-up, a charge or a ride
/// (Hick's law), six hours by default: an open cheque is open spending power, so it should not
/// outlive the service by much.
const GOOD_FOR: [(&str, u64); 4] = [
    ("1 hour", 3_600),
    ("6 hours", 6 * 3_600),
    ("1 day", 86_400),
    ("7 days", 7 * 86_400),
];

pub(in crate::ui) struct MeterState {
    pub(in crate::ui) mode: MeterMode,
    pub(super) payee: String,
    pub(super) ceiling: String,
    good_for: usize,
    /// The cheque a new reading is being typed for.
    reading_for: Option<Hash32>,
    pub(super) total: String,
    /// What the payee was handed.
    pub(super) cheque_in: String,
    pub(super) reading_in: String,
    opened: Option<Opened>,
    /// The received cheque the network was last asked about.
    looked_for: Option<Hash32>,
    qr: QrParts,
}

impl Default for MeterState {
    fn default() -> Self {
        Self {
            mode: MeterMode::Pay,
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
    /// A cheque that arrived by scan or paste: open Get paid on it.
    pub(super) fn open_cheque(&mut self, text: &str) {
        self.cheque_in = text.trim().to_owned();
        self.mode = MeterMode::GetPaid;
    }

    /// A reading that arrived by scan or paste.
    pub(super) fn open_reading(&mut self, text: &str) {
        self.reading_in = text.trim().to_owned();
        self.mode = MeterMode::GetPaid;
    }
}

/// A reason from the rules as a sentence.
fn sentence(why: &str) -> String {
    let mut c = why.trim().chars();
    let mut s: String = match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => return String::new(),
    };
    if !s.ends_with(['.', '!', '?']) {
        s.push('.');
    }
    s
}

fn send(ctrl: &Controller, c: MeteredCommand) {
    ctrl.send(Command::Metered(c));
}

pub(super) fn metered(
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
        "For fuel, charging or a taxi, where the price is only known at the end. The payer sets \
         the most that can be taken and signs the running total as it goes. The payee is paid the \
         last total signed, never more.",
    );
    ui.horizontal_wrapped(|ui| {
        // Two sides, two chips: a person is only ever one of them for a given cheque, so each
        // sees only their own steps (progressive disclosure).
        for (m, label) in [(MeterMode::Pay, "Pay"), (MeterMode::GetPaid, "Get paid")] {
            if widgets::chip(ui, pal, label, st.meter.mode == m).clicked() {
                st.meter.mode = m;
            }
        }
    });
    match st.meter.mode {
        MeterMode::Pay => pay(ui, pal, snap, ctrl, st),
        MeterMode::GetPaid => get_paid(ui, pal, snap, ctrl, st),
    }
}

/// The cheque or reading to pass to the payee now.
fn shown(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut MeterState) {
    let Some(code) = &snap.metered.shown else {
        return;
    };
    let title = match code.reading {
        Some(total) => format!("Reading to pass on: {} so far", snap.show(total)),
        None => String::from("Cheque to pass on"),
    };
    widgets::group_header(ui, pal, &title);
    animated_qr(ui, pal, &mut st.qr, &code.qr_parts);
    if code.qr_parts.len() > 1 {
        widgets::note(
            ui,
            pal,
            "It's too long for one QR code, so the codes change. The payee keeps their camera on \
             them until all are read. Or copy it across.",
        );
    }
    ui.horizontal_wrapped(|ui| {
        let copy = if code.reading.is_some() {
            "Copy reading"
        } else {
            "Copy cheque"
        };
        if widgets::pill(ui, pal, copy).clicked() {
            ui.ctx().copy_text(code.text.clone());
        }
        if widgets::pill(ui, pal, "Done").clicked() {
            send(ctrl, MeteredCommand::DismissShown);
        }
    });
    ui.add_space(SPACE_S);
}

fn pay(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    shown(ui, pal, snap, ctrl, &mut st.meter);

    widgets::group_header(ui, pal, "Write a cheque");
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Payee",
        &mut st.meter.payee,
        "@station or address:…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::MeterPayee);
    }
    let m = &mut st.meter;
    widgets::amount(
        ui,
        pal,
        "The most they can take",
        &mut m.ceiling,
        "XCR",
        None,
    );
    widgets::label(ui, pal, "Good for");
    ui.horizontal_wrapped(|ui| {
        for (i, (label, _)) in GOOD_FOR.iter().enumerate() {
            if widgets::chip(ui, pal, label, m.good_for == i).clicked() {
                m.good_for = i;
            }
        }
    });
    let payee = m.payee.trim().to_owned();
    let payee_ok = matches!(
        parse_recipient(&payee).map(|p| p.recipient),
        Ok(Recipient::Account(_) | Recipient::Handle(_))
    );
    let ceiling = parse_decimal_xcr(m.ceiling.trim()).filter(|a| !a.is_zero());
    let (label, can) = if payee.is_empty() {
        ("Enter the payee", false)
    } else if !payee_ok {
        ("Use an @handle or address: string", false)
    } else if ceiling.is_none() {
        ("Enter the most they can take", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review cheque", true)
    };
    ui.add_space(SPACE_S);
    if widgets::primary(ui, pal, label, can).clicked()
        && let Some(ceiling) = ceiling
    {
        let (good_label, secs) = GOOD_FOR[m.good_for.min(GOOD_FOR.len() - 1)];
        let r = Review::new(
            "You're writing a metered cheque",
            "Write cheque",
            Command::Metered(MeteredCommand::Write {
                payee: payee.clone(),
                ceiling,
                valid_secs: secs,
            }),
        )
        .hero(format!("Up to {}", snap.show(ceiling)));
        let r = if payee.starts_with('@') {
            r.recipient(payee)
        } else {
            r.address("Payee", payee)
        };
        review = Some(
            r.line("Good for", good_label)
                .line(
                    "Good until",
                    format_utc_minute(now_secs().saturating_add(secs)),
                )
                .line(
                    "Network fee",
                    format!("{} when it is cashed", snap.show(fee())),
                )
                .line("Network", snap.network.label())
                .warn("Nothing is locked or sent now. The payee can cash at most the latest total you sign, once, before the cheque expires.")
                .warn("If you stop signing, the payee can still cash the last total you signed. Keep this phone with you: only it can sign this cheque's readings."),
        );
    }

    if !snap.metered.written.is_empty() {
        ui.add_space(SPACE_S);
        widgets::group_header(ui, pal, "Cheques you've written");
    }
    let now = now_secs();
    for c in &snap.metered.written {
        if let Some(r) = cheque_row(ui, pal, snap, ctrl, m, c, now) {
            review = Some(r);
        }
    }
    review
}

fn state_label(c: &WrittenCheque, pal: &Palette) -> (&'static str, egui::Color32) {
    match c.state {
        ChequeState::Open => ("Open", pal.success),
        ChequeState::Expired => ("Expired", pal.text_muted),
        ChequeState::Cancelled => ("Cancelled", pal.text_muted),
        ChequeState::Cashed => ("Cashed", pal.text_muted),
        ChequeState::Unknown => ("Checking…", pal.text_muted),
    }
}

fn cheque_row(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    m: &mut MeterState,
    c: &WrittenCheque,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("To {}", c.payee.short_hex()))
                    .size(BODY)
                    .strong()
                    .color(pal.text),
            );
            let (label, col) = state_label(c, pal);
            ui.label(RichText::new(label).size(SUBHEAD).strong().color(col));
        });
        let signed = match c.last_reading {
            Some(t) => format!("Signed so far {}", snap.show(t)),
            None => String::from("Nothing signed yet"),
        };
        let until = if now > c.expiry_unix {
            format!("Expired {}", when(c.expiry_unix, now))
        } else {
            format!("Good until {}", format_utc_minute(c.expiry_unix))
        };
        widgets::note(
            ui,
            pal,
            &format!("Up to {} · {signed} · {until}", snap.show(c.max_amount)),
        );
        if c.state == ChequeState::Cashed {
            widgets::note(
                ui,
                pal,
                "The payee cashed it, for at most the last total you signed.",
            );
        }
        if !c.is_open() {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if widgets::pill(ui, pal, "Show cheque").clicked() {
                send(ctrl, MeteredCommand::Show(c.check_id));
            }
            if widgets::pill(ui, pal, "Sign a reading").clicked() {
                m.reading_for = Some(c.check_id);
                m.total.clear();
            }
            if widgets::pill(ui, pal, "Cancel cheque").clicked() {
                review = Some(
                    Review::new(
                        "You're cancelling a metered cheque",
                        "Cancel cheque",
                        Command::Metered(MeteredCommand::Cancel(c.check_id)),
                    )
                    .hero(format!("Up to {}", snap.show(c.max_amount)))
                    .line("Payee", c.payee.short_hex())
                    .line("Network fee", "None")
                    .warn("The payee can no longer cash it, not even for totals you already signed. Cancelling fails if they cashed it first."),
                );
            }
        });
        if m.reading_for != Some(c.check_id) {
            return;
        }
        // A reading is the running total, not the step since the last one. The field says so,
        // and totals below the last one or above the ceiling are refused here, before the
        // review (Nielsen 5, error prevention), since a signed total can't be taken back.
        widgets::amount(ui, pal, "Total owed so far", &mut m.total, "XCR", None);
        let total = parse_decimal_xcr(m.total.trim()).filter(|a| !a.is_zero());
        let below = c.last_reading.filter(|last| total.is_some_and(|t| t < *last));
        let label = if total.is_none() {
            String::from("Enter the total so far")
        } else if let Some(last) = below {
            format!("Can't be below {}", snap.show(last))
        } else if total.is_some_and(|t| t > c.max_amount) {
            String::from("Above the cheque's limit")
        } else if snap.busy.is_some() {
            String::from("Please wait…")
        } else {
            String::from("Review reading")
        };
        let can = label == "Review reading";
        if widgets::primary(ui, pal, &label, can).clicked()
            && let Some(total) = total
        {
            review = Some(reading_review(snap, c, total));
        }
    });
    review
}

fn reading_review(snap: &Snapshot, c: &WrittenCheque, total: Amount) -> Review {
    let r = Review::new(
        "You're signing a meter reading",
        "Sign reading",
        Command::Metered(MeteredCommand::SignReading {
            check_id: c.check_id,
            total,
        }),
    )
    .hero(snap.show(total))
    .summary(format!(
        "The payee can cash up to {} in all.",
        snap.show(total)
    ))
    .line("Payee", c.payee.short_hex())
    .line("Cheque limit", snap.show(c.max_amount));
    let r = match c.last_reading {
        Some(last) => r.line("Signed before", snap.show(last)),
        None => r,
    };
    r.line("Network fee", "None")
        .warn("This is the whole total so far, not the step since the last reading. You can't sign a lower total afterwards.")
}
