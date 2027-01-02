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

//! Silent SOS, the owner's setup under Security: guardians, the courier that pays for alarms,
//! the payment size that raises one, and a test.
//!
//! This screen looks and behaves the same in the decoy wallet as in a wallet with no duress PIN:
//! the settings open only with the passcode and the duress PIN, and in the decoy core refuses
//! them with the one answer a wallet without a decoy gets. It never shows whether SOS is set up
//! until they are given.

use egui::{RichText, Ui};
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;
use xcr_sdk::silent_sos::{DEFAULT_SOS_TICKETS, MAX_SOS_GUARDIANS};
use xcr_wallet::silent_sos::{SOS_CARRIER_AMOUNT, SOS_COURIER_FLOAT};

use super::{PasteField, State};
use crate::core::controller::safety::SafetyCommand;
use crate::core::controller::safety::sos::SosCommand;
use crate::core::{Command, Controller, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette};
use crate::ui::widgets::{self, Tone};

/// What the owner and the guardian are typing.
pub struct Form {
    passcode: String,
    pin: String,
    pub(super) guardian_to: String,
    guardian_name: String,
    my_name: String,
    tickets: u16,
    threshold: String,
    editing_threshold: bool,
    pub(super) pack: String,
    pub(super) ward_name: String,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            passcode: String::new(),
            pin: String::new(),
            guardian_to: String::new(),
            guardian_name: String::new(),
            my_name: String::new(),
            tickets: DEFAULT_SOS_TICKETS,
            threshold: String::new(),
            editing_threshold: false,
            pack: String::new(),
            ward_name: String::new(),
        }
    }
}

impl Form {
    /// Drops what was typed for the settings, on lock or when they close.
    pub fn scrub(&mut self) {
        self.passcode.clear();
        self.pin.clear();
    }
}

pub(super) fn cmd(c: SosCommand) -> Command {
    Command::Safety(SafetyCommand::Sos(c))
}

pub(super) fn sos(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "If someone forces you to open your wallet, type your duress PIN: a decoy wallet opens. If money leaves the decoy, people you chose are quietly told, and they can cancel a forced withdrawal from its Safety Vault. Nothing in the decoy shows it.",
    );
    if !snap.sos.open {
        open_card(ui, pal, snap, ctrl, st);
        return None;
    }
    let mut review = None;
    if let Some(r) = guardians_card(ui, pal, snap, ctrl, st) {
        review = Some(r);
    }
    if let Some(r) = courier_card(ui, pal, snap) {
        review = Some(r);
    }
    threshold_card(ui, pal, snap, ctrl, st);
    if widgets::tertiary(ui, pal, "Close SOS settings").clicked() {
        st.sos.scrub();
        ctrl.send(cmd(SosCommand::Close));
    }
    review
}

fn open_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let f = &mut st.sos;
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "SOS settings");
        widgets::note(
            ui,
            pal,
            "They open with your passcode and your duress PIN together, so nobody who has only one of them can see or change them. Set a duress PIN first, under Duress.",
        );
        let _ = widgets::password(ui, pal, "Passcode", &mut f.passcode);
        let _ = widgets::password(ui, pal, "Duress PIN", &mut f.pin);
        let (label, can) = if f.passcode.is_empty() {
            ("Enter your passcode", false)
        } else if f.pin.is_empty() {
            ("Enter your duress PIN", false)
        } else if snap.busy.is_some() {
            ("Please wait…", false)
        } else {
            ("Open SOS settings", true)
        };
        if widgets::primary(ui, pal, label, can).clicked() {
            ctrl.send(cmd(SosCommand::Open {
                passcode: std::mem::take(&mut f.passcode),
                pin: std::mem::take(&mut f.pin),
            }));
        }
    });
}

fn guardians_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let v = &snap.sos;
    let mut review = None;
    widgets::group_header(ui, pal, "Your guardians");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if let Some((name, pack)) = &v.pack {
            // The one step left after enrolling, shown right after it (feedback: what next).
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                &format!(
                    "Send {name} their pack now. It is sealed so only their wallet can open it: send it by any message app. They add it under Family and recovery, I look after."
                ),
            );
            ui.horizontal(|ui| {
                if widgets::pill_icon(ui, pal, xcr_ui::Icon::Copy, "Copy pack").clicked() {
                    ui.ctx().copy_text(pack.clone());
                }
                if widgets::pill(ui, pal, "Sent").clicked() {
                    ctrl.send(cmd(SosCommand::DismissPack));
                }
            });
            widgets::row_divider(ui, pal, 0.0);
        }
        if let Some(d) = v.decoy {
            widgets::kv(ui, pal, "Decoy wallet", d.short_hex());
        }
        if v.guardians.is_empty() {
            widgets::note(
                ui,
                pal,
                "No guardians yet. Choose people who keep this app on their phone and would act if you were in danger.",
            );
        } else {
            // Calm completion state for a safe habit, nothing more.
            widgets::ok_line(
                ui,
                pal,
                &format!(
                    "{} guardian{} will be told.",
                    v.guardians.len(),
                    if v.guardians.len() == 1 { "" } else { "s" }
                ),
            );
        }
        for (i, g) in v.guardians.iter().enumerate() {
            ui.push_id(("sos_guardian", i), |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&g.name).strong().color(pal.text));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if widgets::pill(ui, pal, "Remove").clicked() {
                            ctrl.send(cmd(SosCommand::Remove(g.name.clone())));
                        }
                    });
                });
                ui.label(
                    RichText::new(format!(
                        "Can cancel the decoy's vault withdrawals {} to {}",
                        g.first, g.last
                    ))
                    .size(CAPTION)
                    .color(pal.text_muted),
                );
                if g.running_out {
                    widgets::callout(
                        ui,
                        pal,
                        Tone::Warning,
                        &format!(
                            "The decoy's vault is near the end of {}'s cancellations. Remove them and enrol them again.",
                            g.name
                        ),
                    );
                }
                widgets::row_divider(ui, pal, 0.0);
            });
        }
        if v.guardians.len() >= MAX_SOS_GUARDIANS {
            widgets::note(
                ui,
                pal,
                &format!("{MAX_SOS_GUARDIANS} guardians is the most there can be."),
            );
            return;
        }
        let f = &mut st.sos;
        widgets::label(ui, pal, "Add a guardian");
        let paste = widgets::field_with_action(
            ui,
            pal,
            "Their @handle or private address",
            &mut f.guardian_to,
            "@handle",
            Some("Paste"),
        )
        .1;
        if paste {
            st.paste = Some(PasteField::SosGuardianTo);
        }
        let f = &mut st.sos;
        widgets::field(ui, pal, "Their name", &mut f.guardian_name, "e.g. Ana");
        widgets::field(
            ui,
            pal,
            "Your name, as they know you",
            &mut f.my_name,
            "e.g. Sam",
        );
        widgets::label(ui, pal, "Withdrawals they can cancel");
        ui.horizontal_wrapped(|ui| {
            for n in [4u16, 8, 16] {
                if widgets::chip(ui, pal, &n.to_string(), f.tickets == n).clicked() {
                    f.tickets = n;
                }
            }
        });
        let (label, can) = if f.guardian_to.trim().is_empty() {
            ("Enter their @handle or address", false)
        } else if f.guardian_name.trim().is_empty() {
            ("Enter their name", false)
        } else if f.my_name.trim().is_empty() {
            ("Enter your name", false)
        } else if snap.busy.is_some() {
            ("Please wait…", false)
        } else {
            ("Review", true)
        };
        if widgets::primary(ui, pal, label, can).clicked() {
            review = Some(
                Review::new(
                    format!("You're making {} your guardian", f.guardian_name.trim()),
                    "Enrol",
                    cmd(SosCommand::Enrol {
                        to: std::mem::take(&mut f.guardian_to),
                        name: std::mem::take(&mut f.guardian_name),
                        my_name: f.my_name.trim().to_owned(),
                        tickets: f.tickets,
                    }),
                )
                .summary("Your decoy wallet signs cancellations of its next vault withdrawals, sealed for them alone.")
                .detail("If money leaves the decoy, their app is told and cancels a forced vault withdrawal before it unlocks.")
                .line("Withdrawals they can cancel", f.tickets.to_string())
                .line("Network fee", "None")
                .warn("They can cancel a withdrawal you wanted too, at any time: you would queue it again. Choose someone you trust.")
                .warn("Removing them later stops telling them, but the cancellations they hold keep working until the decoy's vault has passed those numbers."),
            );
        }
    });
    review
}

fn courier_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot) -> Option<Review> {
    let v = &snap.sos;
    if v.guardians.is_empty() {
        return None;
    }
    let mut review = None;
    widgets::group_header(ui, pal, "Paying for alarms");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            &format!(
                "Each guardian is told by a private payment of {}. A separate courier pays for them, so the decoy's balance doesn't move.",
                snap.show(SOS_CARRIER_AMOUNT)
            ),
        );
        let alarms = v
            .courier
            .map(|held| held.bits() / v.alarm_cost.bits().max(1));
        match (v.courier, alarms) {
            (Some(held), Some(n)) if n >= 2 => widgets::ok_line(
                ui,
                pal,
                &format!("The courier holds {}: enough for {n} alarms.", snap.show(held)),
            ),
            (Some(held), _) => widgets::callout(
                ui,
                pal,
                Tone::Warning,
                &format!(
                    "The courier holds {}. Fill it: when it runs dry an alarm is paid from the decoy's own balance, where someone could notice.",
                    snap.show(held)
                ),
            ),
            (None, _) => widgets::note(ui, pal, "Asking the network what the courier holds…"),
        }
        let need = SOS_COURIER_FLOAT.saturating_add(fee());
        let (label, can) = if need > snap.available() {
            ("Not enough XCR to fill it", false)
        } else if snap.busy.is_some() {
            ("Please wait…", false)
        } else {
            ("Fill the courier", true)
        };
        if widgets::primary(ui, pal, label, can).clicked() {
            review = Some(fund_review(snap));
        }
        ui.horizontal_wrapped(|ui| {
            if widgets::pill(ui, pal, "Send a test").clicked() && snap.busy.is_none() {
                review = Some(drill_review(snap));
            }
            if v.courier.is_some_and(|c| c.bits() > 2 * fee().bits())
                && widgets::pill(ui, pal, "Bring the rest back").clicked()
                && snap.busy.is_none()
            {
                review = Some(sweep_review(snap));
            }
        });
    });
    review
}

fn fund_review(snap: &Snapshot) -> Review {
    let shown = snap.show(SOS_COURIER_FLOAT);
    Review::new(
        "You're filling the SOS courier",
        format!("Send {shown}"),
        cmd(SosCommand::Fund(SOS_COURIER_FLOAT)),
    )
    .hero(shown.clone())
    .summary(format!(
        "{shown} goes from this wallet to the courier that pays for alarms."
    ))
    .detail("Nothing on the network connects the courier to your decoy.")
    .line("Network fee", snap.show(fee()))
    .total("Total", snap.show(SOS_COURIER_FLOAT.saturating_add(fee())))
    .warn("You can bring what is left back to this wallet at any time.")
}

fn drill_review(snap: &Snapshot) -> Review {
    let v = &snap.sos;
    Review::new(
        "You're sending your guardians a test",
        "Send test",
        cmd(SosCommand::Drill),
    )
    .summary("Each guardian's app reports a test and cancels nothing.")
    .line("Guardians", v.guardians.len().to_string())
    .line("Paid by the courier", snap.show(v.alarm_cost))
    .warn("Tell them first that it's only a test.")
}

fn sweep_review(snap: &Snapshot) -> Review {
    Review::new(
        "You're bringing the courier's money back",
        "Bring back",
        cmd(SosCommand::Sweep),
    )
    .summary("What the courier holds comes back to this wallet, less two network fees.")
    .line("Network fees", snap.show(fee().saturating_add(fee())))
    .warn("Until you fill it again, an alarm is paid from the decoy's own balance, where someone could notice.")
}

fn threshold_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let v = &snap.sos;
    if v.guardians.is_empty() {
        return;
    }
    let f = &mut st.sos;
    if !f.editing_threshold {
        f.threshold = v.min_transfer.to_decimal_string();
    }
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "What raises the alarm");
        widgets::note(
            ui,
            pal,
            "Any withdrawal from the decoy's Safety Vault, and any payment from the decoy of at least this much. 0 means every payment.",
        );
        if widgets::field(ui, pal, "Payments from (XCR)", &mut f.threshold, "0")
            .gained_focus()
        {
            f.editing_threshold = true;
        }
        let parsed = parse_decimal_xcr(f.threshold.trim()).or_else(|| {
            (f.threshold.trim() == "0").then_some(Amount::ZERO)
        });
        let (label, can) = match parsed {
            None => ("Enter an amount like 5", false),
            Some(a) if a == v.min_transfer => ("Saved", false),
            Some(_) => ("Save", true),
        };
        if widgets::secondary(ui, pal, label).clicked()
            && can
            && let Some(a) = parsed
        {
            f.editing_threshold = false;
            ctrl.send(cmd(SosCommand::Threshold(a)));
        }
    });
}
