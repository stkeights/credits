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

//! Silent SOS, the owner's setup beside the duress PIN: guardians, the courier that pays for
//! alarms, the payment size that raises one, and a test.
//!
//! This card looks and behaves the same in the decoy wallet as in a real wallet: the settings
//! open only with the wallet password and the duress PIN, and it never shows whether SOS is set
//! up until they are given (`backend/sos.rs` says how the decoy answers them).
//!
//! Says what Credits Mobile's SOS screen says (`xcr-mobile`, `ui/safety/sos.rs`).

use std::sync::mpsc::Sender;

use eframe::egui;
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;
use xcr_sdk::silent_sos::{DEFAULT_SOS_TICKETS, MAX_SOS_GUARDIANS};
use xcr_ui::{Banner, Button, Icon, TextField, Theme, Tone, space};
use xcr_wallet::silent_sos::{SOS_CARRIER_AMOUNT, SOS_COURIER_FLOAT};

use crate::backend::sos::SosCommand;
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::untrusted::shown_or;

use super::shield_card::{act, chip};
use super::shield_sends::fee;

/// What the owner and the guardian are typing.
pub struct SosForm {
    pub(super) password: String,
    pub(super) pin: String,
    guardian_to: String,
    guardian_name: String,
    my_name: String,
    tickets: u16,
    threshold: String,
    editing_threshold: bool,
    pub(super) pack: String,
    pub(super) ward_name: String,
}

impl Default for SosForm {
    fn default() -> Self {
        Self {
            password: String::new(),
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

impl SosForm {
    /// Drops what was typed for the settings, on lock or when they close.
    pub fn scrub(&mut self) {
        self.password.clear();
        self.pin.clear();
    }
}

fn cmd(c: SosCommand) -> UserCommand {
    UserCommand::Sos(c)
}

pub(super) fn sos_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut SosForm,
    tx: &Sender<UserCommand>,
) {
    kit::card(ui, th, "Silent SOS", |ui| {
        kit::para(
            ui,
            th,
            "If someone forces you to open your wallet, type your duress PIN: a decoy wallet opens. If money leaves the decoy, people you chose are quietly told, and they can cancel a forced withdrawal from its Safety Vault. Nothing in the decoy shows it.",
        );
        ui.add_space(space::XS);
        if !snap.sos.open {
            open_form(ui, th, f, tx);
            return;
        }
        kit::split(
            ui,
            f,
            |ui, f| guardians(ui, snap, th, f, tx),
            |ui, f| {
                courier(ui, snap, th);
                threshold(ui, snap, th, f, tx);
            },
        );
        if kit::tertiary(ui, th, "Close SOS settings").clicked() {
            f.scrub();
            let _ = tx.send(cmd(SosCommand::Close));
        }
    });
}

fn open_form(ui: &mut egui::Ui, th: &Theme, f: &mut SosForm, tx: &Sender<UserCommand>) {
    kit::note(
        ui,
        th,
        "The SOS settings open with your wallet password and your duress PIN together, so nobody who has only one of them can see or change them. Set a duress PIN first, under Duress PIN.",
    );
    kit::form(ui, |ui| {
        TextField::new("Wallet password", &mut f.password)
            .password()
            .show(ui, th);
        TextField::new("Duress PIN", &mut f.pin)
            .password()
            .show(ui, th);
        let blocked = if f.password.is_empty() {
            Some("Enter your wallet password")
        } else if f.pin.is_empty() {
            Some("Enter your duress PIN")
        } else {
            None
        };
        if act(ui, th, Button::primary("Open SOS settings"), blocked) {
            let _ = tx.send(cmd(SosCommand::Open {
                password: std::mem::take(&mut f.password),
                pin: std::mem::take(&mut f.pin),
            }));
        }
    });
}

fn guardians(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut SosForm,
    tx: &Sender<UserCommand>,
) {
    let v = &snap.sos;
    kit::subheading(ui, th, "Your guardians");
    if let Some((name, pack)) = &v.pack {
        let name = shown_or(name, 40, "your guardian");
        // The one step left after enrolling, shown right after it (feedback: what next).
        let _ = Banner::warning(&format!("Send {name} their pack now"))
            .message("It is sealed so only their wallet can open it: send it by any message app. They add it under People I look after.")
            .show(ui, th);
        kit::button_row(ui, |ui| {
            if kit::secondary(ui, th, Icon::Copy, "Copy pack").clicked() {
                ui.ctx().copy_text(pack.clone());
            }
            if kit::tertiary(ui, th, "Sent").clicked() {
                let _ = tx.send(cmd(SosCommand::DismissPack));
            }
        });
        kit::divider(ui, th);
    }
    if let Some(d) = v.decoy {
        kit::kv(ui, th, "Decoy wallet", &d.short_hex());
    }
    if v.guardians.is_empty() {
        kit::note(
            ui,
            th,
            "No guardians yet. Choose people who keep this app installed and would act if you were in danger.",
        );
    } else {
        // Calm completion state for a safe habit, nothing more.
        kit::status_line(
            ui,
            th,
            Tone::Success,
            Icon::Check,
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
                ui.label(
                    xcr_ui::TextRole::Body
                        .text(shown_or(&g.name, 40, "Guardian"))
                        .color(th.pal.text),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::tertiary("Remove").compact().show(ui, th).clicked() {
                        let _ = tx.send(cmd(SosCommand::Remove(g.name.clone())));
                    }
                });
            });
            kit::note(
                ui,
                th,
                &format!(
                    "Can cancel the decoy's vault withdrawals {} to {}",
                    g.first, g.last
                ),
            );
            if g.running_out {
                let _ = Banner::warning(&format!(
                    "The decoy's vault is near the end of {}'s cancellations",
                    shown_or(&g.name, 40, "this guardian")
                ))
                .message("Remove them and enrol them again.")
                .show(ui, th);
            }
        });
    }
    if v.guardians.len() >= MAX_SOS_GUARDIANS {
        kit::note(
            ui,
            th,
            &format!("{MAX_SOS_GUARDIANS} guardians is the most there can be."),
        );
        return;
    }
    kit::divider(ui, th);
    kit::subheading(ui, th, "Add a guardian");
    TextField::new("Their @handle or private address", &mut f.guardian_to)
        .hint("@handle")
        .mono()
        .show(ui, th);
    kit::columns(ui, 2, |c| {
        TextField::new("Their name", &mut f.guardian_name)
            .hint("e.g. Ana")
            .show(&mut c[0], th);
        TextField::new("Your name, as they know you", &mut f.my_name)
            .hint("e.g. Sam")
            .show(&mut c[1], th);
    });
    ui.label(
        xcr_ui::TextRole::Subhead
            .text("Withdrawals they can cancel")
            .color(th.pal.text_muted),
    );
    ui.horizontal_wrapped(|ui| {
        for n in [4u16, 8, 16] {
            if chip(ui, &n.to_string(), f.tickets == n) {
                f.tickets = n;
            }
        }
    });
    let blocked = if f.guardian_to.trim().is_empty() {
        Some("Enter their @handle or address")
    } else if f.guardian_name.trim().is_empty() {
        Some("Enter their name")
    } else if f.my_name.trim().is_empty() {
        Some("Enter your name")
    } else {
        None
    };
    if act(ui, th, Button::primary("Review"), blocked) {
        review::request(
            ui.ctx(),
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
}

fn courier(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme) {
    let v = &snap.sos;
    if v.guardians.is_empty() {
        return;
    }
    kit::subheading(ui, th, "Paying for alarms");
    kit::note(
        ui,
        th,
        &format!(
            "Each guardian is told by a private payment of {}. A separate courier pays for them, so the decoy's balance doesn't move.",
            snap.display_amount(SOS_CARRIER_AMOUNT)
        ),
    );
    let alarms = v
        .courier
        .map(|held| held.bits() / v.alarm_cost.bits().max(1));
    match (v.courier, alarms) {
        (Some(held), Some(n)) if n >= 2 => kit::status_line(
            ui,
            th,
            Tone::Success,
            Icon::Check,
            &format!(
                "The courier holds {}: enough for {n} alarms.",
                snap.display_amount(held)
            ),
        ),
        (Some(held), _) => Banner::warning(&format!(
            "The courier holds {}",
            snap.display_amount(held)
        ))
        .message("Fill it: when it runs dry an alarm is paid from the decoy's own balance, where someone could notice.")
        .show(ui, th)
        .response,
        (None, _) => kit::note(ui, th, "Asking the network what the courier holds…"),
    };
    let need = SOS_COURIER_FLOAT.saturating_add(fee());
    let blocked = (need > snap.available_wallet_balance()).then_some("Not enough XCR to fill it");
    kit::button_row(ui, |ui| {
        if act(ui, th, Button::primary("Fill the courier"), blocked) {
            review::request(ui.ctx(), fund_review(snap));
        }
        if Button::secondary("Send a test").show(ui, th).clicked() {
            review::request(ui.ctx(), drill_review(snap));
        }
        if v.courier.is_some_and(|c| c.bits() > 2 * fee().bits())
            && Button::tertiary("Bring the rest back")
                .show(ui, th)
                .clicked()
        {
            review::request(ui.ctx(), sweep_review(snap));
        }
    });
    ui.add_space(space::SM);
}

fn fund_review(snap: &UiSnapshot) -> Review {
    let shown = snap.display_amount(SOS_COURIER_FLOAT);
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
    .line("Network fee", snap.display_amount(fee()))
    .line(
        "Total",
        snap.display_amount(SOS_COURIER_FLOAT.saturating_add(fee())),
    )
    .warn("You can bring what is left back to this wallet at any time.")
}

fn drill_review(snap: &UiSnapshot) -> Review {
    let v = &snap.sos;
    Review::new(
        "You're sending your guardians a test",
        "Send test",
        cmd(SosCommand::Drill),
    )
    .summary("Each guardian's app reports a test and cancels nothing.")
    .line("Guardians", v.guardians.len().to_string())
    .line("Paid by the courier", snap.display_amount(v.alarm_cost))
    .warn("Tell them first that it's only a test.")
}

fn sweep_review(snap: &UiSnapshot) -> Review {
    Review::new(
        "You're bringing the courier's money back",
        "Bring back",
        cmd(SosCommand::Sweep),
    )
    .summary("What the courier holds comes back to this wallet, less two network fees.")
    .line("Network fees", snap.display_amount(fee().saturating_add(fee())))
    .warn("Until you fill it again, an alarm is paid from the decoy's own balance, where someone could notice.")
}

fn threshold(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut SosForm,
    tx: &Sender<UserCommand>,
) {
    let v = &snap.sos;
    if v.guardians.is_empty() {
        return;
    }
    if !f.editing_threshold {
        f.threshold = crate::kit::input_amount(v.min_transfer);
    }
    kit::subheading(ui, th, "What raises the alarm");
    kit::note(
        ui,
        th,
        "Any withdrawal from the decoy's Safety Vault, and any payment from the decoy of at least this much. 0 means every payment.",
    );
    if TextField::new("Payments from (XCR)", &mut f.threshold)
        .hint("0")
        .show(ui, th)
        .changed()
    {
        f.editing_threshold = true;
    }
    let parsed = parse_decimal_xcr(f.threshold.trim())
        .or_else(|| (f.threshold.trim() == "0").then_some(Amount::ZERO));
    let blocked = match parsed {
        None => Some("Enter an amount like 5"),
        Some(a) if a == v.min_transfer => Some("Saved"),
        Some(_) => None,
    };
    if act(ui, th, Button::secondary("Save"), blocked)
        && let Some(a) = parsed
    {
        f.editing_threshold = false;
        let _ = tx.send(cmd(SosCommand::Threshold(a)));
    }
}
