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

//! The scam shield, owner's side, continued: registering the co-pilot's code on the network
//! (through the review), and the payments the shield held, with the co-pilot's requests to
//! cancel and a cancel code to hand over.

use std::sync::mpsc::Sender;

use eframe::egui;
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::cosigner_cancel::parse_copilot_key_code;
use xcr_ui::{Banner, Button, Icon, TextField, Theme, Tone};
use xcr_wallet::cancellable::{time_left_label, window_label};

use crate::backend::cancellable::CancellableCommand;
use crate::backend::shield::{Registered, ShieldCommand};
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::untrusted::shown;

use super::shield_card::{ShieldForm, act, send, short_code};

pub(super) fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn cmd(c: ShieldCommand) -> UserCommand {
    UserCommand::Shield(c)
}

/// Registering the co-pilot's code on the network, so they can cancel without the owner.
pub(super) fn register_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut ShieldForm,
    now: u64,
) {
    let v = &snap.shield;
    kit::card(ui, th, "Let them cancel by themselves", |ui| {
        kit::note(
            ui,
            th,
            "Register your co-pilot's code on the network and they can cancel a payment you make with a cancel window, with their own key, even if you can't be reached. The money always comes back to you: they can stop a payment and never send one.",
        );
        if let Some((next, at)) = v.registered_pending.as_ref().filter(|(_, at)| now < *at) {
            let what = match next {
                Some(code) => format!("the code {} takes over", short_code(code)),
                None => String::from("nobody is registered"),
            };
            let _ = Banner::warning("A change is waiting on the network")
                .message(&format!(
                    "In {} {what}. Payments you make before then keep the co-pilot they were made with.",
                    time_left_label(at - now)
                ))
                .show(ui, th);
        }
        let wait = if v.register_delay_secs == 0 {
            String::from("the network's longest cancel window")
        } else {
            window_label(v.register_delay_secs)
        };
        match &v.registered {
            Registered::Unknown => {
                kit::note(
                    ui,
                    th,
                    if snap.node_online {
                        "Asking the network who is registered…"
                    } else {
                        "Can't reach the network to see who is registered."
                    },
                );
            }
            Registered::Code(code) => {
                kit::status_line(
                    ui,
                    th,
                    Tone::Success,
                    Icon::Check,
                    "A co-pilot is registered on the network.",
                );
                kit::kv(ui, th, "Their code", &short_code(code));
                if Button::secondary("Remove from the network")
                    .compact()
                    .show(ui, th)
                    .clicked()
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're removing your co-pilot from the network",
                            "Remove",
                            cmd(ShieldCommand::Unregister),
                        )
                        .summary(format!(
                            "After {wait}, nobody but you can cancel your payments."
                        ))
                        .line("Their code", short_code(code))
                        .line("Takes effect after", wait.clone())
                        .line("Network fee", snap.display_amount(fee()))
                        .warn("Payments you make before it takes effect keep this co-pilot. If someone is telling you to do this, stop and talk to someone you trust."),
                    );
                }
            }
            Registered::Nobody => {}
        }
        // Nothing to register against until the network has said who is there now.
        if matches!(v.registered, Registered::Unknown) {
            return;
        }
        TextField::new("Your co-pilot's code", &mut f.co_pilot_code)
            .hint("Starts with xcrcopilot1_")
            .mono()
            .show(ui, th);
        let code = f.co_pilot_code.trim().to_owned();
        let replacing = matches!(v.registered, Registered::Code(_));
        let blocked = if code.is_empty() {
            Some("Paste their code")
        } else if parse_copilot_key_code(&code).is_none() {
            Some("That isn't a co-pilot code")
        } else if code == v.my_code {
            Some("That is your own code")
        } else if fee() > snap.available_wallet_balance() {
            Some("Not enough XCR for the fee")
        } else {
            None
        };
        let label = if replacing {
            "Review the replacement"
        } else {
            "Review"
        };
        if act(ui, th, Button::primary(label), blocked) {
            f.co_pilot_code.clear();
            let mut r = Review::new(
                "You're registering a co-pilot on the network",
                "Register",
                cmd(ShieldCommand::Register(code.clone())),
            )
            .summary("They can cancel a payment you make with a cancel window, while its window is open.")
            .detail("A cancelled payment comes back to your own wallet. They can never send your money anywhere.")
            .line("Their code", short_code(&code))
            .line("Network fee", snap.display_amount(fee()))
            .warn("Check the code with them over a call you started. Whoever holds this code's key can cancel your payments.");
            r = if replacing {
                r.line("Takes effect after", wait.clone()).warn(
                    "Until then your current co-pilot stays, and payments made before keep them.",
                )
            } else {
                r.line("Takes effect", "At once")
                    .warn(format!("Removing or replacing them later waits {wait}."))
            };
            review::request(ui.ctx(), r);
        }
    });
}

/// Payments the shield held, with the co-pilot's requests to cancel first.
pub(super) fn sends_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    tx: &Sender<UserCommand>,
    now: u64,
) {
    let v = &snap.shield;
    if v.sends.is_empty() {
        return;
    }
    kit::card(ui, th, "Payments the shield held", |ui| {
        // What needs acting on first (recognition over recall: nobody has to hunt for it).
        let mut rows: Vec<_> = v.sends.iter().collect();
        rows.sort_by_key(|s| !(s.asked && !s.cancelled && now < s.cancel_until_unix));
        for (i, s) in rows.into_iter().enumerate() {
            ui.push_id(("shielded", i), |ui| {
                let open = !s.cancelled && now < s.cancel_until_unix;
                ui.horizontal_wrapped(|ui| {
                    ui.label(kit::figure(snap.display_amount(s.amount), th.pal.text));
                    ui.label(
                        xcr_ui::TextRole::Subhead
                            .text(format!("to {}", short_code(&shown(&s.to, 120))))
                            .color(th.pal.text_muted),
                    );
                });
                let state = if s.cancelled {
                    String::from("Cancelled: the money came back to you")
                } else if open {
                    format!(
                        "You can cancel for {}",
                        time_left_label(s.cancel_until_unix - now)
                    )
                } else {
                    String::from("Its window has closed: final")
                };
                kit::note(ui, th, &state);
                if open && s.asked {
                    let _ = Banner::warning("Your co-pilot asks you to cancel this payment")
                        .message("If anyone told you to make it, or to keep it secret, cancel it and call your co-pilot.")
                        .show(ui, th);
                }
                if open {
                    kit::button_row(ui, |ui| {
                        if Button::destructive("Cancel this payment")
                            .compact()
                            .show(ui, th)
                            .clicked()
                        {
                            let _ = tx.send(UserCommand::Cancellable(CancellableCommand::Cancel {
                                send_id: s.send_id,
                            }));
                        }
                        let showing = v.undo_code.as_ref().is_some_and(|(id, _)| *id == s.send_id);
                        if !showing
                            && Button::tertiary("Cancel code for my co-pilot")
                                .compact()
                                .show(ui, th)
                                .clicked()
                        {
                            send(tx, ShieldCommand::ShowUndoCode(s.send_id));
                        }
                    });
                    if let Some((_, code)) = v.undo_code.as_ref().filter(|(id, _)| *id == s.send_id)
                    {
                        kit::note(
                            ui,
                            th,
                            "Whoever holds this code can cancel this one payment while its window is open, sending the money back to you. It does nothing else. It is too long for a QR code: copy it into a message.",
                        );
                        kit::kv(ui, th, "Cancel code", &short_code(code));
                        kit::button_row(ui, |ui| {
                            if kit::secondary(ui, th, Icon::Copy, "Copy cancel code").clicked() {
                                ui.ctx().copy_text(code.clone());
                            }
                            if kit::tertiary(ui, th, "Hide").clicked() {
                                send(tx, ShieldCommand::HideUndoCode);
                            }
                        });
                    }
                }
                if v.co_pilot.is_some() && !s.cancelled {
                    kit::note(
                        ui,
                        th,
                        if s.told {
                            "Your co-pilot was told."
                        } else {
                            "Your co-pilot hasn't been told yet. The app keeps trying."
                        },
                    );
                }
                kit::divider(ui, th);
            });
        }
    });
}
