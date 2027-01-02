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

//! The scam shield and the co-pilot, owner's side: turning the shield on, its amount and
//! window, who is told, who may cancel, and the recipients the owner trusts.

use std::time::Instant;

use egui::{RichText, Ui};
use xcr_primitives::Amount;
use xcr_sdk::cosigner_cancel::parse_copilot_key_code;
use xcr_sdk::parse_decimal_xcr;
use xcr_sdk::recipient_shield::{DEFAULT_SHIELD_WINDOW_SECS, ShieldDecision, ShieldPolicy};
use xcr_ui::{Icon, StatusChip, Tone as ChipTone};
use xcr_wallet::cancellable::{WINDOW_CHOICES_SECS, time_left_label, window_label};

use super::{PasteField, REFRESH_EVERY, State};
use crate::core::controller::cancellable::CancellableCommand;
use crate::core::controller::safety::SafetyCommand;
use crate::core::controller::safety::shield::{Registered, ShieldCommand, ShieldView};
use crate::core::{Command, Controller, Network, Recipient, Snapshot, fee, now_secs};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette, SUBHEAD};
use crate::ui::widgets::{self, Tone};

/// What the owner and the co-pilot are typing.
#[derive(Default)]
pub struct Form {
    /// The owner changed the settings shown and hasn't saved them yet.
    editing: bool,
    on: bool,
    threshold: String,
    window_secs: u64,
    co_pilot_name: String,
    pub(super) co_pilot_to: String,
    pub(super) co_pilot_code: String,
    trust_name: String,
    pub(super) trust_address: String,
    pub(super) ward_name: String,
    pub(super) ward_who: String,
    pub(super) ward_private: String,
    pub(super) cancel_code: String,
    pub(super) show_my_code: bool,
    last_refresh: Option<(Instant, Network)>,
}

pub(super) fn cmd(c: ShieldCommand) -> Command {
    Command::Safety(SafetyCommand::Shield(c))
}

/// Asks the controller for the network's side of the shield now and then while a screen that
/// shows it is open.
pub(super) fn keep_fresh(ui: &Ui, snap: &Snapshot, ctrl: &Controller, form: &mut Form) {
    let due = form
        .last_refresh
        .is_none_or(|(t, n)| t.elapsed() >= REFRESH_EVERY || n != snap.network);
    if due {
        form.last_refresh = Some((Instant::now(), snap.network));
        ctrl.send(cmd(ShieldCommand::Refresh));
    }
    ui.ctx().request_repaint_after(REFRESH_EVERY);
}

/// The first and last characters of a long code, enough to compare by eye.
pub(super) fn short_code(code: &str) -> String {
    let n = code.chars().count();
    if n <= 28 {
        return code.to_owned();
    }
    let head: String = code.chars().take(18).collect();
    let tail: String = code.chars().skip(n - 6).collect();
    format!("{head}…{tail}")
}

/// The windows offered: the usual ones, the shield's own default and the one in force,
/// inside what the network takes.
fn window_choices(view: &ShieldView, current: u64) -> Vec<u64> {
    let (min, max) = view.window_limits;
    let mut all: Vec<u64> = WINDOW_CHOICES_SECS
        .into_iter()
        .chain([DEFAULT_SHIELD_WINDOW_SECS, current])
        .filter(|s| (min..=max).contains(s))
        .collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// What the shield will do with this payment, for the send screen and its review: the cancel
/// window it will put on it and why, or nothing.
pub fn held(snap: &Snapshot, to: &Recipient, amount: Amount) -> Option<(u64, String)> {
    match snap.shield.preview(to.as_str(), amount, now_secs()) {
        ShieldDecision::Shielded {
            window_secs,
            reason,
        } => Some((window_secs, reason.explain())),
        ShieldDecision::Instant(_) => None,
    }
}

/// Why the shield will refuse this payment outright, if it will: it holds the payment, and a
/// private address can't take a cancel window.
pub fn blocks(snap: &Snapshot, to: &Recipient, amount: Amount) -> Option<String> {
    if matches!(to, Recipient::Account(_) | Recipient::Handle(_)) {
        return None;
    }
    let (_, why) = held(snap, to, amount)?;
    Some(format!(
        "Your scam shield holds this payment because {why}. A private address can't take a cancel window: ask for their @handle or public address, or send less than {}.",
        snap.show(snap.shield.policy_at(now_secs()).threshold)
    ))
}

pub(super) fn shield(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    keep_fresh(ui, snap, ctrl, &mut st.shield);
    let v = &snap.shield;
    let now = now_secs();
    let mut review = None;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Most theft is a phone call: someone talks you into paying a stranger, now. With the shield on, a large payment to someone this wallet has never paid leaves with a cancel window, so you can take it back. People you already pay, and small amounts, are not slowed down.",
    );
    if v.unreadable {
        widgets::callout(
            ui,
            pal,
            Tone::Danger,
            "This wallet's shield settings can't be read. Until they can, no payment leaves this wallet. Restore the wallet from your recovery phrase on this phone to start with fresh settings.",
        );
    }
    settings_card(ui, pal, snap, ctrl, st, now);
    co_pilot_card(ui, pal, snap, ctrl, st, now);
    if let Some(r) = register_card(ui, pal, snap, st, now) {
        review = Some(r);
    }
    trusted_card(ui, pal, snap, ctrl, st, now);
    sends_card(ui, pal, snap, ctrl, now);
    review
}

fn settings_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    now: u64,
) {
    let v = &snap.shield;
    let current = v.policy_at(now);
    let f = &mut st.shield;
    if !f.editing {
        f.on = current.enabled;
        f.threshold = current.threshold.to_decimal_string();
        f.window_secs = current.window_secs;
    }
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            widgets::card_title(ui, pal, "Scam shield");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let chip = if current.enabled {
                    StatusChip::new(ChipTone::Success, Icon::Check, "On")
                } else {
                    StatusChip::new(ChipTone::Neutral, Icon::Alert, "Off")
                };
                let _ = chip.show(ui, &widgets::th(ui, pal));
            });
        });
        if let Some((next, at)) = v.pending.filter(|(_, at)| now < *at) {
            let what = if next.enabled {
                format!(
                    "from {} up, held for {}",
                    snap.show(next.threshold),
                    window_label(next.window_secs)
                )
            } else {
                String::from("off")
            };
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                &format!(
                    "A looser setting is waiting. In {} the shield becomes: {what}. If you didn't ask for this, or someone is pressing you, keep the shield as it is.",
                    time_left_label(at - now)
                ),
            );
            if widgets::secondary(ui, pal, "Keep the shield as it is").clicked() {
                f.editing = false;
                ctrl.send(cmd(ShieldCommand::KeepAsIs));
            }
        }
        let before = (f.on, f.threshold.clone(), f.window_secs);
        widgets::switch_row(
            ui,
            pal,
            "Hold large payments to new recipients",
            "They leave with a cancel window instead of at once",
            &mut f.on,
        );
        widgets::field(ui, pal, "From this amount (XCR)", &mut f.threshold, "100");
        widgets::label(ui, pal, "You can cancel for");
        ui.horizontal_wrapped(|ui| {
            for secs in window_choices(v, current.window_secs) {
                if widgets::chip(ui, pal, &window_label(secs), f.window_secs == secs).clicked() {
                    f.window_secs = secs;
                }
            }
        });
        if before != (f.on, f.threshold.clone(), f.window_secs) {
            f.editing = true;
        }
        let threshold = parse_decimal_xcr(f.threshold.trim());
        let wanted = threshold.map(|t| ShieldPolicy {
            enabled: f.on,
            threshold: t,
            window_secs: f.window_secs,
        });
        let looser = wanted.is_some_and(|w| !w.at_least_as_strict_as(&current));
        let (label, can) = match wanted {
            None => (String::from("Enter an amount like 100"), false),
            Some(w) if w == current => (String::from("Nothing to change"), false),
            Some(_) if snap.busy.is_some() => (String::from("Please wait…"), false),
            Some(w) if looser && !w.enabled => (
                format!("Turn off in {}", window_label(current.window_secs)),
                true,
            ),
            Some(_) if looser => (
                format!("Loosen in {}", window_label(current.window_secs)),
                true,
            ),
            Some(w) if w.enabled && !current.enabled => (String::from("Turn on"), true),
            Some(_) => (String::from("Save"), true),
        };
        if widgets::primary(ui, pal, &label, can).clicked()
            && let Some(w) = wanted
        {
            f.editing = false;
            ctrl.send(cmd(ShieldCommand::Set {
                on: w.enabled,
                threshold: w.threshold,
                window_secs: w.window_secs,
            }));
        }
        if looser {
            widgets::note(
                ui,
                pal,
                &format!(
                    "Turning the shield off or loosening it waits {}, and you can withdraw the change until then. Tightening it is immediate. Nobody on the phone can hurry you past it.",
                    window_label(current.window_secs)
                ),
            );
        } else {
            widgets::note(
                ui,
                pal,
                "Someone counts as known once this wallet first paid them, or you trusted them, a whole window ago. A recipient that looks like someone you know is held whatever the amount.",
            );
        }
    });
}

fn co_pilot_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    now: u64,
) {
    let v = &snap.shield;
    widgets::group_header(ui, pal, "Your co-pilot");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            "Someone you trust. Their app is told about each payment the shield holds: who is paid, how much and until when it can be cancelled. They can ask you to cancel it. They never get a key to your money.",
        );
        if let Some((next, at)) = v.pending_co_pilot.as_ref().filter(|(_, at)| now < *at) {
            let what = match next {
                Some(name) => format!("{name} becomes your co-pilot"),
                None => String::from("you will have no co-pilot"),
            };
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                &format!(
                    "A change is waiting: in {} {what}. If you didn't ask for this, keep things as they are.",
                    time_left_label(at - now)
                ),
            );
            if widgets::secondary(ui, pal, "Keep my co-pilot").clicked() {
                ctrl.send(cmd(ShieldCommand::KeepAsIs));
            }
        }
        if let Some((name, address)) = &v.co_pilot {
            widgets::kv(ui, pal, "Co-pilot", name.clone());
            widgets::kv(
                ui,
                pal,
                "Their private address",
                RichText::new(short_code(address)).monospace(),
            );
            let wait = v.policy_at(now).enabled;
            let label = if wait {
                format!("Remove in {}", window_label(v.policy_at(now).window_secs))
            } else {
                String::from("Remove")
            };
            if widgets::secondary(ui, pal, &label).clicked() {
                ctrl.send(cmd(ShieldCommand::RemoveCoPilot));
            }
            widgets::row_divider(ui, pal, 0.0);
            widgets::label(ui, pal, "Replace them");
        }
        let f = &mut st.shield;
        widgets::field(ui, pal, "Their name", &mut f.co_pilot_name, "e.g. Maya");
        if widgets::field_with_action(
            ui,
            pal,
            "Their private address or @handle",
            &mut f.co_pilot_to,
            "Their app shows it under Family and recovery",
            Some("Paste"),
        )
        .1
        {
            st.paste = Some(PasteField::CoPilotTo);
        }
        let f = &mut st.shield;
        let (label, can) = if f.co_pilot_name.trim().is_empty() {
            ("Enter their name", false)
        } else if f.co_pilot_to.trim().is_empty() {
            ("Enter their address or @handle", false)
        } else if snap.busy.is_some() {
            ("Please wait…", false)
        } else if v.co_pilot.is_some() {
            ("Replace co-pilot", true)
        } else {
            ("Name co-pilot", true)
        };
        if widgets::primary(ui, pal, label, can).clicked() {
            ctrl.send(cmd(ShieldCommand::SetCoPilot {
                name: std::mem::take(&mut f.co_pilot_name),
                to: std::mem::take(&mut f.co_pilot_to),
            }));
        }
    });
}

/// Registering the co-pilot's code on the network, so they can cancel without the owner.
fn register_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let v = &snap.shield;
    let mut review = None;
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Let them cancel by themselves");
        widgets::note(
            ui,
            pal,
            "Register your co-pilot's code on the network and they can cancel a payment you make with a cancel window, with their own key, even if you can't be reached. The money always comes back to you: they can stop a payment and never send one.",
        );
        if let Some((next, at)) = v.registered_pending.as_ref().filter(|(_, at)| now < *at) {
            let what = match next {
                Some(code) => format!("the code {} takes over", short_code(code)),
                None => String::from("nobody is registered"),
            };
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                &format!(
                    "A change is waiting on the network: in {} {what}. Payments you make before then keep the co-pilot they were made with.",
                    time_left_label(at - now)
                ),
            );
        }
        let wait = if v.register_delay_secs == 0 {
            String::from("the network's longest cancel window")
        } else {
            window_label(v.register_delay_secs)
        };
        match &v.registered {
            Registered::Unknown => widgets::note(
                ui,
                pal,
                if snap.online {
                    "Asking the network who is registered…"
                } else {
                    "Can't reach the network to see who is registered."
                },
            ),
            Registered::Code(code) => {
                widgets::ok_line(ui, pal, "A co-pilot is registered on the network.");
                widgets::kv(
                    ui,
                    pal,
                    "Their code",
                    RichText::new(short_code(code)).monospace(),
                );
                if widgets::secondary(ui, pal, "Remove from the network").clicked() {
                    review = Some(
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
                        .line("Network fee", snap.show(fee()))
                        .warn("Payments you make before it takes effect keep this co-pilot. If someone is telling you to do this, stop and talk to someone you trust."),
                    );
                }
            }
            Registered::Nobody => {}
        }
        if !matches!(v.registered, Registered::Unknown) {
            let f = &mut st.shield;
            if widgets::field_with_action(
                ui,
                pal,
                "Your co-pilot's code",
                &mut f.co_pilot_code,
                "Starts with xcrcopilot1_",
                Some("Paste"),
            )
            .1
            {
                st.paste = Some(PasteField::CoPilotCode);
            }
            let f = &mut st.shield;
            let code = f.co_pilot_code.trim().to_owned();
            let valid = parse_copilot_key_code(&code).is_some();
            let replacing = matches!(v.registered, Registered::Code(_));
            let (label, can) = if code.is_empty() {
                ("Paste their code", false)
            } else if !valid {
                ("That isn't a co-pilot code", false)
            } else if code == v.my_code {
                ("That is your own code", false)
            } else if fee() > snap.available() {
                ("Not enough XCR for the fee", false)
            } else if snap.busy.is_some() {
                ("Please wait…", false)
            } else if replacing {
                ("Review the replacement", true)
            } else {
                ("Review", true)
            };
            if widgets::primary(ui, pal, label, can).clicked() {
                f.co_pilot_code.clear();
                let mut r = Review::new(
                    "You're registering a co-pilot on the network",
                    "Register",
                    cmd(ShieldCommand::Register(code.clone())),
                )
                .summary("They can cancel a payment you make with a cancel window, while its window is open.")
                .detail("A cancelled payment comes back to your own wallet. They can never send your money anywhere.")
                .line("Their code", short_code(&code))
                .line("Network fee", snap.show(fee()))
                .warn("Check the code with them over a call you started. Whoever holds this code's key can cancel your payments.");
                r = if replacing {
                    r.line("Takes effect after", wait.clone()).warn(
                        "Until then your current co-pilot stays, and payments made before keep them.",
                    )
                } else {
                    r.line("Takes effect", "At once")
                        .warn(format!("Removing or replacing them later waits {wait}."))
                };
                review = Some(r);
            }
        }
    });
    review
}

fn trusted_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    now: u64,
) {
    let v = &snap.shield;
    let window = v.policy_at(now).window_secs;
    widgets::group_header(ui, pal, "Trusted recipients");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::note(
            ui,
            pal,
            "People you add here are paid at once, like people you have paid before. A new entry counts only after a whole window, so adding someone while a caller waits changes nothing.",
        );
        for (i, k) in v.trusted.iter().enumerate() {
            ui.push_id(("trusted", i), |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(k.name.as_deref().unwrap_or("Trusted"))
                            .strong()
                            .color(pal.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if widgets::pill(ui, pal, "Remove").clicked() {
                            ctrl.send(cmd(ShieldCommand::Untrust(k.address.clone())));
                        }
                    });
                });
                ui.label(
                    RichText::new(short_code(&k.address))
                        .size(CAPTION)
                        .monospace()
                        .color(pal.text_muted),
                );
                if !k.seasoned(window, now) {
                    let left = k.since_unix.saturating_add(window).saturating_sub(now);
                    widgets::note(ui, pal, &format!("Counts in {}", time_left_label(left)));
                }
                widgets::row_divider(ui, pal, 0.0);
            });
        }
        let paid = v.known.len().saturating_sub(v.trusted.len());
        if paid > 0 {
            widgets::note(
                ui,
                pal,
                &format!("This wallet also knows {paid} recipients it has paid before."),
            );
        }
        let f = &mut st.shield;
        widgets::field(ui, pal, "Name", &mut f.trust_name, "e.g. Landlord");
        if widgets::field_with_action(
            ui,
            pal,
            "Their address or @handle",
            &mut f.trust_address,
            "@handle or address",
            Some("Paste"),
        )
        .1
        {
            st.paste = Some(PasteField::TrustAddress);
        }
        let f = &mut st.shield;
        let (label, can) = if f.trust_name.trim().is_empty() {
            ("Enter a name", false)
        } else if f.trust_address.trim().is_empty() {
            ("Enter their address or @handle", false)
        } else {
            ("Trust this recipient", true)
        };
        if widgets::secondary(ui, pal, label).clicked() && can {
            ctrl.send(cmd(ShieldCommand::Trust {
                name: std::mem::take(&mut f.trust_name),
                address: std::mem::take(&mut f.trust_address),
            }));
        }
    });
}

/// Payments the shield held, with the co-pilot's requests to cancel first.
fn sends_card(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, now: u64) {
    let v = &snap.shield;
    if v.sends.is_empty() {
        return;
    }
    widgets::group_header(ui, pal, "Payments the shield held");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        for (i, s) in v.sends.iter().enumerate() {
            ui.push_id(("shielded", i), |ui| {
                let open = !s.cancelled && now < s.cancel_until_unix;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(snap.show(s.amount)).strong().color(pal.text));
                    ui.label(
                        RichText::new(format!("to {}", short_code(&s.to)))
                            .size(SUBHEAD)
                            .color(pal.text_muted),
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
                widgets::note(ui, pal, &state);
                if open && s.asked {
                    widgets::callout(
                        ui,
                        pal,
                        Tone::Warning,
                        "Your co-pilot asks you to cancel this payment. If anyone told you to make it, or to keep it secret, cancel it and call your co-pilot.",
                    );
                }
                if open {
                    ui.horizontal_wrapped(|ui| {
                        if widgets::danger(ui, pal, "Cancel this payment", snap.busy.is_none())
                            .clicked()
                        {
                            ctrl.send(Command::Cancellable(CancellableCommand::Cancel(s.send_id)));
                        }
                    });
                    let shown = v.undo_code.as_ref().filter(|(id, _)| *id == s.send_id);
                    match shown {
                        Some((_, code)) => {
                            widgets::note(
                                ui,
                                pal,
                                "Whoever holds this code can cancel this one payment while its window is open, sending the money back to you. It does nothing else. It is too long for a QR code: copy it into a message.",
                            );
                            ui.label(
                                RichText::new(short_code(code))
                                    .size(CAPTION)
                                    .monospace()
                                    .color(pal.text),
                            );
                            ui.horizontal(|ui| {
                                if widgets::pill_icon(ui, pal, Icon::Copy, "Copy cancel code")
                                    .clicked()
                                {
                                    ui.ctx().copy_text(code.clone());
                                }
                                if widgets::pill(ui, pal, "Hide").clicked() {
                                    ctrl.send(cmd(ShieldCommand::HideUndoCode));
                                }
                            });
                        }
                        None => {
                            if widgets::pill(ui, pal, "Cancel code for my co-pilot").clicked() {
                                ctrl.send(cmd(ShieldCommand::ShowUndoCode(s.send_id)));
                            }
                        }
                    }
                }
                if v.co_pilot.is_some() && !s.cancelled {
                    widgets::note(
                        ui,
                        pal,
                        if s.told {
                            "Your co-pilot was told."
                        } else {
                            "Your co-pilot hasn't been told yet. The app keeps trying."
                        },
                    );
                }
                widgets::row_divider(ui, pal, 0.0);
            });
        }
    });
}
