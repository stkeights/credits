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

//! The scam shield, owner's side: turning it on, its amount and window, who is told, and the
//! recipients the owner trusts. Registering the co-pilot and the payments the shield held are
//! in `shield_sends.rs`.
//!
//! Says what Credits Mobile's Shield screen says (`xcr-mobile`, `ui/safety/shield.rs`). On a
//! wide window the settings and the co-pilot sit side by side: both are short, and seeing who
//! is told next to what is held answers "what happens if…" without scrolling.

use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use eframe::egui;
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;
use xcr_sdk::recipient_shield::{DEFAULT_SHIELD_WINDOW_SECS, ShieldDecision, ShieldPolicy};
use xcr_ui::{Banner, Button, Icon, StatusChip, TextField, Theme, Tone, space};
use xcr_wallet::cancellable::{WINDOW_CHOICES_SECS, time_left_label, window_label};

use crate::backend::shield::{ShieldCommand, ShieldView};
use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::kit;
use crate::untrusted::shown_or;

/// How often an open card asks the network for the co-pilot's side again.
const REFRESH_EVERY: Duration = Duration::from_secs(30);

/// What the owner and the co-pilot are typing.
#[derive(Default)]
pub struct ShieldForm {
    /// The owner changed the settings shown and hasn't saved them yet.
    editing: bool,
    on: bool,
    threshold: String,
    window_secs: u64,
    co_pilot_name: String,
    co_pilot_to: String,
    pub(super) co_pilot_code: String,
    trust_name: String,
    trust_address: String,
    pub(super) ward_name: String,
    pub(super) ward_who: String,
    pub(super) ward_private: String,
    pub(super) cancel_code: String,
    pub(super) show_my_code: bool,
    last_refresh: Option<(Instant, ActiveNetworkMode)>,
}

pub(super) fn send(tx: &Sender<UserCommand>, c: ShieldCommand) {
    let _ = tx.send(UserCommand::Shield(c));
}

/// Asks for the network's side of the shield now and then while a card that shows it is drawn.
pub(super) fn keep_fresh(
    ui: &egui::Ui,
    snap: &UiSnapshot,
    tx: &Sender<UserCommand>,
    f: &mut ShieldForm,
) {
    let due = f
        .last_refresh
        .is_none_or(|(t, n)| t.elapsed() >= REFRESH_EVERY || n != snap.active_mode);
    if due {
        f.last_refresh = Some((Instant::now(), snap.active_mode));
        send(tx, ShieldCommand::Refresh);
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

/// A button that says what is missing instead of greying out silently. True when pressed.
pub(super) fn act(ui: &mut egui::Ui, th: &Theme, b: Button, blocked: Option<&str>) -> bool {
    b.blocked(blocked).show(ui, th).clicked() && blocked.is_none()
}

/// A small pill-like choice; true when picked.
pub(super) fn chip(ui: &mut egui::Ui, label: &str, on: bool) -> bool {
    ui.selectable_label(on, label).clicked()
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

/// What the shield will do with this payment, for the send form and its review: the cancel
/// window it will put on it and why, or nothing.
pub fn held(snap: &UiSnapshot, to: &str, amount: Amount) -> Option<(u64, String)> {
    match snap.shield.preview(to.trim(), amount, kit::now_unix()) {
        ShieldDecision::Shielded {
            window_secs,
            reason,
        } => Some((window_secs, reason.explain())),
        ShieldDecision::Instant(_) => None,
    }
}

/// Why the shield will refuse this payment outright, if it will: it holds the payment, and a
/// private address can't take a cancel window.
pub fn blocks(snap: &UiSnapshot, to: &str, amount: Amount) -> Option<String> {
    let parsed = xcr_sdk::parse_recipient(to).ok()?;
    if matches!(
        parsed.recipient,
        xcr_sdk::Recipient::Account(_) | xcr_sdk::Recipient::Handle(_)
    ) {
        return None;
    }
    let (_, why) = held(snap, to, amount)?;
    Some(format!(
        "Your scam shield holds this payment because {why}. A private address can't take a cancel window: ask for their @handle or public address, or send less than {}.",
        snap.display_amount(snap.shield.policy_at(kit::now_unix()).threshold)
    ))
}

/// What can't wait, at the top of Security and recovery so it is seen without scrolling
/// (DESIGN.md §1.8: warnings rare and specific, so they are read): an SOS from someone this
/// wallet guards, and the co-pilot's request to cancel a payment. Shows nothing otherwise.
pub fn urgent_banners(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme) {
    super::sos_guard_card::alerts(ui, snap, th);
    let asked = snap.shield.open_requests(kit::now_unix()).count();
    if asked > 0 {
        let _ = Banner::warning("Your co-pilot asks you to cancel a payment")
            .message("It is under Security and recovery, Everyday payments, Payments the shield held. If anyone told you to make it, or to keep it secret, cancel it and call your co-pilot.")
            .show(ui, th);
        ui.add_space(space::XS);
    }
}

/// The shield's cards: what it is for, its settings and the co-pilot, the network side, the
/// trusted recipients and the payments it held.
pub(super) fn shield_cards(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut ShieldForm,
    tx: &Sender<UserCommand>,
) {
    keep_fresh(ui, snap, tx, f);
    let v = &snap.shield;
    let now = kit::now_unix();
    ui.add_space(space::XS);
    kit::subheading(ui, th, "Scam shield");
    kit::para(
        ui,
        th,
        "Most theft is a phone call: someone talks you into paying a stranger, now. With the shield on, a large payment to someone this wallet has never paid leaves with a cancel window, so you can take it back. People you already pay, and small amounts, are not slowed down.",
    );
    ui.add_space(space::XS);
    if v.unreadable {
        let _ = Banner::danger("This wallet's shield settings can't be read")
            .message("Until they can, no payment leaves this wallet. Restore the wallet from your recovery phrase on this computer to start with fresh settings.")
            .show(ui, th);
        ui.add_space(space::XS);
    }
    kit::split(
        ui,
        f,
        |ui, f| settings_card(ui, snap, th, f, tx, now),
        |ui, f| co_pilot_card(ui, snap, th, f, tx, now),
    );
    super::shield_sends::register_card(ui, snap, th, f, now);
    trusted_card(ui, snap, th, f, tx, now);
    super::shield_sends::sends_card(ui, snap, th, tx, now);
}

fn settings_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut ShieldForm,
    tx: &Sender<UserCommand>,
    now: u64,
) {
    let v = &snap.shield;
    let current = v.policy_at(now);
    if !f.editing {
        f.on = current.enabled;
        f.threshold = crate::kit::input_amount(current.threshold);
        f.window_secs = current.window_secs;
    }
    kit::card(ui, th, "Scam shield settings", |ui| {
        let state = if current.enabled {
            StatusChip::new(Tone::Success, Icon::Check, "On")
        } else {
            StatusChip::new(Tone::Neutral, Icon::Info, "Off")
        };
        let _ = state.show(ui, th);
        if let Some((next, at)) = v.pending.filter(|(_, at)| now < *at) {
            let what = if next.enabled {
                format!(
                    "from {} up, held for {}",
                    snap.display_amount(next.threshold),
                    window_label(next.window_secs)
                )
            } else {
                String::from("off")
            };
            let _ = Banner::warning("A looser setting is waiting")
                .message(&format!(
                    "In {} the shield becomes: {what}. If you didn't ask for this, or someone is pressing you, keep the shield as it is.",
                    time_left_label(at - now)
                ))
                .show(ui, th);
            if Button::secondary("Keep the shield as it is")
                .show(ui, th)
                .clicked()
            {
                f.editing = false;
                send(tx, ShieldCommand::KeepAsIs);
            }
        }
        let before = (f.on, f.threshold.clone(), f.window_secs);
        kit::toggle_row(
            ui,
            th,
            &mut f.on,
            "Hold large payments to new recipients",
            "They leave with a cancel window instead of at once",
        );
        TextField::new("From this amount (XCR)", &mut f.threshold)
            .hint("100")
            .show(ui, th);
        ui.label(
            xcr_ui::TextRole::Subhead
                .text("You can cancel for")
                .color(th.pal.text_muted),
        );
        ui.horizontal_wrapped(|ui| {
            for secs in window_choices(v, current.window_secs) {
                if chip(ui, &window_label(secs), f.window_secs == secs) {
                    f.window_secs = secs;
                }
            }
        });
        if before != (f.on, f.threshold.clone(), f.window_secs) {
            f.editing = true;
        }
        let wanted = parse_decimal_xcr(f.threshold.trim()).map(|t| ShieldPolicy {
            enabled: f.on,
            threshold: t,
            window_secs: f.window_secs,
        });
        let looser = wanted.is_some_and(|w| !w.at_least_as_strict_as(&current));
        // Loosening says how long it waits on the button itself, before it is pressed (error
        // prevention, Nielsen 5): nobody finds out about the delay after giving in to a caller.
        let label = match wanted {
            Some(w) if looser && !w.enabled => {
                format!("Turn off in {}", window_label(current.window_secs))
            }
            Some(_) if looser => format!("Loosen in {}", window_label(current.window_secs)),
            Some(w) if w.enabled && !current.enabled => String::from("Turn on"),
            _ => String::from("Save"),
        };
        let blocked = match wanted {
            None => Some("Enter an amount like 100"),
            Some(w) if w == current => Some("Nothing to change"),
            Some(_) => None,
        };
        ui.add_space(space::XS);
        if act(ui, th, Button::primary(label), blocked)
            && let Some(w) = wanted
        {
            f.editing = false;
            send(
                tx,
                ShieldCommand::Set {
                    on: w.enabled,
                    threshold: w.threshold,
                    window_secs: w.window_secs,
                },
            );
        }
        if looser {
            kit::note(
                ui,
                th,
                &format!(
                    "Turning the shield off or loosening it waits {}, and you can withdraw the change until then. Tightening it is immediate. Nobody on the phone can hurry you past it.",
                    window_label(current.window_secs)
                ),
            );
        } else {
            kit::note(
                ui,
                th,
                "Someone counts as known once this wallet first paid them, or you trusted them, a whole window ago. A recipient that looks like someone you know is held whatever the amount.",
            );
        }
    });
}

fn co_pilot_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut ShieldForm,
    tx: &Sender<UserCommand>,
    now: u64,
) {
    let v = &snap.shield;
    kit::card(ui, th, "Your co-pilot", |ui| {
        kit::note(
            ui,
            th,
            "Someone you trust. Their app is told about each payment the shield holds: who is paid, how much and until when it can be cancelled. They can ask you to cancel it. They never get a key to your money.",
        );
        if let Some((next, at)) = v.pending_co_pilot.as_ref().filter(|(_, at)| now < *at) {
            let what = match next {
                Some(name) => format!("{} becomes your co-pilot", shown_or(name, 40, "Someone")),
                None => String::from("you will have no co-pilot"),
            };
            let _ = Banner::warning("A change is waiting")
                .message(&format!(
                    "In {} {what}. If you didn't ask for this, keep things as they are.",
                    time_left_label(at - now)
                ))
                .show(ui, th);
            if Button::secondary("Keep my co-pilot").show(ui, th).clicked() {
                send(tx, ShieldCommand::KeepAsIs);
            }
        }
        if let Some((name, address)) = &v.co_pilot {
            // Calm completion state for a safe habit, nothing more.
            kit::status_line(ui, th, Tone::Success, Icon::Check, "You have a co-pilot.");
            kit::kv(ui, th, "Co-pilot", &shown_or(name, 40, "Your co-pilot"));
            kit::kv(ui, th, "Their private address", &short_code(address));
            let policy = v.policy_at(now);
            let label = if policy.enabled {
                format!("Remove in {}", window_label(policy.window_secs))
            } else {
                String::from("Remove")
            };
            if Button::secondary(label).compact().show(ui, th).clicked() {
                send(tx, ShieldCommand::RemoveCoPilot);
            }
            kit::divider(ui, th);
            kit::subheading(ui, th, "Replace them");
        }
        TextField::new("Their name", &mut f.co_pilot_name)
            .hint("e.g. Maya")
            .show(ui, th);
        TextField::new("Their private address or @handle", &mut f.co_pilot_to)
            .hint("Their app shows it under People I look after")
            .mono()
            .show(ui, th);
        let blocked = if f.co_pilot_name.trim().is_empty() {
            Some("Enter their name")
        } else if f.co_pilot_to.trim().is_empty() {
            Some("Enter their address or @handle")
        } else {
            None
        };
        let label = if v.co_pilot.is_some() {
            "Replace co-pilot"
        } else {
            "Name co-pilot"
        };
        if act(ui, th, Button::primary(label), blocked) {
            send(
                tx,
                ShieldCommand::SetCoPilot {
                    name: std::mem::take(&mut f.co_pilot_name),
                    to: std::mem::take(&mut f.co_pilot_to),
                },
            );
        }
    });
}

fn trusted_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    f: &mut ShieldForm,
    tx: &Sender<UserCommand>,
    now: u64,
) {
    let v = &snap.shield;
    let window = v.policy_at(now).window_secs;
    kit::card(ui, th, "Trusted recipients", |ui| {
        kit::note(
            ui,
            th,
            "People you add here are paid at once, like people you have paid before. A new entry counts only after a whole window, so adding someone while a caller waits changes nothing.",
        );
        for (i, k) in v.trusted.iter().enumerate() {
            ui.push_id(("trusted", i), |ui| {
                ui.horizontal(|ui| {
                    let name = k.name.as_deref().unwrap_or("Trusted");
                    ui.label(
                        xcr_ui::TextRole::Body
                            .text(shown_or(name, 40, "Trusted"))
                            .color(th.pal.text),
                    );
                    ui.label(
                        xcr_ui::TextRole::Caption
                            .text(short_code(&k.address))
                            .color(th.pal.text_muted),
                    );
                    if !k.seasoned(window, now) {
                        let left = k.since_unix.saturating_add(window).saturating_sub(now);
                        ui.label(
                            xcr_ui::TextRole::Caption
                                .text(format!("Counts in {}", time_left_label(left)))
                                .color(th.pal.text_muted),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if Button::tertiary("Remove").compact().show(ui, th).clicked() {
                            send(tx, ShieldCommand::Untrust(k.address.clone()));
                        }
                    });
                });
            });
        }
        let paid = v.known.len().saturating_sub(v.trusted.len());
        if paid > 0 {
            kit::note(
                ui,
                th,
                &format!("This wallet also knows {paid} recipients it has paid before."),
            );
        }
        kit::columns(ui, 2, |c| {
            TextField::new("Name", &mut f.trust_name)
                .hint("e.g. Landlord")
                .show(&mut c[0], th);
            TextField::new("Their address or @handle", &mut f.trust_address)
                .hint("@handle or address")
                .mono()
                .show(&mut c[1], th);
        });
        let blocked = if f.trust_name.trim().is_empty() {
            Some("Enter a name")
        } else if f.trust_address.trim().is_empty() {
            Some("Enter their address or @handle")
        } else {
            None
        };
        if act(ui, th, Button::secondary("Trust this recipient"), blocked) {
            send(
                tx,
                ShieldCommand::Trust {
                    name: std::mem::take(&mut f.trust_name),
                    address: std::mem::take(&mut f.trust_address),
                },
            );
        }
    });
}
