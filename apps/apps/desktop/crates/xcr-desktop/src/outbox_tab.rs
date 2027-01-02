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

//! The outbox card on Node, above "Without a connection": payments waiting for a connection,
//! this wallet's own and codes passed on for someone else, each with what it is and where it
//! stands. The app sends them by itself when it reaches the network (`crate::outbox`,
//! `backend::outbox`). It says and does what Credits Mobile's Outbox screen does, laid out for
//! a wide window: what an item is on the left, where it stands and what you can do on the
//! right.
//!
//! Why it looks the way it does:
//!
//! - State in words and an icon on every item (Nielsen 1, never colour alone), and a line that
//!   says what happens next and when ("Next try about 14:05"), so nobody has to wonder whether
//!   to act.
//! - Items that need the person come first, and only they offer a choice: "Try again" or
//!   "Remove" (Hick's law: a waiting item that will go out by itself asks for nothing).
//! - Passing on someone's payment says on the item that it moves none of your money.
//! - No counts of payments sent and no celebration: a payment going out is a calm fact.

use std::sync::mpsc::Sender;

use eframe::egui;
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::format_utc_minute;
use xcr_ui::{Icon, StatusChip, Tone};
use xcr_wallet::offline::{OfflineAction, ReceivedStatus};

use crate::backend::outbox::OutboxCommand;
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::outbox::{ItemState, MAX_TRIES, OutboxItem, Whose};
use crate::review::{self, Review};
use crate::theme_qr::ThemePalette;

/// The card's title, which search and Things that need you bring into view.
pub const TITLE: &str = "Outbox";

fn send(cmd_tx: &Sender<UserCommand>, c: OutboxCommand) {
    let _ = cmd_tx.send(UserCommand::Outbox(c));
}

/// The word and icon for where an item stands.
fn chip(it: &OutboxItem) -> StatusChip {
    match &it.state {
        ItemState::Waiting if !it.via.is_empty() => {
            StatusChip::new(Tone::Info, Icon::Upload, "Sent")
        }
        ItemState::Waiting => StatusChip::new(Tone::Neutral, Icon::Waiting, "Waiting"),
        ItemState::Accepted { .. } => StatusChip::new(Tone::Success, Icon::Confirmed, "Accepted"),
        ItemState::Refused(_) => StatusChip::new(Tone::Danger, Icon::Failed, "Refused"),
        ItemState::GaveUp => StatusChip::new(Tone::Warning, Icon::Alert, "Not sent"),
        ItemState::Cancelled | ItemState::Removed => {
            StatusChip::new(Tone::Neutral, Icon::Cancelled, "Cancelled")
        }
    }
}

/// One sentence on where an item stands and what happens next.
pub fn state_line(it: &OutboxItem, online: bool) -> String {
    match &it.state {
        ItemState::Waiting if !it.via.is_empty() => format!(
            "Handed over by {}. Waiting for the network to show it; the app also sends it when it's online, and it can only settle once.",
            it.via
        ),
        ItemState::Waiting if it.tries > 0 => format!(
            "Couldn't reach the network ({} of {MAX_TRIES} tries). Next try about {}.",
            it.tries,
            format_utc_minute(it.next_try_unix)
        ),
        ItemState::Waiting if online => String::from("Going out now."),
        ItemState::Waiting => String::from("Goes out by itself when the app is back online."),
        ItemState::Accepted { already: true } => String::from(
            "Accepted. The network already had it (someone passed it on first), so nothing was sent twice.",
        ),
        ItemState::Accepted { already: false } => String::from("Accepted by the network."),
        ItemState::Refused(why) => format!("Refused by the network: {why}"),
        ItemState::GaveUp => format!(
            "Not sent: the app tried {MAX_TRIES} times without reaching the network, so it stopped trying. Try again when you have a connection, or remove it."
        ),
        ItemState::Cancelled | ItemState::Removed => {
            String::from("Cancelled: it can never settle.")
        }
    }
}

/// What an item is, in a few words.
pub fn kind_line(it: &OutboxItem) -> String {
    let what = if it.offline_payment {
        "offline payment"
    } else {
        "payment"
    };
    match it.whose {
        Whose::Mine => format!("Your {what} · signed {}", format_utc_minute(it.kept_unix)),
        Whose::Theirs => format!(
            "Passing on {}'s {what}. It moves none of your money.",
            it.from.short_hex()
        ),
    }
}

fn item(
    ui: &mut egui::Ui,
    th: &xcr_ui::Theme,
    snap: &UiSnapshot,
    cmd_tx: &Sender<UserCommand>,
    it: &OutboxItem,
) {
    let online = snap.node_online;
    ui.horizontal_top(|ui| {
        let left = (ui.available_width() * 0.6).max(240.0);
        ui.vertical(|ui| {
            ui.set_width(left);
            kit::subheading(
                ui,
                th,
                &format!(
                    "{} to {}",
                    snap.display_amount(it.amount),
                    it.to.short_hex()
                ),
            );
            kit::para(ui, th, &kind_line(it));
            kit::note(ui, th, &state_line(it, online));
        });
        ui.vertical(|ui| {
            chip(it).show(ui, th);
            kit::button_row(ui, |ui| match &it.state {
                ItemState::Waiting => {
                    if online
                        && kit::secondary(ui, th, Icon::Upload, "Send now")
                            .on_hover_text("Send it now instead of waiting")
                            .clicked()
                    {
                        send(cmd_tx, OutboxCommand::SendNow(it.tx_id));
                    }
                    cancel_button(ui, th, snap, it);
                }
                ItemState::GaveUp | ItemState::Refused(_) => {
                    if kit::secondary(ui, th, Icon::Refresh, "Try again").clicked() {
                        send(cmd_tx, OutboxCommand::TryAgain(it.tx_id));
                    }
                    // Destructive actions apart from the main one (DESIGN.md §1.7).
                    ui.add_space(12.0);
                    if kit::tertiary(ui, th, "Remove").clicked() {
                        send(cmd_tx, OutboxCommand::Remove(it.tx_id));
                    }
                    cancel_button(ui, th, snap, it);
                }
                _ => {
                    if kit::tertiary(ui, th, "Remove").clicked() {
                        send(cmd_tx, OutboxCommand::Remove(it.tx_id));
                    }
                }
            });
        });
    });
    kit::divider(ui, th);
}

/// This wallet's own payment can still be stopped for good while it hasn't settled: through
/// the review, as on Send later.
fn cancel_button(ui: &mut egui::Ui, th: &xcr_ui::Theme, snap: &UiSnapshot, it: &OutboxItem) {
    let own_in_core = it.whose == Whose::Mine && it.code.is_empty();
    if !(own_in_core
        && snap.node_online
        && matches!(it.state, ItemState::Waiting | ItemState::GaveUp))
    {
        return;
    }
    if kit::tertiary(ui, th, "Cancel").clicked() {
        review::request(
            ui.ctx(),
            Review::new(
                "You're cancelling a payment waiting to be sent",
                "Cancel it",
                UserCommand::Offline(OfflineAction::CancelRelayed { tx_id: it.tx_id }),
            )
            .line("Payment", it.amount.format_display())
            .line(
                "Network fee",
                Amount::from_bits(MIN_BASE_FEE_BITS).format_display(),
            )
            .warn("If someone passes it on first, it settles and can't be cancelled."),
        );
    }
}

/// Draws the outbox card.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let th = kit::theme(pal);
    let v = &snap.outbox;
    kit::card(ui, &th, TITLE, |ui| {
        let count = match (v.gave_up(), v.waiting()) {
            (0, 0) => None,
            (0, n) => Some(format!("{n} waiting to send")),
            (s, _) => Some(format!("{s} not sent: needs you")),
        };
        if let Some(c) = count {
            kit::subheading(ui, &th, &c);
        }
        kit::para(
            ui,
            &th,
            "Payments waiting for a connection. When the app reaches the network it sends each one by itself, once, and checks first whether the network already has it. Nobody can change them on the way.",
        );
        if snap.node_online {
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Online,
                "Connected. What's waiting goes out now.",
            );
        } else {
            kit::status_line(
                ui,
                &th,
                Tone::Neutral,
                Icon::Offline,
                &format!(
                    "No connection now. Waiting payments go out by themselves when the app is back online; it tries up to {MAX_TRIES} times, then asks you."
                ),
            );
        }
        if v.unreadable {
            kit::status_line(
                ui,
                &th,
                Tone::Danger,
                Icon::Alert,
                "This computer's outbox file can't be read, so nothing new is kept in it and nothing in it was changed. Your money is safe.",
            );
        }
        let stuck: Vec<&OutboxItem> = v
            .shown()
            .filter(|i| matches!(i.state, ItemState::GaveUp | ItemState::Refused(_)))
            .collect();
        let waiting: Vec<&OutboxItem> = v
            .shown()
            .filter(|i| i.state == ItemState::Waiting)
            .collect();
        let done: Vec<&OutboxItem> = v
            .shown()
            .filter(|i| matches!(i.state, ItemState::Accepted { .. } | ItemState::Cancelled))
            .collect();
        if stuck.is_empty() && waiting.is_empty() && done.is_empty() {
            kit::note(
                ui,
                &th,
                "Nothing waiting. Payments you sign to send later, and codes you pass on for someone else, wait here until the network has them.",
            );
        }
        for (heading, list) in [
            ("Needs you", &stuck),
            ("Waiting", &waiting),
            ("Done", &done),
        ] {
            if list.is_empty() {
                continue;
            }
            ui.add_space(6.0);
            kit::subheading(ui, &th, heading);
            for it in list.iter() {
                item(ui, &th, snap, cmd_tx, it);
            }
        }
        // Payments received offline are handed in by core's own refresh; listed here so the
        // outbox shows everything the app still has to get to the network.
        let received: Vec<_> = snap
            .offline
            .received
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    ReceivedStatus::Waiting | ReceivedStatus::Held { .. }
                )
            })
            .collect();
        if !received.is_empty() {
            ui.add_space(6.0);
            kit::subheading(ui, &th, "Received offline, not settled yet");
            for r in received {
                kit::kv(
                    ui,
                    &th,
                    &format!(
                        "{} from {}",
                        snap.display_amount(r.amount),
                        r.from.short_hex()
                    ),
                    &r.status.label(),
                );
            }
            kit::note(
                ui,
                &th,
                "The app hands these in by itself whenever it's online.",
            );
        }
    });
}
