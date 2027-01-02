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

//! Outbox (Pay › Offline payments › Outbox): payments waiting for a connection, this wallet's
//! own and codes passed on for someone else, each with what it is and where it stands. The
//! phone sends them by itself when it reaches the network (`core::outbox`).
//!
//! Why it looks the way it does:
//!
//! - State in words and an icon on every item (Nielsen 1, never colour alone), and a line
//!   that says what happens next and when ("Next try about 14:05"), so nobody has to wonder
//!   whether to do something.
//! - Items that need the person come first, and only they offer a choice: "Try again" or
//!   "Remove" (Hick's law: a waiting item that will go out by itself asks for nothing).
//! - Passing on someone's payment says, on the item, that it moves none of your money:
//!   people are wary of carrying other people's money, and the honest answer is reassuring.
//! - No counts of payments sent, no celebration: a payment going out is a calm fact.

use egui::Ui;
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::format_utc_minute;
use xcr_ui::{Icon, StatusChip, Tone as KitTone};

use super::Review;
use super::nav::{Go, Route};
use super::theme::Palette;
use super::widgets::{self, Leading, Tone};
use crate::core::controller::outbox::OutboxCommand;
use crate::core::outbox::{ItemState, MAX_TRIES, OutboxItem, Whose};
use crate::core::{Command, Controller, Snapshot};
use xcr_wallet::offline::{OfflineAction, ReceivedStatus};

/// The row at the top of Offline that opens the outbox, with how many are waiting.
pub fn entry(ui: &mut Ui, pal: &Palette, snap: &Snapshot, nav: &mut Option<Go>) {
    let v = &snap.outbox;
    let waiting = v.waiting();
    let stuck = v.gave_up();
    let sub = if stuck > 0 {
        format!("{stuck} not sent: needs you")
    } else if waiting > 0 && snap.online {
        format!("{waiting} waiting · going out now")
    } else if waiting > 0 {
        format!("{waiting} waiting · they go out by themselves when you're online")
    } else {
        String::from("Nothing waiting to send")
    };
    let tone = if stuck > 0 {
        KitTone::Warning
    } else {
        KitTone::Info
    };
    if widgets::list_row(
        ui,
        pal,
        Leading::Icon(Icon::Upload, tone),
        "Outbox",
        &sub,
        "›",
        None,
    )
    .clicked()
    {
        *nav = Some(Go::Push(Route::Outbox));
    }
}

/// The word and icon for where an item stands.
fn chip(it: &OutboxItem) -> StatusChip {
    match &it.state {
        ItemState::Waiting if !it.via.is_empty() => {
            StatusChip::new(KitTone::Info, Icon::Upload, "Sent")
        }
        ItemState::Waiting => StatusChip::new(KitTone::Neutral, Icon::Waiting, "Waiting"),
        ItemState::Accepted { .. } => {
            StatusChip::new(KitTone::Success, Icon::Confirmed, "Accepted")
        }
        ItemState::Held => StatusChip::new(KitTone::Warning, Icon::Waiting, "Held"),
        ItemState::Refused(_) => StatusChip::new(KitTone::Danger, Icon::Failed, "Refused"),
        ItemState::GaveUp => StatusChip::new(KitTone::Warning, Icon::Alert, "Not sent"),
        ItemState::Cancelled | ItemState::Removed => {
            StatusChip::new(KitTone::Neutral, Icon::Cancelled, "Cancelled")
        }
    }
}

/// One sentence on where an item stands and what happens next.
pub fn state_line(it: &OutboxItem, online: bool) -> String {
    match &it.state {
        ItemState::Waiting if !it.via.is_empty() => format!(
            "Handed over by {}. Waiting for the network to show it; this phone also sends it when it's online, and it can only settle once.",
            it.via
        ),
        ItemState::Waiting if it.tries > 0 => format!(
            "Couldn't reach the network ({} of {MAX_TRIES} tries). Next try about {}.",
            it.tries,
            format_utc_minute(it.next_try_unix)
        ),
        ItemState::Waiting if online => String::from("Going out now."),
        ItemState::Waiting => String::from("Goes out by itself when this phone is back online."),
        ItemState::Accepted { already: true } => String::from(
            "Accepted. The network already had it (someone passed it on first), so nothing was sent twice.",
        ),
        ItemState::Accepted { already: false } => String::from("Accepted by the network."),
        ItemState::Held => String::from(
            "The network has it, but holds it until the payer's allowance closes, because the payer spent the same money twice. It's paid then: in full if enough is left, otherwise in part.",
        ),
        ItemState::Refused(why) => format!("Refused by the network: {why}"),
        ItemState::GaveUp => format!(
            "Not sent: this phone tried {MAX_TRIES} times without reaching the network, so it stopped trying. Try again when you have a connection, or remove it."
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

/// Opens the review for cancelling this wallet's own payment, as Offline, Send later does.
fn cancel_review(snap: &Snapshot, it: &OutboxItem) -> Review {
    Review::new(
        "Cancel a payment waiting to be sent",
        "Cancel it",
        Command::Offline(OfflineAction::CancelRelayed { tx_id: it.tx_id }),
    )
    .line("Payment", snap.show(it.amount))
    .line(
        "Network fee",
        snap.show(Amount::from_bits(MIN_BASE_FEE_BITS)),
    )
    .warn("If someone passes it on first, it settles and can't be cancelled.")
}

fn item(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    it: &OutboxItem,
) -> Option<Review> {
    let mut review = None;
    let icon = match it.whose {
        Whose::Mine => Icon::Send,
        Whose::Theirs => Icon::Share,
    };
    let _ = widgets::status_row(
        ui,
        pal,
        Leading::Icon(icon, KitTone::Info),
        &format!("To {}", it.to.short_hex()),
        &kind_line(it),
        &snap.show(it.amount),
        chip(it),
    );
    widgets::note(ui, pal, &state_line(it, snap.online));
    let own_in_core = it.whose == Whose::Mine && it.code.is_empty();
    ui.horizontal_wrapped(|ui| {
        match &it.state {
            ItemState::Waiting => {
                if snap.online && widgets::pill(ui, pal, "Send now").clicked() {
                    ctrl.send(Command::Outbox(OutboxCommand::SendNow(it.tx_id)));
                }
            }
            ItemState::GaveUp | ItemState::Refused(_) => {
                if widgets::pill(ui, pal, "Try again").clicked() {
                    ctrl.send(Command::Outbox(OutboxCommand::TryAgain(it.tx_id)));
                }
                // Destructive actions apart from the main one (DESIGN.md §1.7).
                ui.add_space(12.0);
                if widgets::pill(ui, pal, "Remove").clicked() {
                    ctrl.send(Command::Outbox(OutboxCommand::Remove(it.tx_id)));
                }
            }
            _ => {
                if widgets::pill(ui, pal, "Remove").clicked() {
                    ctrl.send(Command::Outbox(OutboxCommand::Remove(it.tx_id)));
                }
            }
        }
        // This wallet's own payment can still be stopped for good while it hasn't settled.
        if own_in_core
            && snap.online
            && matches!(it.state, ItemState::Waiting | ItemState::GaveUp)
            && widgets::pill(ui, pal, "Cancel").clicked()
        {
            review = Some(cancel_review(snap, it));
        }
    });
    widgets::row_divider(ui, pal, 0.0);
    review
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) -> Option<Review> {
    let mut review = None;
    let v = &snap.outbox;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Payments waiting for a connection. When this phone reaches the network it sends each one by itself, once, and checks first whether the network already has it. Nobody can change them on the way.",
    );
    if snap.online {
        widgets::ok_line(ui, pal, "Connected. What's waiting goes out now.");
    } else {
        widgets::note(
            ui,
            pal,
            &format!(
                "No connection now. Waiting payments go out by themselves when this phone is back online; it tries up to {MAX_TRIES} times, then asks you."
            ),
        );
    }
    if v.unreadable {
        widgets::callout(
            ui,
            pal,
            Tone::Danger,
            "This phone's outbox file can't be read, so nothing new is kept in it and nothing in it was changed. Your money is safe.",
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

    for (title, list) in [
        ("Needs you", &stuck),
        ("Waiting", &waiting),
        ("Done", &done),
    ] {
        if list.is_empty() && title != "Waiting" {
            continue;
        }
        widgets::group_header(ui, pal, title);
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if list.is_empty() {
                widgets::empty_state(
                    ui,
                    pal,
                    Icon::Upload,
                    "Nothing waiting",
                    "Payments you sign to send later, and codes you pass on for someone else, wait here until the network has them.",
                );
            }
            for it in list.iter() {
                if let Some(r) = item(ui, pal, snap, ctrl, it) {
                    review = Some(r);
                }
            }
        });
    }

    // Payments received offline are handed in by core's own refresh; listed here so the
    // outbox shows everything this phone still has to get to the network.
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
        widgets::group_header(ui, pal, "Received offline, not settled yet");
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            for r in received {
                let _ = widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(Icon::Receive, KitTone::Success),
                    &format!("From {}", r.from.short_hex()),
                    &r.status.label(),
                    &snap.show(r.amount),
                    None,
                );
            }
            widgets::note(
                ui,
                pal,
                "This phone hands these in by itself whenever it's online.",
            );
        });
    }
    widgets::note(
        ui,
        pal,
        "To pass on someone's payment, scan or paste their code in Offline, Pass on.",
    );
    review
}
