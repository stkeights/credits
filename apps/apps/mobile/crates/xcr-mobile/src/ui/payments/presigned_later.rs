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

//! The dated half of Pre-signed sends: a "can be sent from" date on a new transfer
//! (`xcrpresigned2_`), signing and sending such a transfer, and cancelling a transfer together
//! with every unsent one signed before it on its lane.

use egui::Ui;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_sdk::{PresignedTransferV2, SignedPresignedTransferV2, format_utc_minute};

use crate::core::controller::presigned_later::LaterCommand;
use crate::core::{Command, Snapshot, fee, now_secs};
use crate::ui::Review;
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets;

/// When a new transfer can first be sent: a few presets (Hick's law) and "Other" for a number
/// of days. "Any time" is first and the default, so nothing changes for someone who doesn't
/// need a date.
const WHEN: [(&str, Option<u64>); 5] = [
    ("Any time", Some(0)),
    ("Tomorrow", Some(1)),
    ("In a week", Some(7)),
    ("In a month", Some(30)),
    ("Other", None),
];
/// The furthest ahead a date may be set, in days.
const MAX_DAYS: u64 = 3_650;

#[derive(Default)]
pub(super) struct LaterForm {
    when: usize,
    days: String,
}

/// Draws the "Can be sent" choice. `Ok(0)` is any time, `Ok(t)` the earliest Unix time, and
/// `Err` what is missing, for the button.
pub(super) fn when_picker(
    ui: &mut Ui,
    pal: &Palette,
    f: &mut LaterForm,
) -> Result<u64, &'static str> {
    widgets::label(ui, pal, "Can be sent");
    ui.horizontal_wrapped(|ui| {
        for (i, (label, _)) in WHEN.iter().enumerate() {
            if widgets::chip(ui, pal, label, f.when == i).clicked() {
                f.when = i;
            }
        }
    });
    let days = match WHEN[f.when.min(WHEN.len() - 1)].1 {
        Some(0) => return Ok(0),
        Some(d) => d,
        None => {
            widgets::amount(ui, pal, "In how many days", &mut f.days, "days", None);
            match f.days.trim().parse::<u64>() {
                Ok(d) if (1..=MAX_DAYS).contains(&d) => d,
                Ok(d) if d > MAX_DAYS => return Err("Pick 10 years or less"),
                _ => return Err("Enter a number of days"),
            }
        }
    };
    let t = now_secs().saturating_add(days * 86_400);
    // Feedback on exactly when, in the same words the review will use.
    widgets::note(
        ui,
        pal,
        &format!(
            "Nobody can send it before {} UTC, even with the signed transfer.",
            format_utc_minute(t)
        ),
    );
    Ok(t)
}

/// Reads a prepared dated transfer, for the signing step.
pub(super) fn read_unsigned(code: &str) -> Result<PresignedTransferV2, String> {
    if code.contains(':') {
        return Err("This transfer is already signed. Send it instead.".into());
    }
    PresignedTransferV2::from_uri(code)
        .ok_or_else(|| String::from("That isn't a prepared transfer (xcrpresigned2_…)."))
}

/// Reads a signed dated transfer and checks its signature for the network `chain`, for the
/// send step.
pub(super) fn read_signed(
    chain: &ChainDomain,
    code: &str,
) -> Result<SignedPresignedTransferV2, String> {
    if !code.contains(':') {
        return Err(
            "This transfer isn't signed yet. Sign it on the wallet it's from first.".into(),
        );
    }
    SignedPresignedTransferV2::parse(chain, code).ok_or_else(|| {
        String::from("That isn't a signed transfer, or its signature doesn't match.")
    })
}

pub(super) fn sign_review(snap: &Snapshot, code: String, t: &PresignedTransferV2) -> Review {
    Review::new(
        "You're signing a transfer to send later",
        "Sign transfer",
        Command::PresignedLater(LaterCommand::Sign { unsigned: code }),
    )
    .hero(snap.show(t.amount))
    .address("To", Hash32(t.recipient.0).to_hex())
    .line("From", "This wallet")
    .line("Can be sent from", format!("{} UTC", format_utc_minute(t.not_before_unix)))
    .line("Network fee", snap.show(t.fee))
    .line("Total", snap.show(t.amount.saturating_add(t.fee)))
    .line("Payment lane", format!("{} (slot {})", t.lane_id, t.lane_seq))
    .warn("From that date, anyone holding the signed transfer can send it, once. To stop it, use Cancel in step 3.")
    .warn("Check the address. Payments can't be undone.")
}

/// The send step for a dated transfer: what it says, and Send once its time has come.
pub(super) fn send_step(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    code: String,
) -> Option<Review> {
    let s = match read_signed(&snap.network.profile().chain_domain(), &code) {
        Ok(s) => s,
        Err(e) => {
            widgets::error(ui, pal, &e);
            ui.add_space(SPACE_S);
            let _ = widgets::primary(ui, pal, "Check the transfer", false);
            return None;
        }
    };
    let t = &s.transfer;
    let from = format!("{} UTC", format_utc_minute(t.not_before_unix));
    widgets::kv(ui, pal, "Can be sent from", from.clone());
    // The network checks the date against its own clock; the phone's clock only decides
    // whether the button is worth pressing yet.
    let early = now_secs() < t.not_before_unix;
    let label = if early {
        format!("Can be sent from {}", format_utc_minute(t.not_before_unix))
    } else if snap.busy.is_some() {
        String::from("Please wait…")
    } else {
        String::from("Review")
    };
    ui.add_space(SPACE_S);
    let go = widgets::primary(ui, pal, &label, !early && snap.busy.is_none()).clicked();
    if t.sender == snap.address && widgets::secondary(ui, pal, "Cancel this transfer").clicked() {
        return Some(cancel_review(
            snap,
            code,
            t.amount,
            t.recipient,
            t.lane_id,
            t.lane_seq,
        ));
    }
    if !go {
        return None;
    }
    Some(
        Review::new(
            "You're sending a pre-signed transfer",
            format!("Send {}", snap.show(t.amount)),
            Command::PresignedLater(LaterCommand::Send { signed: code }),
        )
        .hero(snap.show(t.amount))
        .address("To", Hash32(t.recipient.0).to_hex())
        .line("From", t.sender.short_hex())
        .line("Could be sent from", from)
        .line("Network fee", snap.show(t.fee))
        .line("Total", snap.show(t.amount.saturating_add(t.fee)))
        .line("Network", snap.network.label())
        .warn("Check the address. Payments can't be undone."),
    )
}

/// Cancelling one of this wallet's pre-signed transfers, of either kind, by moving its lane past
/// it. Says plainly that it also stops any earlier unsent one on the lane, and that it can't be
/// undone (loss aversion: the irreversible part is named before the hold-to-confirm).
pub(super) fn cancel_review(
    snap: &Snapshot,
    code: String,
    amount: Amount,
    recipient: Address,
    lane_id: u32,
    lane_seq: u64,
) -> Review {
    Review::new(
        "You're cancelling a pre-signed transfer",
        "Cancel transfer",
        Command::PresignedLater(LaterCommand::CancelUpTo { code }),
    )
    .hero(format!("Cancel {}", snap.show(amount)))
    .address("It would have paid", Hash32(recipient.0).to_hex())
    .line("Payment lane", format!("{lane_id}, up to slot {lane_seq}"))
    .line("Network fee", snap.show(fee()))
    .warn("This transfer, and any unsent transfer signed before it on the same lane, can never be sent. A lane numbers one set of payments; transfers this app prepares each get their own, so usually that is just this one.")
    .warn("This can't be undone. It fails if the transfer was already sent.")
}
