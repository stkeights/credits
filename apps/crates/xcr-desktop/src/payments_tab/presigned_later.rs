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

//! The dated half of pre-signed transfers: a "can be sent from" date on a new transfer
//! (`xcrpresigned2_`), signing and sending such a transfer, and cancelling a transfer together
//! with every unsent one signed before it on its lane.

use eframe::egui;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{PresignedTransferV2, SignedPresignedTransferV2, format_utc_minute};
use xcr_ui::{Icon, TextField, Theme, Tone, space};

use crate::backend::presigned_later::LaterCommand;
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::theme_qr::primary_button;

use super::view::{choices, fee, network_label, now_unix};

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
    pub(super) when: usize,
    pub(super) days: String,
}

/// Draws the "Can be sent" choice. `Ok(0)` is any time, `Ok(t)` the earliest Unix time, and
/// `Err` what is missing, for the button.
pub(super) fn when_picker(
    ui: &mut egui::Ui,
    th: &Theme,
    f: &mut LaterForm,
) -> Result<u64, &'static str> {
    kit::note(ui, th, "Can be sent");
    let labels: Vec<&str> = WHEN.iter().map(|(l, _)| *l).collect();
    choices(ui, &mut f.when, &labels);
    let days = match WHEN[f.when.min(WHEN.len() - 1)].1 {
        Some(0) => return Ok(0),
        Some(d) => d,
        None => {
            TextField::new("In how many days", &mut f.days)
                .hint("90")
                .show(ui, th);
            match f.days.trim().parse::<u64>() {
                Ok(d) if (1..=MAX_DAYS).contains(&d) => d,
                Ok(d) if d > MAX_DAYS => return Err("Pick 10 years or less"),
                _ => return Err("Enter a number of days"),
            }
        }
    };
    let t = now_unix().saturating_add(days * 86_400);
    // Feedback on exactly when, in the same words the review will use.
    kit::note(
        ui,
        th,
        &format!(
            "Nobody can send it before {}, even with the signed transfer.",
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

/// Reads a signed dated transfer and checks its signature, for the send step.
pub(super) fn read_signed(
    chain: &xcr_primitives::ChainDomain,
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

fn sign_review(snap: &UiSnapshot, code: String, t: &PresignedTransferV2) -> Review {
    Review::new(
        "You're signing a transfer to send later",
        "Sign transfer",
        UserCommand::PresignedLater(LaterCommand::Sign { unsigned: code }),
    )
    .hero(snap.display_amount(t.amount))
    .address("To", Hash32(t.recipient.0).to_hex())
    .line("From", "This wallet")
    .line(
        "Can be sent from",
        format_utc_minute(t.not_before_unix),
    )
    .line("Network fee", snap.display_amount(t.fee))
    .line("Total", snap.display_amount(t.amount.saturating_add(t.fee)))
    .line("Payment lane", format!("{} (slot {})", t.lane_id, t.lane_seq))
    .warn("From that date, anyone holding the signed transfer can send it, once. To stop it, use Cancel in step 3.")
    .warn("Check the address. Payments can't be undone.")
}

/// The signing step for a transfer with a date.
pub(super) fn sign_step(ui: &mut egui::Ui, th: &Theme, snap: &UiSnapshot, code: String) {
    let t = read_unsigned(&code);
    let mine = matches!(&t, Ok(t) if t.sender == snap.account_address);
    match &t {
        Err(e) => {
            kit::status_line(ui, th, Tone::Danger, Icon::Failed, e);
        }
        Ok(_) if !mine => {
            kit::status_line(
                ui,
                th,
                Tone::Danger,
                Icon::Failed,
                "This transfer is from another wallet. Sign it on that wallet.",
            );
        }
        Ok(t) => kit::kv(
            ui,
            th,
            "Can be sent from",
            &format_utc_minute(t.not_before_unix),
        ),
    }
    let (label, can) = match &t {
        Err(_) => ("Check the transfer", false),
        Ok(_) if !mine => ("Not from this wallet", false),
        Ok(_) => ("Review", true),
    };
    ui.add_space(space::XS);
    if primary_button(ui, &th.pal, label, can).clicked()
        && let Ok(t) = t
    {
        review::request(ui.ctx(), sign_review(snap, code, &t));
    }
}

/// The send step for a dated transfer: what it says, and Send once its time has come.
pub(super) fn send_step(ui: &mut egui::Ui, th: &Theme, snap: &UiSnapshot, code: String) {
    let s = match read_signed(&snap.active_mode.chain_domain(), &code) {
        Ok(s) => s,
        Err(e) => {
            kit::status_line(ui, th, Tone::Danger, Icon::Failed, &e);
            ui.add_space(space::XS);
            let _ = primary_button(ui, &th.pal, "Check the transfer", false);
            return;
        }
    };
    let t = &s.transfer;
    let from = format_utc_minute(t.not_before_unix);
    kit::kv(ui, th, "Can be sent from", &from);
    // The network checks the date against its own clock; this computer's clock only decides
    // whether the button is worth pressing yet.
    let early = now_unix() < t.not_before_unix;
    let label = if early {
        format!("Can be sent from {}", format_utc_minute(t.not_before_unix))
    } else {
        String::from("Review")
    };
    ui.add_space(space::XS);
    let go = primary_button(ui, &th.pal, &label, !early).clicked();
    if t.sender == snap.account_address
        && kit::secondary(ui, th, Icon::Close, "Cancel this transfer").clicked()
    {
        review::request(
            ui.ctx(),
            cancel_review(
                snap,
                code.clone(),
                t.amount,
                t.recipient,
                t.lane_id,
                t.lane_seq,
            ),
        );
    }
    if !go {
        return;
    }
    review::request(
        ui.ctx(),
        Review::new(
            "You're sending a pre-signed transfer",
            format!("Send {}", t.amount.format_display()),
            UserCommand::PresignedLater(LaterCommand::Send { signed: code }),
        )
        .hero(snap.display_amount(t.amount))
        .address("To", Hash32(t.recipient.0).to_hex())
        .line("From", t.sender.short_hex())
        .line("Could be sent from", from)
        .line("Network fee", snap.display_amount(t.fee))
        .line("Total", snap.display_amount(t.amount.saturating_add(t.fee)))
        .line("Network", network_label(snap.active_mode))
        .warn("Check the address. Payments can't be undone."),
    );
}

/// Cancelling one of this wallet's pre-signed transfers, of either kind, by moving its lane past
/// it. Says plainly that it also stops any earlier unsent one on the lane, and that it can't be
/// undone (loss aversion: the irreversible part is named before the confirm button).
pub(super) fn cancel_review(
    snap: &UiSnapshot,
    code: String,
    amount: Amount,
    recipient: Address,
    lane_id: u32,
    lane_seq: u64,
) -> Review {
    Review::new(
        "You're cancelling a pre-signed transfer",
        "Cancel transfer",
        UserCommand::PresignedLater(LaterCommand::CancelUpTo { code }),
    )
    .hero(format!("Cancel {}", snap.display_amount(amount)))
    .address("It would have paid", Hash32(recipient.0).to_hex())
    .line("Payment lane", format!("{lane_id}, up to slot {lane_seq}"))
    .line("Network fee", snap.display_amount(fee()))
    .warn("This transfer, and any unsent transfer signed before it on the same lane, can never be sent. A lane numbers one set of payments; transfers this app prepares each get their own, so usually that is just this one.")
    .warn("This can't be undone. It fails if the transfer was already sent.")
}
