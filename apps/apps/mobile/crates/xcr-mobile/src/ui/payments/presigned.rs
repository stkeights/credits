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

//! Pre-signed transfers: preparing one, signing it, and sending a signed one. A transfer with a
//! "can be sent from" date, and cancelling, are in `presigned_later.rs`.

use egui::Ui;
use xcr_primitives::ChainDomain;
use xcr_sdk::{
    PresignedTransfer, Recipient, SignedPresignedTransfer, parse_decimal_xcr, parse_recipient,
};
use xcr_wallet::payments::PaymentsAction;

use super::presigned_later as later;
use super::{PasteField, State};
use crate::core::controller::presigned_later::LaterCommand;
use crate::core::{Command, Controller, Snapshot};
use crate::ui::Review;
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets::{self, Tone};

/// Reads a signed transfer and checks its signature for the network `chain` (the one this
/// screen shows), in the words of core's `read_presigned_signed`.
fn read_signed(chain: &ChainDomain, code: &str) -> Result<SignedPresignedTransfer, String> {
    if PresignedTransfer::from_uri(code).is_some() {
        return Err(
            "This transfer isn't signed yet. Sign it on the wallet it's from first.".into(),
        );
    }
    SignedPresignedTransfer::parse(chain, code).ok_or_else(|| {
        String::from("That isn't a signed transfer, or its signature doesn't match.")
    })
}

/// Which step of a pre-signed transfer is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PreMode {
    Prepare,
    Sign,
    Send,
}

pub(super) fn presigned(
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
        "Prepare a transfer here, sign it on the device with the key (it can stay offline), and \
         send it whenever you like. Each one is numbered on its own payment lane, apart from \
         your everyday payments, so it stays valid while you keep paying as usual.",
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [
            (PreMode::Prepare, "1. Prepare"),
            (PreMode::Sign, "2. Sign"),
            (PreMode::Send, "3. Send"),
        ] {
            if widgets::chip(ui, pal, label, st.pre_mode == m).clicked() {
                st.pre_mode = m;
            }
        }
    });
    match st.pre_mode {
        PreMode::Prepare => {
            presigned_prepare(ui, pal, snap, ctrl, st);
            None
        }
        PreMode::Sign => presigned_sign(ui, pal, snap, ctrl, st),
        PreMode::Send => presigned_send(ui, pal, snap, st),
    }
}

fn presigned_prepare(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let unsigned = if snap.payments.presigned_unsigned.is_empty() {
        &snap.presigned_later.unsigned
    } else {
        &snap.payments.presigned_unsigned
    };
    if !unsigned.is_empty() {
        if st.qr_cache.as_ref().is_none_or(|(s, _)| s != unsigned) {
            st.qr_cache = xcr_sdk::QrCode::encode_str(unsigned)
                .ok()
                .map(|q| (unsigned.clone(), q));
        }
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            "Scan this with the signing device (Send → Scan QR code), or copy it across.",
        );
        ui.vertical_centered(|ui| {
            widgets::qr(ui, st.qr_cache.as_ref().map(|(_, q)| q), 220.0, pal.border);
        });
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy").clicked() {
                ui.ctx().copy_text(unsigned.clone());
            }
            if widgets::pill(ui, pal, "Sign here").clicked() {
                st.pre_unsigned_in = unsigned.clone();
                st.pre_mode = PreMode::Sign;
            }
            if widgets::pill(ui, pal, "Done").clicked() {
                ctrl.send(Command::Payments(PaymentsAction::DismissPresigned));
                ctrl.send(Command::PresignedLater(LaterCommand::Dismiss));
            }
        });
        return;
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "To",
        &mut st.pre_to,
        "@landlord or address:…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::PreTo);
    }
    widgets::amount(ui, pal, "Amount", &mut st.pre_amount, "XCR", None);
    widgets::field(
        ui,
        pal,
        "From (empty for this wallet)",
        &mut st.pre_from,
        snap.short_address.as_str(),
    );
    let when = later::when_picker(ui, pal, &mut st.pre_later);
    let to_ok = matches!(
        parse_recipient(st.pre_to.trim()).map(|p| p.recipient),
        Ok(Recipient::Account(_) | Recipient::Handle(_))
    );
    let amount = parse_decimal_xcr(st.pre_amount.trim()).filter(|a| !a.is_zero());
    let (label, can) = if st.pre_to.trim().is_empty() {
        ("Enter a recipient", false)
    } else if !to_ok {
        ("Use an @handle or address: string", false)
    } else if amount.is_none() {
        ("Enter an amount", false)
    } else if let Err(missing) = when {
        (missing, false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Prepare transfer", true)
    };
    ui.add_space(SPACE_S);
    // Preparing signs nothing and moves nothing, so there's no review; signing has one.
    if widgets::primary(ui, pal, label, can).clicked()
        && let Some(amount) = amount
    {
        let from = if st.pre_from.trim().is_empty() {
            snap.full_address_hex.clone()
        } else {
            st.pre_from.trim().to_owned()
        };
        let to = st.pre_to.trim().to_owned();
        ctrl.send(match when {
            Ok(not_before_unix) if not_before_unix > 0 => {
                Command::PresignedLater(LaterCommand::Prepare {
                    from,
                    to,
                    amount,
                    not_before_unix,
                })
            }
            _ => Command::Payments(PaymentsAction::PreparePresigned { from, to, amount }),
        });
    }
}

fn presigned_sign(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let signed = if snap.payments.presigned_signed.is_empty() {
        &snap.presigned_later.signed
    } else {
        &snap.payments.presigned_signed
    };
    if !signed.is_empty() {
        widgets::callout(
            ui,
            pal,
            Tone::Info,
            &format!(
                "Signed. Copy it to an online device and send it in step 3 when you're ready. It's \
                 {} characters, too long for one QR code.",
                signed.len()
            ),
        );
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy").clicked() {
                ui.ctx().copy_text(signed.clone());
            }
            if widgets::pill(ui, pal, "Send here").clicked() {
                st.pre_signed_in = signed.clone();
                st.pre_mode = PreMode::Send;
            }
            if widgets::pill(ui, pal, "Done").clicked() {
                ctrl.send(Command::Payments(PaymentsAction::DismissPresigned));
                ctrl.send(Command::PresignedLater(LaterCommand::Dismiss));
            }
        });
        return None;
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Prepared transfer",
        &mut st.pre_unsigned_in,
        "xcrpresigned1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::PreUnsigned);
    }
    let code = st.pre_unsigned_in.trim().to_owned();
    if code.starts_with(xcr_sdk::PresignedTransferV2::PREFIX) {
        return sign_dated(ui, pal, snap, code);
    }
    let t = (!code.is_empty()).then(|| xcr_wallet::payments::read_presigned_unsigned(&code));
    let mine = matches!(&t, Some(Ok(t)) if t.sender == snap.address);
    match &t {
        Some(Err(e)) => widgets::error(ui, pal, e),
        Some(Ok(_)) if !mine => widgets::error(
            ui,
            pal,
            "This transfer is from another wallet. Sign it on that wallet.",
        ),
        _ => {}
    }
    let (label, can) = match &t {
        None => ("Paste or scan a prepared transfer", false),
        Some(Err(_)) => ("Check the transfer", false),
        Some(Ok(_)) if !mine => ("Not from this wallet", false),
        Some(Ok(_)) if snap.busy.is_some() => ("Please wait…", false),
        Some(Ok(_)) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let Some(Ok(t)) = t else {
        return None;
    };
    Some(
        Review::new(
            "You're signing a transfer to send later",
            "Sign transfer",
            Command::Payments(PaymentsAction::SignPresigned { unsigned: code }),
        )
        .hero(snap.show(t.amount))
        .address("To", xcr_primitives::Hash32(t.recipient.0).to_hex())
        .line("From", "This wallet")
        .line("Network fee", snap.show(t.fee))
        .line("Total", snap.show(t.amount.saturating_add(t.fee)))
        .line("Payment lane", format!("{} (slot {})", t.lane_id, t.lane_seq))
        .warn("Anyone holding the signed transfer can send it, once, at any time. It doesn't expire: to stop it, use Cancel in step 3.")
        .warn("Check the address. Payments can't be undone."),
    )
}

fn presigned_send(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Signed transfer",
        &mut st.pre_signed_in,
        "xcrpresigned1_…:…:…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::PreSigned);
    }
    let code = st.pre_signed_in.trim().to_owned();
    if code.starts_with(xcr_sdk::PresignedTransferV2::PREFIX) {
        return later::send_step(ui, pal, snap, code);
    }
    let chain = snap.network.profile().chain_domain();
    let s = (!code.is_empty()).then(|| read_signed(&chain, &code));
    if let Some(Err(e)) = &s {
        widgets::error(ui, pal, e);
    }
    let (label, can) = match &s {
        None => ("Paste a signed transfer", false),
        Some(Err(_)) => ("Check the transfer", false),
        Some(Ok(_)) if snap.busy.is_some() => ("Please wait…", false),
        Some(Ok(_)) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    let go = widgets::primary(ui, pal, label, can).clicked();
    let Some(Ok(s)) = s else {
        return None;
    };
    let t = s.transfer;
    let mine = t.sender == snap.address;
    // Cancelling moves the lane past the transfer (one way for both kinds), which also stops
    // any earlier unsent transfer on that lane and sends nothing to anyone.
    if mine && widgets::secondary(ui, pal, "Cancel this transfer").clicked() {
        return Some(later::cancel_review(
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
            Command::Payments(PaymentsAction::BroadcastPresigned { signed: code }),
        )
        .hero(snap.show(t.amount))
        .address("To", xcr_primitives::Hash32(t.recipient.0).to_hex())
        .line("From", t.sender.short_hex())
        .line("Network fee", snap.show(t.fee))
        .line("Total", snap.show(t.amount.saturating_add(t.fee)))
        .line("Network", snap.network.label())
        .warn("Check the address. Payments can't be undone."),
    )
}

/// The signing step for a transfer with a date.
fn sign_dated(ui: &mut Ui, pal: &Palette, snap: &Snapshot, code: String) -> Option<Review> {
    let t = later::read_unsigned(&code);
    let mine = matches!(&t, Ok(t) if t.sender == snap.address);
    match &t {
        Err(e) => widgets::error(ui, pal, e),
        Ok(_) if !mine => widgets::error(
            ui,
            pal,
            "This transfer is from another wallet. Sign it on that wallet.",
        ),
        Ok(t) => widgets::kv(
            ui,
            pal,
            "Can be sent from",
            format!("{} UTC", xcr_sdk::format_utc_minute(t.not_before_unix)),
        ),
    }
    let (label, can) = match &t {
        Err(_) => ("Check the transfer", false),
        Ok(_) if !mine => ("Not from this wallet", false),
        Ok(_) if snap.busy.is_some() => ("Please wait…", false),
        Ok(_) => ("Review", true),
    };
    ui.add_space(SPACE_S);
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    t.ok().map(|t| later::sign_review(snap, code, &t))
}
