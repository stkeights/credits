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

//! Air-gapped cold signing & watch-only (`xcrwatch1:`) UI card (`Security > Keys & cold sign`).

use eframe::egui;
use xcr_ui::{AmountInput, Banner, Button, Icon, TextField, TextRole, space};

use crate::backend::UserCommand;
use crate::backend::cold_sign::ColdSignCommand;
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;

pub const TITLE: &str = "Cold signing and watch-only";

#[derive(Default)]
pub struct ColdSignUi {
    mode: usize, // 0 = Watch-only, 1 = Prepare (online), 2 = Sign (offline), 3 = Broadcast (online)
    inspect_uri: String,
    prep_pubkey: String,
    prep_recipient: String,
    prep_amount: String,
    prep_memo: String,
    sign_request: String,
    broadcast_bundle: String,
    broadcast_reply: String,
    requested_export: bool,
}

pub fn render(ui: &mut egui::Ui, cx: &mut Cx, st: &mut ColdSignUi) {
    let th = cx.th;
    let snap = cx.snap;
    let cs = &snap.cold_sign;

    if cs.watch_descriptor_uri.is_empty() && !st.requested_export {
        st.requested_export = true;
        cx.send(UserCommand::ColdSign(ColdSignCommand::ExportWatchInfo));
    }

    kit::card(ui, &th, TITLE, |ui| {
        kit::para(
            ui,
            &th,
            "Keep your signing keys on an offline computer. Prepare transfers from an online \
             watch-only device, verify and sign offline, then broadcast the signed reply.",
        );
        if let Some(err) = &cs.last_error {
            ui.add_space(space::XS);
            let _ = Banner::warning(err).show(ui, &th);
        }
        ui.add_space(space::SM);
        kit::segments(
            ui,
            &th,
            &mut st.mode,
            &["Watch-only", "Prepare", "Sign offline", "Broadcast"],
        );
        ui.add_space(space::SM);

        match st.mode {
            0 => {
                if !cs.watch_descriptor_uri.is_empty() {
                    kit::copy_field(
                        ui,
                        &th,
                        "Your watch-only descriptor (xcrwatch1:)",
                        &cs.watch_descriptor_uri,
                        true,
                    );
                    ui.add_space(space::XS);
                }
                if !cs.watch_pubkey_hex66.is_empty() {
                    kit::copy_field(
                        ui,
                        &th,
                        "Your watch-only public key (66 hex)",
                        &cs.watch_pubkey_hex66,
                        true,
                    );
                    ui.add_space(space::SM);
                }
                kit::subheading(ui, &th, "Inspect a watch-only descriptor");
                ui.add_space(space::XS);
                TextField::new("Watch-only URI", &mut st.inspect_uri)
                    .hint("xcrwatch1:…")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::XS);
                let blocked = st
                    .inspect_uri
                    .trim()
                    .is_empty()
                    .then_some("Paste an xcrwatch1: URI");
                if Button::secondary("Inspect watch-only wallet")
                    .icon(Icon::Show)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                {
                    cx.send(UserCommand::ColdSign(
                        ColdSignCommand::InspectWatchDescriptor {
                            uri: st.inspect_uri.trim().to_owned(),
                        },
                    ));
                }
                if let Some(info) = &cs.inspected_watch {
                    ui.add_space(space::SM);
                    kit::kv(ui, &th, "Watched address", &info.address);
                    if let Some(h) = &info.handle_hint {
                        kit::kv(ui, &th, "Handle hint", h);
                    }
                    if let Some(bal) = info.balance {
                        kit::kv(ui, &th, "Public balance", &snap.display_amount(bal));
                    }
                }
            }
            1 => {
                TextField::new("Cold wallet 66-hex public key", &mut st.prep_pubkey)
                    .hint("66 hex chars (from Watch-only or Multisig)")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::XS);
                TextField::new("Recipient", &mut st.prep_recipient)
                    .hint("@handle or address:…")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::XS);
                AmountInput::new("Amount", &mut st.prep_amount, "XCR").show(ui, &th);
                ui.add_space(space::XS);
                TextField::new("Note (optional)", &mut st.prep_memo).show(ui, &th);
                ui.add_space(space::XS);
                let amt =
                    xcr_sdk::parse_decimal_xcr(st.prep_amount.trim()).filter(|a| !a.is_zero());
                let blocked = if st.prep_pubkey.trim().len() != 66 {
                    Some("Enter a 66-hex public key")
                } else if st.prep_recipient.trim().is_empty() {
                    Some("Enter a recipient")
                } else if amt.is_none() {
                    Some("Enter an amount")
                } else {
                    None
                };
                if Button::secondary("Prepare unsigned request")
                    .icon(Icon::Upload)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                    && let Some(a) = amt
                {
                    cx.send(UserCommand::ColdSign(ColdSignCommand::PrepareTransfer {
                        sender_pubkey_hex66: st.prep_pubkey.trim().to_owned(),
                        recipient: st.prep_recipient.trim().to_owned(),
                        amount_str: a.to_decimal_string(),
                        memo: st.prep_memo.trim().to_owned(),
                    }));
                }
                if let Some(req) = &cs.prepared_request_uri {
                    ui.add_space(space::SM);
                    kit::copy_field(
                        ui,
                        &th,
                        "Unsigned request for offline signer (xcrunsigned2_)",
                        req,
                        true,
                    );
                }
                if let Some(bundle) = &cs.prepared_bundle_text {
                    ui.add_space(space::XS);
                    kit::copy_field(
                        ui,
                        &th,
                        "Public bundle (keep for the Broadcast step)",
                        bundle,
                        true,
                    );
                }
            }
            2 => {
                ui.label(
                    TextRole::Caption
                        .text("Unsigned request (xcrunsigned2_ or QR parts)")
                        .color(th.pal.text_muted),
                );
                ui.add(
                    kit::input_multiline(&mut st.sign_request)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste xcrunsigned2_… from the online device"),
                );
                ui.add_space(space::XS);
                let blocked = st
                    .sign_request
                    .trim()
                    .is_empty()
                    .then_some("Paste an unsigned request");
                kit::button_row(ui, |ui| {
                    if Button::secondary("Check details")
                        .icon(Icon::Show)
                        .blocked(blocked)
                        .show(ui, &th)
                        .clicked()
                    {
                        cx.send(UserCommand::ColdSign(ColdSignCommand::ReviewRequest {
                            request_text: st.sign_request.trim().to_owned(),
                        }));
                    }
                    if Button::secondary("Review and sign offline")
                        .icon(Icon::Key)
                        .blocked(blocked)
                        .show(ui, &th)
                        .clicked()
                    {
                        review::request(
                            ui.ctx(),
                            Review::new(
                                "You're signing a cold transfer offline",
                                "Sign offline",
                                UserCommand::ColdSign(ColdSignCommand::SignOffline {
                                    request_text: st.sign_request.trim().to_owned(),
                                }),
                            )
                            .summary(
                                "Sign this verified cold transfer with your offline wallet key.",
                            )
                            .warn("Confirm the recipient and amount before moving the signed reply online."),
                        );
                    }
                });
                if !cs.reviewed_lines.is_empty() {
                    ui.add_space(space::SM);
                    for line in &cs.reviewed_lines {
                        kit::note(ui, &th, line);
                    }
                }
                if let Some(reply) = &cs.signed_reply_uri {
                    ui.add_space(space::SM);
                    kit::copy_field(ui, &th, "Signed reply (xcrsigned2_)", reply, true);
                }
            }
            _ => {
                ui.label(
                    TextRole::Caption
                        .text("Public bundle from the Prepare step")
                        .color(th.pal.text_muted),
                );
                ui.add(
                    kit::input_multiline(&mut st.broadcast_bundle)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste the prepared bundle"),
                );
                ui.add_space(space::XS);
                ui.label(
                    TextRole::Caption
                        .text("Signed reply from the offline signer (xcrsigned2_)")
                        .color(th.pal.text_muted),
                );
                ui.add(
                    kit::input_multiline(&mut st.broadcast_reply)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste xcrsigned2_…"),
                );
                ui.add_space(space::XS);
                let blocked = if st.broadcast_bundle.trim().is_empty() {
                    Some("Paste the prepared bundle")
                } else if st.broadcast_reply.trim().is_empty() {
                    Some("Paste the signed reply")
                } else {
                    None
                };
                if Button::secondary("Review and broadcast")
                    .icon(Icon::Send)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're broadcasting a cold-signed payment",
                            "Broadcast payment",
                            UserCommand::ColdSign(ColdSignCommand::BroadcastReply {
                                bundle_text: st.broadcast_bundle.trim().to_owned(),
                                reply_uri: st.broadcast_reply.trim().to_owned(),
                            }),
                        )
                        .summary("Verify the offline signature against the bundle and send it to the network.")
                        .warn("Once broadcast, the payment cannot be reversed."),
                    );
                }
            }
        }
    });
}
