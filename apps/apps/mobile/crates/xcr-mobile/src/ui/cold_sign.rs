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

//! Watch-only audit (`xcrwatch1:`) and air-gapped offline signing (`xcrunsigned2_` /
//! `xcrsigned2_`) under `You › Security › Watch-only & offline signing`.

use egui::{RichText, Ui};
use xcr_sdk::{QrCode, parse_decimal_xcr};
use xcr_ui::{Button, Card, Icon};

use super::Review;
use super::theme::{CAPTION, Palette};
use super::widgets;
use crate::core::controller::cold_sign::ColdSignCommand;
use crate::core::{Command, Controller, Snapshot};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    WatchOnly,
    Prepare,
    SignOffline,
    Broadcast,
}

const MODES: &[(Mode, &str)] = &[
    (Mode::WatchOnly, "Watch-only"),
    (Mode::Prepare, "Prepare"),
    (Mode::SignOffline, "Sign offline"),
    (Mode::Broadcast, "Broadcast"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    InspectWatch,
    PrepPubkey,
    PrepRecipient,
    OfflineRequest,
    BroadcastSigned,
}

#[derive(Default)]
pub struct State {
    mode: Mode,
    show_watch_qr: bool,
    inspect_watch_uri: String,
    prep_pubkey: String,
    prep_recipient: String,
    prep_amount: String,
    prep_memo: String,
    offline_request_uri: String,
    broadcast_signed_uri: String,
    pub(super) paste: Option<PasteField>,
}

impl State {
    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::InspectWatch => self.inspect_watch_uri = t,
            PasteField::PrepPubkey => self.prep_pubkey = t,
            PasteField::PrepRecipient => self.prep_recipient = t,
            PasteField::OfflineRequest => self.offline_request_uri = t,
            PasteField::BroadcastSigned => self.broadcast_signed_uri = t,
        }
    }
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let cv = &snap.cold_sign;
    let mut review = None;

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(xcr_ui::space::XS, xcr_ui::space::XS);
        for &(m, lbl) in MODES {
            if widgets::chip(ui, pal, lbl, st.mode == m).clicked() {
                st.mode = m;
            }
        }
    });

    match st.mode {
        Mode::WatchOnly => {
            let _ = Card::new()
                .title("Export watch-only code (xcrwatch1:)")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    widgets::note(
                        ui,
                        pal,
                        "Lets another phone or computer watch your balance and prepare unsigned transfers without holding any spending key.",
                    );
                    if !cv.watch_descriptor_uri.is_empty() {
                        let preview: String = cv.watch_descriptor_uri.chars().take(44).collect();
                        ui.label(
                            RichText::new(format!("{preview}…"))
                                .size(CAPTION)
                                .monospace()
                                .color(pal.text),
                        );
                        ui.horizontal_wrapped(|ui| {
                            let uri = cv.watch_descriptor_uri.clone();
                            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy watch code").clicked()
                            {
                                ui.ctx().copy_text(uri);
                            }
                            let qr_lbl = if st.show_watch_qr {
                                "Hide QR"
                            } else {
                                "Show QR"
                            };
                            if widgets::pill(ui, pal, qr_lbl).clicked() {
                                st.show_watch_qr = !st.show_watch_qr;
                            }
                        });
                        if st.show_watch_qr {
                            let code = QrCode::encode_str(&cv.watch_descriptor_uri).ok();
                            widgets::qr(ui, code.as_ref(), 200.0, pal.border);
                        }
                    }
                });

            let _ = Card::new()
                .title("Check a watch-only wallet")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    let (_, pasted) = widgets::field_with_action(
                        ui,
                        pal,
                        "Watch-only code (xcrwatch1:…)",
                        &mut st.inspect_watch_uri,
                        "xcrwatch1:…",
                        Some("Paste"),
                    );
                    if pasted {
                        st.paste = Some(PasteField::InspectWatch);
                    }
                    let can = !st.inspect_watch_uri.trim().is_empty() && !busy;
                    if Button::secondary("Check balance")
                        .icon(Icon::Refresh)
                        .blocked((!can).then_some("Paste a watch-only code"))
                        .full_width()
                        .show(ui, &theme)
                        .clicked()
                    {
                        ctrl.send(Command::ColdSign(ColdSignCommand::InspectWatchCode {
                            uri: st.inspect_watch_uri.trim().to_owned(),
                        }));
                    }
                    if let Some(summary) = &cv.inspected_summary {
                        widgets::ok_line(ui, pal, summary);
                    }
                });
        }
        Mode::Prepare => {
            let _ = Card::new()
                .title("Prepare unsigned transfer (online device)")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    widgets::note(
                        ui,
                        pal,
                        "Builds an xcrunsigned2_ request from a watch-only or shared account's 66-hex public key. No private key is needed here.",
                    );
                    let (_, p1) = widgets::field_with_action(
                        ui,
                        pal,
                        "Account watch key (66 hex)",
                        &mut st.prep_pubkey,
                        "66-hex account public key",
                        Some("Paste"),
                    );
                    if p1 {
                        st.paste = Some(PasteField::PrepPubkey);
                    }
                    let (_, p2) = widgets::field_with_action(
                        ui,
                        pal,
                        "Recipient (@handle or address)",
                        &mut st.prep_recipient,
                        "@maya.xcr or address:…",
                        Some("Paste"),
                    );
                    if p2 {
                        st.paste = Some(PasteField::PrepRecipient);
                    }
                    widgets::amount_full(
                        ui,
                        pal,
                        "Amount",
                        &mut st.prep_amount,
                        "XCR",
                        "Checked against the cold account on prepare",
                        None,
                        false,
                    );
                    widgets::field(
                        ui,
                        pal,
                        "Note (optional)",
                        &mut st.prep_memo,
                        "Optional memo",
                    );
                    let amt = parse_decimal_xcr(st.prep_amount.trim()).filter(|a| !a.is_zero());
                    let can = !st.prep_pubkey.trim().is_empty()
                        && !st.prep_recipient.trim().is_empty()
                        && amt.is_some()
                        && !busy;
                    if widgets::primary(ui, pal, "Prepare unsigned request", can).clicked()
                        && let Some(amount) = amt
                    {
                        ctrl.send(Command::ColdSign(ColdSignCommand::PrepareTransfer {
                            watch_pubkey_hex: st.prep_pubkey.trim().to_owned(),
                            recipient: st.prep_recipient.trim().to_owned(),
                            amount,
                            memo: st.prep_memo.trim().to_owned(),
                        }));
                    }
                    if let Some(req) = &cv.prepared_request_uri {
                        widgets::ok_line(ui, pal, "Unsigned request ready for your offline device.");
                        let r = req.clone();
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Copy unsigned request")
                            .clicked()
                        {
                            ui.ctx().copy_text(r);
                        }
                    }
                });
        }
        Mode::SignOffline => {
            let _ = Card::new()
                .title("Sign request offline (cold device)")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    widgets::note(
                        ui,
                        pal,
                        "Verifies the recipient and amount locally without an internet connection, then signs after your review.",
                    );
                    let (_, pasted) = widgets::field_with_action(
                        ui,
                        pal,
                        "Unsigned request (xcrunsigned2_…)",
                        &mut st.offline_request_uri,
                        "xcrunsigned2_…",
                        Some("Paste"),
                    );
                    if pasted {
                        st.paste = Some(PasteField::OfflineRequest);
                    }
                    let can = !st.offline_request_uri.trim().is_empty() && !busy;
                    if widgets::primary(ui, pal, "Review & sign offline", can).clicked() {
                        let req = st.offline_request_uri.trim().to_owned();
                        review = Some(
                            Review::new(
                                "Sign offline transfer",
                                "Sign offline",
                                Command::ColdSign(ColdSignCommand::SignOffline {
                                    request_uri: req,
                                }),
                            )
                            .summary(
                                "Verify the unsigned transfer request locally and produce an xcrsigned2_ reply.",
                            ),
                        );
                    }
                    if let Some(reply) = &cv.signed_reply_uri {
                        widgets::ok_line(
                            ui,
                            pal,
                            "Signed reply ready. Move it back to your online device to broadcast.",
                        );
                        let r = reply.clone();
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Copy signed reply").clicked() {
                            ui.ctx().copy_text(r);
                        }
                    }
                });
        }
        Mode::Broadcast => {
            let _ = Card::new()
                .title("Broadcast signed transfer (online device)")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    if cv.prepared_bundle_text.is_none() {
                        widgets::note(
                            ui,
                            pal,
                            "Prepare an unsigned transfer on this device first, then paste the offline xcrsigned2_ reply here to broadcast it.",
                        );
                    } else {
                        widgets::ok_line(ui, pal, "Prepared transfer bundle ready on this device.");
                    }
                    let (_, pasted) = widgets::field_with_action(
                        ui,
                        pal,
                        "Signed reply (xcrsigned2_…)",
                        &mut st.broadcast_signed_uri,
                        "xcrsigned2_…",
                        Some("Paste"),
                    );
                    if pasted {
                        st.paste = Some(PasteField::BroadcastSigned);
                    }
                    let can = cv.prepared_bundle_text.is_some()
                        && !st.broadcast_signed_uri.trim().is_empty()
                        && !busy;
                    if widgets::primary(ui, pal, "Review & broadcast", can).clicked()
                        && let Some(bundle_text) = cv.prepared_bundle_text.clone()
                    {
                        review = Some(
                            Review::new(
                                "Broadcast signed transfer",
                                "Broadcast",
                                Command::ColdSign(ColdSignCommand::BroadcastSigned {
                                    bundle_text,
                                    signed_uri: st.broadcast_signed_uri.trim().to_owned(),
                                }),
                            )
                            .summary(
                                "Attach the offline signature to the prepared transfer and send it to the network.",
                            ),
                        );
                    }
                });
        }
    }
    review
}
