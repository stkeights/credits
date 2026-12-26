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

//! Shared accounts (`m`-of-`n` post-quantum multisig) under `You › Security › Shared accounts`.

use egui::{RichText, Ui};
use xcr_ui::{Button, Card, Icon};

use super::Review;
use super::theme::{CAPTION, Palette};
use super::widgets;
use crate::core::controller::multisig::MultisigCommand;
use crate::core::{Command, Controller, Snapshot};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Create,
    Sign,
    Combine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    MembersCsv,
    SignPolicy,
    SignRequest,
    CombinePolicy,
    CombineRequest,
    CombineShares,
}

pub struct State {
    mode: Mode,
    threshold: u8,
    members_csv: String,
    sign_policy: String,
    sign_request: String,
    combine_policy: String,
    combine_request: String,
    combine_shares: String,
    pub(super) paste: Option<PasteField>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            mode: Mode::Create,
            threshold: 2,
            members_csv: String::new(),
            sign_policy: String::new(),
            sign_request: String::new(),
            combine_policy: String::new(),
            combine_request: String::new(),
            combine_shares: String::new(),
            paste: None,
        }
    }
}

impl State {
    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim();
        match field {
            PasteField::MembersCsv => {
                if !self.members_csv.trim().is_empty() {
                    self.members_csv.push_str(", ");
                }
                self.members_csv.push_str(t);
            }
            PasteField::SignPolicy => self.sign_policy = t.to_owned(),
            PasteField::SignRequest => self.sign_request = t.to_owned(),
            PasteField::CombinePolicy => self.combine_policy = t.to_owned(),
            PasteField::CombineRequest => self.combine_request = t.to_owned(),
            PasteField::CombineShares => {
                if !self.combine_shares.trim().is_empty() {
                    self.combine_shares.push_str(", ");
                }
                self.combine_shares.push_str(t);
            }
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
    let mv = &snap.multisig;
    let mut review = None;

    let _ = Card::new()
        .title("Your signing public key")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
            widgets::note(
                ui,
                pal,
                "Share this 66-hex public key with co-signers to include your wallet in a shared account.",
            );
            if !mv.my_signing_key_hex.is_empty() {
                pal.well().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(
                            RichText::new(&mv.my_signing_key_hex)
                                .size(CAPTION)
                                .monospace()
                                .color(pal.text),
                        )
                        .wrap(),
                    );
                });
                let key_hex = mv.my_signing_key_hex.clone();
                ui.horizontal_wrapped(|ui| {
                    if widgets::pill_icon(ui, pal, Icon::Copy, "Copy my key").clicked() {
                        ui.ctx().copy_text(key_hex.clone());
                    }
                    if widgets::pill_icon(ui, pal, Icon::Add, "Add to list").clicked()
                        && !st.members_csv.contains(&key_hex)
                    {
                        if !st.members_csv.trim().is_empty() {
                            st.members_csv.push_str(", ");
                        }
                        st.members_csv.push_str(&key_hex);
                    }
                });
            }
        });

    widgets::segmented(
        ui,
        pal,
        &mut st.mode,
        &[
            (Mode::Create, "Create"),
            (Mode::Sign, "Sign share"),
            (Mode::Combine, "Combine"),
        ],
    );

    match st.mode {
        Mode::Create => {
            let _ = Card::new()
                .title("Create m-of-n shared account")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    widgets::label(ui, pal, "Approvals needed (m)");
                    ui.horizontal_wrapped(|ui| {
                        for m in 1u8..=5 {
                            if widgets::chip(ui, pal, &format!("{m}"), st.threshold == m).clicked()
                            {
                                st.threshold = m;
                            }
                        }
                    });
                    widgets::label(ui, pal, "Member public keys (comma-separated 66-hex)");
                    pal.well().show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut st.members_csv)
                                .frame(false)
                                .font(xcr_ui::mono(13.0))
                                .desired_rows(3)
                                .desired_width(f32::INFINITY)
                                .hint_text(
                                    "Paste each member's 66-hex signing key, separated by commas",
                                ),
                        );
                    });
                    ui.horizontal(|ui| {
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Paste key").clicked() {
                            st.paste = Some(PasteField::MembersCsv);
                        }
                        if !st.members_csv.is_empty() && widgets::pill(ui, pal, "Clear").clicked() {
                            st.members_csv.clear();
                        }
                    });
                    let can = !st.members_csv.trim().is_empty() && !busy;
                    if widgets::primary(ui, pal, "Create shared account policy", can).clicked() {
                        ctrl.send(Command::Multisig(MultisigCommand::CreatePolicy {
                            threshold: st.threshold,
                            members_csv: st.members_csv.clone(),
                        }));
                    }
                    if let Some((policy_uri, watch_hex, short_addr)) = &mv.created_policy {
                        widgets::ok_line(ui, pal, &format!("Shared account: {short_addr}"));
                        ui.horizontal_wrapped(|ui| {
                            let p = policy_uri.clone();
                            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy policy").clicked() {
                                ui.ctx().copy_text(p);
                            }
                            let w = watch_hex.clone();
                            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy watch key").clicked() {
                                ui.ctx().copy_text(w);
                            }
                        });
                    }
                });
        }
        Mode::Sign => {
            let _ = Card::new()
                .title("Sign as a co-signer")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    let (_, p1) = widgets::field_with_action(
                        ui,
                        pal,
                        "Shared policy (xcrmsig1_…)",
                        &mut st.sign_policy,
                        "xcrmsig1_…",
                        Some("Paste"),
                    );
                    if p1 {
                        st.paste = Some(PasteField::SignPolicy);
                    }
                    let (_, p2) = widgets::field_with_action(
                        ui,
                        pal,
                        "Transfer request (xcrunsigned2_…)",
                        &mut st.sign_request,
                        "xcrunsigned2_…",
                        Some("Paste"),
                    );
                    if p2 {
                        st.paste = Some(PasteField::SignRequest);
                    }
                    let can = !st.sign_policy.trim().is_empty()
                        && !st.sign_request.trim().is_empty()
                        && !busy;
                    if widgets::primary(ui, pal, "Review & sign share", can).clicked() {
                        review = Some(
                            Review::new(
                                "Sign shared account share",
                                "Sign share",
                                Command::Multisig(MultisigCommand::SignShare {
                                    policy_uri: st.sign_policy.trim().to_owned(),
                                    request_text: st.sign_request.trim().to_owned(),
                                }),
                            )
                            .summary(
                                "Verify the transfer request against the shared policy and sign your co-signer share.",
                            ),
                        );
                    }
                    if let Some(share_uri) = &mv.signed_share_uri {
                        widgets::ok_line(ui, pal, "Signature share ready to send.");
                        let s = share_uri.clone();
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Copy share").clicked() {
                            ui.ctx().copy_text(s);
                        }
                    }
                });
        }
        Mode::Combine => {
            let _ = Card::new()
                .title("Combine co-signer shares")
                .show(ui, &theme, |ui| {
                    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                    let (_, p1) = widgets::field_with_action(
                        ui,
                        pal,
                        "Shared policy (xcrmsig1_…)",
                        &mut st.combine_policy,
                        "xcrmsig1_…",
                        Some("Paste"),
                    );
                    if p1 {
                        st.paste = Some(PasteField::CombinePolicy);
                    }
                    let (_, p2) = widgets::field_with_action(
                        ui,
                        pal,
                        "Transfer request (xcrunsigned2_…)",
                        &mut st.combine_request,
                        "xcrunsigned2_…",
                        Some("Paste"),
                    );
                    if p2 {
                        st.paste = Some(PasteField::CombineRequest);
                    }
                    widgets::label(ui, pal, "Member shares (xcrmsigshare1_…, comma-separated)");
                    pal.well().show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut st.combine_shares)
                                .frame(false)
                                .font(xcr_ui::mono(13.0))
                                .desired_rows(3)
                                .desired_width(f32::INFINITY)
                                .hint_text("Paste at least m member shares"),
                        );
                    });
                    ui.horizontal(|ui| {
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Paste share").clicked() {
                            st.paste = Some(PasteField::CombineShares);
                        }
                        if !st.combine_shares.is_empty() && widgets::pill(ui, pal, "Clear").clicked()
                        {
                            st.combine_shares.clear();
                        }
                    });
                    let can = !st.combine_policy.trim().is_empty()
                        && !st.combine_request.trim().is_empty()
                        && !st.combine_shares.trim().is_empty()
                        && !busy;
                    if Button::primary("Combine shares")
                        .blocked((!can).then_some("Fill policy, request, and shares"))
                        .full_width()
                        .show(ui, &theme)
                        .clicked()
                    {
                        ctrl.send(Command::Multisig(MultisigCommand::CombineShares {
                            policy_uri: st.combine_policy.trim().to_owned(),
                            shares_csv: st.combine_shares.trim().to_owned(),
                            request_text: st.combine_request.trim().to_owned(),
                        }));
                    }
                    if let Some(reply) = &mv.combined_reply_uri {
                        widgets::ok_line(
                            ui,
                            pal,
                            "Combined signed reply ready. Broadcast from Watch-only & offline signing.",
                        );
                        let r = reply.clone();
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Copy signed reply").clicked() {
                            ui.ctx().copy_text(r);
                        }
                    }
                });
        }
    }
    review
}
