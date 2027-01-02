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

//! Multisig accounts (`m`-of-`n`) UI card (`Security > Keys & cold sign`): create shared
//! `xcrmsig1_` policies, sign member `xcrmsigshare1_` shares (through `Review`), and combine
//! member shares into a finished `xcrsigned2_` transfer reply.

use eframe::egui;
use xcr_ui::{Banner, Button, Icon, TextField, TextRole, space};

use crate::backend::UserCommand;
use crate::backend::multisig::MultisigCommand;
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;

pub const TITLE: &str = "Multisig accounts";

pub struct MultisigUi {
    mode: usize, // 0 = Create, 1 = Sign share, 2 = Combine
    threshold: u8,
    members_csv: String,
    sign_policy_uri: String,
    sign_request_text: String,
    combine_policy_uri: String,
    combine_unsigned_uri: String,
    combine_shares_csv: String,
    requested_key: bool,
}

impl Default for MultisigUi {
    fn default() -> Self {
        Self {
            mode: 0,
            threshold: 2,
            members_csv: String::new(),
            sign_policy_uri: String::new(),
            sign_request_text: String::new(),
            combine_policy_uri: String::new(),
            combine_unsigned_uri: String::new(),
            combine_shares_csv: String::new(),
            requested_key: false,
        }
    }
}

pub fn render(ui: &mut egui::Ui, cx: &mut Cx, st: &mut MultisigUi) {
    let th = cx.th;
    let ms = &cx.snap.multisig;

    if ms.my_pubkey_hex66.is_empty() && !st.requested_key {
        st.requested_key = true;
        cx.send(UserCommand::Multisig(MultisigCommand::LoadMyKey));
    }

    kit::card(ui, &th, TITLE, |ui| {
        kit::para(
            ui,
            &th,
            "Share custody of an account across multiple people or devices so spending requires \
             at least m-of-n signatures.",
        );
        if !ms.my_pubkey_hex66.is_empty() {
            ui.add_space(space::XS);
            kit::copy_field(
                ui,
                &th,
                "Your member public key (66 hex)",
                &ms.my_pubkey_hex66,
                true,
            );
        }
        if let Some(err) = &ms.last_error {
            ui.add_space(space::XS);
            let _ = Banner::warning(err).show(ui, &th);
        }
        ui.add_space(space::SM);
        kit::segments(
            ui,
            &th,
            &mut st.mode,
            &["Create policy", "Sign share", "Combine shares"],
        );
        ui.add_space(space::SM);

        match st.mode {
            0 => {
                ui.horizontal(|ui| {
                    ui.label(
                        TextRole::Subhead
                            .text("Required signatures (m)")
                            .color(th.pal.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        kit::stepper(
                            ui,
                            &th,
                            &mut st.threshold,
                            (1, xcr_crypto::MAX_MULTISIG_MEMBERS as u8),
                            "Fewer required signatures",
                            "More required signatures",
                        );
                    });
                });
                ui.add_space(space::XS);
                ui.label(
                    TextRole::Caption
                        .text("Member 66-hex public keys (one per line or comma-separated)")
                        .color(th.pal.text_muted),
                );
                ui.add(
                    kit::input_multiline(&mut st.members_csv)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste each member's 66-hex public key"),
                );
                ui.add_space(space::XS);
                let blocked = st
                    .members_csv
                    .trim()
                    .is_empty()
                    .then_some("Paste member public keys");
                if Button::secondary("Create multisig policy")
                    .icon(Icon::Together)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                {
                    cx.send(UserCommand::Multisig(MultisigCommand::CreatePolicy {
                        threshold: st.threshold,
                        members_csv: st.members_csv.clone(),
                    }));
                }
                if let Some(policy) = &ms.created_policy_uri {
                    ui.add_space(space::SM);
                    kit::copy_field(ui, &th, "Multisig policy (xcrmsig1_)", policy, true);
                }
                if let Some(acct_hex) = &ms.created_account_hex66 {
                    ui.add_space(space::XS);
                    kit::copy_field(ui, &th, "Watch-only account key (66 hex)", acct_hex, true);
                }
                if let Some(addr) = &ms.created_address {
                    ui.add_space(space::XS);
                    kit::copy_field(ui, &th, "Shared account address", addr, true);
                }
            }
            1 => {
                TextField::new("Multisig policy", &mut st.sign_policy_uri)
                    .hint("xcrmsig1_…")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::XS);
                ui.label(
                    TextRole::Caption
                        .text("Unsigned transfer request (xcrunsigned2_ or QR parts)")
                        .color(th.pal.text_muted),
                );
                ui.add(
                    kit::input_multiline(&mut st.sign_request_text)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste xcrunsigned2_…"),
                );
                ui.add_space(space::XS);
                let blocked = if st.sign_policy_uri.trim().is_empty() {
                    Some("Paste the xcrmsig1_ policy")
                } else if st.sign_request_text.trim().is_empty() {
                    Some("Paste the unsigned request")
                } else {
                    None
                };
                if Button::secondary("Review and sign share")
                    .icon(Icon::Key)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're signing a multisig share",
                            "Sign multisig share",
                            UserCommand::Multisig(MultisigCommand::SignShare {
                                policy_uri: st.sign_policy_uri.trim().to_owned(),
                                request_text: st.sign_request_text.trim().to_owned(),
                            }),
                        )
                        .summary(
                            "Sign your member approval share for this shared multisig transfer.",
                        )
                        .warn("Only sign requests you verified with the other co-signers."),
                    );
                }
                if let Some(share) = &ms.signed_share_uri {
                    ui.add_space(space::SM);
                    for line in &ms.signed_review_lines {
                        kit::note(ui, &th, line);
                    }
                    kit::copy_field(
                        ui,
                        &th,
                        "Your signature share (xcrmsigshare1_)",
                        share,
                        true,
                    );
                }
            }
            _ => {
                TextField::new("Multisig policy", &mut st.combine_policy_uri)
                    .hint("xcrmsig1_…")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::XS);
                TextField::new("Unsigned request", &mut st.combine_unsigned_uri)
                    .hint("xcrunsigned2_…")
                    .mono()
                    .show(ui, &th);
                ui.add_space(space::XS);
                ui.label(
                    TextRole::Caption
                        .text("Member signature shares (xcrmsigshare1_, one per line or comma-separated)")
                        .color(th.pal.text_muted),
                );
                ui.add(
                    kit::input_multiline(&mut st.combine_shares_csv)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste at least m member xcrmsigshare1_ shares"),
                );
                ui.add_space(space::XS);
                let blocked = if st.combine_policy_uri.trim().is_empty() {
                    Some("Paste the xcrmsig1_ policy")
                } else if st.combine_unsigned_uri.trim().is_empty() {
                    Some("Paste the unsigned request")
                } else if st.combine_shares_csv.trim().is_empty() {
                    Some("Paste member shares")
                } else {
                    None
                };
                if Button::secondary("Combine shares")
                    .icon(Icon::Check)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                {
                    cx.send(UserCommand::Multisig(MultisigCommand::CombineShares {
                        policy_uri: st.combine_policy_uri.trim().to_owned(),
                        shares_csv: st.combine_shares_csv.trim().to_owned(),
                        unsigned_uri: st.combine_unsigned_uri.trim().to_owned(),
                    }));
                }
                if let Some(signed) = &ms.combined_signed_uri {
                    ui.add_space(space::SM);
                    kit::copy_field(
                        ui,
                        &th,
                        "Combined signed reply (xcrsigned2_ — ready to broadcast)",
                        signed,
                        true,
                    );
                }
            }
        }
    });
}
