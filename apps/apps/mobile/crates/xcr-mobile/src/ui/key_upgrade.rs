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

//! Post-quantum account key status, FORS escape key registration, and suite-agile key rotation
//! (`ML-DSA-65` / `ML-DSA-87` / `SLH-DSA-256s`), reachable under `You › Security › Account keys`.

use egui::Ui;
use xcr_primitives::MIN_BASE_FEE_BITS;
use xcr_ui::{Banner, Button, Card, Icon, StatusChip, Tone};

use super::Review;
use super::theme::Palette;
use super::widgets;
use crate::core::controller::key_upgrade::{KeyUpgradeCommand, KeyUpgradeScheme};
use crate::core::{Command, Controller, Snapshot, format_xcr_bits};

#[derive(Default)]
pub struct State {
    shake256_escape: bool,
    escape_signed_only: bool,
    target_scheme: KeyUpgradeScheme,
    new_recovery_words: String,
    pub(super) paste_requested: bool,
}

impl State {
    pub(super) fn scrub_secrets(&mut self) {
        super::backup::scrub_string(&mut self.new_recovery_words);
    }

    pub(super) fn deliver_paste(&mut self, text: &str) {
        super::backup::scrub_string(&mut self.new_recovery_words);
        self.new_recovery_words = text.trim().to_owned();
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
    let kv = &snap.key_upgrade;
    let mut review = None;

    let _ = Card::new()
        .title("Current signing key")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
            let scheme = if kv.active_scheme.is_empty() {
                "Hybrid (ML-DSA-65)"
            } else {
                kv.active_scheme.as_str()
            };
            widgets::kv(ui, pal, "Account", snap.short_address.as_str());
            widgets::kv(ui, pal, "Signing suite", scheme);
            widgets::kv(ui, pal, "Key generation", format!("{}", kv.generation));
            let escape_status = if kv.has_escape_key {
                match kv.escape_uses_remaining {
                    Some(rem) => format!("Registered ({rem} uses left)"),
                    None => String::from("Registered"),
                }
            } else if kv.synced {
                String::from("Not registered")
            } else {
                String::from("Tap Refresh to check")
            };
            widgets::kv(ui, pal, "FORS escape key", escape_status);
            if kv.escape_signed_only {
                let _ = StatusChip::new(Tone::Info, Icon::Lock, "Escape-only rotations")
                    .show(ui, &theme);
            }
            ui.add_space(xcr_ui::space::XS);
            if Button::secondary("Refresh key status")
                .icon(Icon::Refresh)
                .compact()
                .blocked(busy.then_some("Please wait…"))
                .show(ui, &theme)
                .clicked()
            {
                ctrl.send(Command::KeyUpgrade(KeyUpgradeCommand::Refresh));
            }
        });

    let _ = Card::new()
        .title("FORS escape key")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "A pure hash-based backup authority for rotating your account key even if lattice cryptography is ever weakened. Register it before your first key rotation.",
            );
            if kv.has_escape_key {
                widgets::ok_line(ui, pal, "FORS escape key is active for this account.");
                if let Some(root) = &kv.escape_root_short {
                    widgets::kv(ui, pal, "Escape root", format!("{root}…"));
                }
            } else {
                widgets::switch_row(
                    ui,
                    pal,
                    "Use SHAKE256 century suite",
                    "Pure SHAKE256 hash-based FORS escape key",
                    &mut st.shake256_escape,
                );
                widgets::switch_row(
                    ui,
                    pal,
                    "Require escape key for all future rotations",
                    "Locks normal keys out of rotating the account",
                    &mut st.escape_signed_only,
                );
                let can = !busy;
                if Button::secondary("Register FORS escape key")
                    .icon(Icon::Key)
                    .blocked((!can).then_some("Please wait…"))
                    .full_width()
                    .show(ui, &theme)
                    .clicked()
                {
                    let suite_lbl = if st.shake256_escape {
                        "FORS-SHAKE256"
                    } else {
                        "FORS-SHA256"
                    };
                    let fee_str = format_xcr_bits(MIN_BASE_FEE_BITS.saturating_mul(24), false);
                    review = Some(
                        Review::new(
                            "Register FORS escape key",
                            "Register escape key",
                            Command::KeyUpgrade(KeyUpgradeCommand::RegisterEscapeKey {
                                shake256: st.shake256_escape,
                                escape_signed_only: st.escape_signed_only,
                            }),
                        )
                        .summary(format!(
                            "Register your {suite_lbl} escape key on this account with durable counter protection."
                        ))
                        .line("Suite", suite_lbl)
                        .line(
                            "Rotation policy",
                            if st.escape_signed_only {
                                "Escape key required"
                            } else {
                                "Current key or escape key"
                            },
                        )
                        .line("Network fee", fee_str),
                    );
                }
            }
        });

    let _ = Card::new()
        .title("Rotate or upgrade account key")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let _ = Banner::warning("Keep the new 24-word phrase safe")
                .message(
                    "Your address, balance, handles, and vault stay the same. After rotation, \
                     only the new 24-word phrase can sign for this account.",
                )
                .show(ui, &theme);
            widgets::label(ui, pal, "Target post-quantum signing suite");
            ui.horizontal_wrapped(|ui| {
                for scheme in KeyUpgradeScheme::ALL {
                    if widgets::chip(ui, pal, scheme.label(), st.target_scheme == scheme).clicked()
                    {
                        st.target_scheme = scheme;
                    }
                }
            });
            widgets::note(ui, pal, st.target_scheme.detail());

            widgets::label(ui, pal, "New 24-word recovery phrase");
            pal.well().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut st.new_recovery_words)
                        .frame(false)
                        .font(xcr_ui::mono(14.5))
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste or type the 24 words for the new key"),
                );
            });
            ui.horizontal(|ui| {
                if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
                    st.paste_requested = true;
                }
                if !st.new_recovery_words.is_empty() && widgets::pill(ui, pal, "Clear").clicked() {
                    super::backup::scrub_string(&mut st.new_recovery_words);
                }
            });

            let word_count = st.new_recovery_words.split_whitespace().count();
            let (label, can) = if word_count != 24 {
                ("Enter all 24 words for the new key", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Review key rotation", true)
            };
            if widgets::primary(ui, pal, label, can).clicked() {
                let words = std::mem::take(&mut st.new_recovery_words);
                let target = st.target_scheme;
                review = Some(
                    Review::new(
                        "Rotate account key",
                        "Rotate key",
                        Command::KeyUpgrade(KeyUpgradeCommand::RotateKey {
                            new_recovery_words: words,
                            scheme: target,
                        }),
                    )
                    .summary(format!(
                        "Switch {} to {} while keeping your address and balance.",
                        snap.short_address,
                        target.label()
                    ))
                    .warn(
                        "Once accepted, your old recovery phrase can no longer spend from this \
                         account. Make sure the new 24 words are written down.",
                    )
                    .line("Account", snap.short_address.clone())
                    .line("New signing suite", target.label()),
                );
            }
        });
    review
}
