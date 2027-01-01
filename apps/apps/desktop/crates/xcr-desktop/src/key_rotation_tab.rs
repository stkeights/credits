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

//! Post-Quantum Keys UI card (`Security > Keys & cold sign`): displays active PQ signature
//! scheme, rotation generation, FORS escape key status, and `Review`-gated key rotation &
//! escape key registration actions.

use eframe::egui;
use xcr_ui::{Banner, Button, Icon, StatusChip, Tone, space};

use crate::backend::UserCommand;
use crate::backend::key_rotation::{KeyRotationCommand, RotationTarget, scheme_display_name};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;

pub const TITLE: &str = "Post-quantum keys";

#[derive(Default)]
pub struct KeyRotationUi {
    selected_target: usize, // 0 = HybridMlDsa87, 1 = SlhDsa256s
    escape_signed_only: bool,
    requested_initial: bool,
}

pub fn render(ui: &mut egui::Ui, cx: &mut Cx, st: &mut KeyRotationUi) {
    let th = cx.th;
    let snap = cx.snap;
    let kr = &snap.key_rotation;

    if !kr.loaded && !st.requested_initial {
        st.requested_initial = true;
        cx.send(UserCommand::KeyRotation(KeyRotationCommand::Refresh));
    }

    let current_scheme = if !kr.active_scheme.is_empty() {
        kr.active_scheme.clone()
    } else if let Some(pk) = snap.account_pubkey {
        scheme_display_name(pk.scheme).to_owned()
    } else {
        String::from("Hybrid ML-DSA-65 + Schnorr (default)")
    };

    let (_, refresh) = kit::card_with_action(ui, &th, TITLE, "Refresh", |ui| {
        kit::para(
            ui,
            &th,
            "Upgrade your account's post-quantum signing key without changing your address, \
             balance, or @handle. Register a hash-based FORS escape key for century-scale recovery.",
        );
        ui.add_space(space::SM);
        kit::kv(ui, &th, "Active signing key", &current_scheme);
        kit::kv(ui, &th, "Rotation generation", &kr.generation.to_string());
        ui.horizontal(|ui| {
            kit::kv(
                ui,
                &th,
                "FORS escape key",
                if kr.escape_registered {
                    "Registered"
                } else {
                    "Not registered"
                },
            );
        });
        if let Some(root) = &kr.escape_root_short {
            kit::kv(ui, &th, "Escape key root", root);
        }
        if let Some(rem) = kr.escape_uses_remaining {
            kit::kv(
                ui,
                &th,
                "Escape uses left",
                &format!("{rem} of {}", xcr_sdk::MAX_FORS_USES),
            );
        }
        if let Some(err) = &kr.last_error {
            ui.add_space(space::XS);
            let _ = Banner::warning(err).show(ui, &th);
        }

        kit::divider(ui, &th);
        kit::subheading(ui, &th, "Rotate account key");
        ui.add_space(space::XS);
        kit::segments(
            ui,
            &th,
            &mut st.selected_target,
            &["ML-DSA-87 (Level 5)", "SLH-DSA-256s (Hash)"],
        );
        let target = if st.selected_target == 1 {
            RotationTarget::SlhDsa256s
        } else {
            RotationTarget::HybridMlDsa87
        };
        ui.add_space(space::XS);
        kit::note(
            ui,
            &th,
            match target {
                RotationTarget::HybridMlDsa87 => {
                    "Upgrades to NIST Level-5 hybrid lattice signatures with compact size."
                }
                RotationTarget::SlhDsa256s => {
                    "Pure hash-based NIST Level-5 post-lattice signatures (no lattice assumption)."
                }
            },
        );
        ui.add_space(space::XS);
        if Button::secondary("Review key rotation")
            .icon(Icon::Key)
            .show(ui, &th)
            .clicked()
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're rotating your account key",
                    format!("Rotate to {}", target.label()),
                    UserCommand::KeyRotation(KeyRotationCommand::RotateTo { target }),
                )
                .summary(format!(
                    "Rotate your account signing key to {} while keeping the same address and balance.",
                    target.label()
                ))
                .line("Current scheme", current_scheme.clone())
                .line("New scheme", target.label())
                .warn(
                    "After rotation, only the new key scheme can spend from this account. \
                     Keep your 24-word recovery phrase safe.",
                ),
            );
        }

        kit::divider(ui, &th);
        kit::subheading(ui, &th, "FORS escape key");
        ui.add_space(space::XS);
        if kr.escape_registered {
            StatusChip::new(
                Tone::Success,
                Icon::Security,
                "FORS-SHAKE256 escape key active",
            )
            .show(ui, &th);
        } else {
            kit::toggle_row(
                ui,
                &th,
                &mut st.escape_signed_only,
                "Require escape key for future rotations",
                "Strict mode: only your FORS escape key can approve later key rotations.",
            );
            ui.add_space(space::XS);
            if Button::secondary("Review escape key registration")
                .icon(Icon::Security)
                .show(ui, &th)
                .clicked()
            {
                let strict = st.escape_signed_only;
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're registering a FORS escape key",
                        "Register FORS escape key",
                        UserCommand::KeyRotation(KeyRotationCommand::RegisterEscapeKey {
                            escape_signed_only: strict,
                        }),
                    )
                    .summary(
                        "Register a hash-based FORS-SHAKE256 escape key derived from this wallet's \
                         recovery seed.",
                    )
                    .line("Escape suite", "FORS-SHAKE256-32x8")
                    .line(
                        "Rotation policy",
                        if strict {
                            "Escape key required"
                        } else {
                            "Account key or escape key"
                        },
                    )
                    .warn(
                        "A FORS escape key has a strict lifetime signature budget; usage is \
                         persisted durably before signing.",
                    ),
                );
            }
        }
    });

    if refresh {
        cx.send(UserCommand::KeyRotation(KeyRotationCommand::Refresh));
    }
}
