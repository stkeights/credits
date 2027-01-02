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

//! The screens under You: Security (the checkup, the safeguards, biometric unlock, lock,
//! recovery phrase),
//! Settings (appearance, hide balances, network), Advanced (prove ownership, tax records, the
//! public address) and Open-source licences.

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_ui::{Avatar, Banner, Button, Card, Icon, ListRow, StatusChip, TextField, TextRole, Tone};

use super::backup::word_grid;
use super::theme::Palette;
use super::widgets::{self, Leading};
use super::{Go, Route};
use crate::core::{AUTO_LOCK_AFTER_SECS, Appearance, Command, Controller, Network, Snapshot};

#[derive(Default)]
pub struct State {
    show_words: bool,
    words: Option<String>,
    confirm_mainnet: bool,
    /// A node address being typed to add to the list ("Add a node").
    node_text: String,
    /// Turning biometric unlock on: asking for the passcode first.
    enabling_biometric: bool,
    passcode: String,
    /// "Prove you own this wallet" is open.
    show_proof: bool,
    challenge: String,
    proof: Option<Result<String, String>>,
    proof_copied_at: Option<Instant>,
    /// The challenge's Paste button was tapped; the shell delivers the clipboard next frame.
    pub(super) paste_requested: bool,
    /// Which licence text is showing, if any.
    open_licence: Option<LicenceRow>,
}

/// A row in "Open-source licences" whose text can be shown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LicenceRow {
    /// Credits Mobile's own licence.
    App,
    /// A third-party crate, by its index in [`crate::licences::Notices::components`].
    Component(usize),
}

impl State {
    pub(super) fn scrub_secrets(&mut self) {
        if let Some(mut w) = self.words.take() {
            super::backup::scrub_string(&mut w);
        }
        super::backup::scrub_string(&mut self.passcode);
        self.show_words = false;
        self.enabling_biometric = false;
    }

    pub(super) fn open_licences(&mut self) {
        self.open_licence = None;
    }

    pub(super) fn open_proof(&mut self, challenge: &str) {
        self.show_proof = true;
        self.deliver_challenge(challenge);
    }

    pub(super) fn deliver_challenge(&mut self, text: &str) {
        self.challenge = text.trim().to_owned();
        self.proof = None;
    }
}

// ---------------------------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------------------------

pub fn security(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    // What's in place first, then every safeguard grouped by what it's for, then advanced
    // signing keys, then lock and the phrase: the order of what most people come here to check.
    super::checkup::card(ui, pal, snap, nav);
    super::safety::hub(ui, pal, nav);

    let _ = Card::new()
        .title("Account keys & signing")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let key_sub = if snap.key_upgrade.active_scheme.is_empty() {
                "Post-quantum signing suite, key rotation & FORS escape key"
            } else {
                snap.key_upgrade.active_scheme.as_str()
            };
            for (route, icon, title, sub) in [
                (Route::KeyUpgrade, Icon::Key, "Account keys", key_sub),
                (
                    Route::Multisig,
                    Icon::Family,
                    "Shared accounts",
                    "Require m-of-n co-signers to approve a payment",
                ),
                (
                    Route::ColdSign,
                    Icon::Offline,
                    "Watch-only & offline signing",
                    "Export a watch code or sign transfers on an offline phone",
                ),
            ] {
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(icon, Tone::Info),
                    title,
                    sub,
                    "›",
                    None,
                )
                .clicked()
                {
                    *nav = Some(Go::Push(route));
                }
            }
        });

    let _ = Card::new().title("Unlock and lock").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        if let Some(b) = snap.biometric {
            let mut on = snap.biometric_unlock || st.enabling_biometric;
            if widgets::switch_row(
                ui,
                pal,
                &format!("Unlock with {}", b.label()),
                "Instead of typing your passcode",
                &mut on,
            ) {
                if on {
                    st.enabling_biometric = true;
                } else {
                    st.enabling_biometric = false;
                    st.passcode.clear();
                    ctrl.send(Command::DisableBiometric);
                }
            }
            if st.enabling_biometric && !snap.biometric_unlock {
                ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
                let r = TextField::new("Enter your passcode to turn it on", &mut st.passcode)
                    .password()
                    .show(ui, &theme);
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let can = !st.passcode.is_empty() && snap.busy.is_none();
                let label = if st.passcode.is_empty() {
                    "Enter your passcode"
                } else {
                    "Turn on"
                };
                if widgets::primary(ui, pal, label, can).clicked() || (enter && can) {
                    ctrl.send(Command::EnableBiometric {
                        passcode: std::mem::take(&mut st.passcode),
                    });
                }
                ui.spacing_mut().item_spacing.y = 0.0;
            } else if snap.biometric_unlock {
                st.enabling_biometric = false;
            }
        }
        let sub = format!(
            "Also locks after {} minutes in the background",
            AUTO_LOCK_AFTER_SECS / 60
        );
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon(Icon::Lock, Tone::Info),
            "Lock now",
            &sub,
            "",
            None,
        )
        .clicked()
        {
            st.show_words = false;
            st.words = None;
            ctrl.send(Command::Lock);
        }
    });

    let _ = Card::new().title("Recovery phrase").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            "The 24 words that restore this wallet on any phone or computer.",
        );
        let label = if st.show_words {
            "Hide recovery phrase"
        } else {
            "Show recovery phrase"
        };
        let icon = if st.show_words {
            Icon::Hide
        } else {
            Icon::Phrase
        };
        if Button::secondary(label)
            .icon(icon)
            .full_width()
            .show(ui, &theme)
            .clicked()
        {
            st.show_words = !st.show_words;
            st.words = None;
        }
        if st.show_words {
            if st.words.is_none() {
                st.words = ctrl.recovery_words();
            }
            let _ = Banner::danger("Anyone with these words can take your money.")
                .message("Make sure nobody can see your screen.")
                .show(ui, &theme);
            if let Some(w) = &st.words {
                word_grid(ui, pal, w);
            }
        }
        // The plate sits next to the words it stands for: one more way to keep the same
        // secret, not a separate feature to find (recognition over recall).
        let r = ListRow::new("Metal plate backup")
            .avatar(Avatar::Icon(Icon::Phrase, Tone::Info))
            .subtitle("The same secret as numbers to stamp on metal. Survives fire and water.")
            .chevron()
            .show(ui, &theme);
        if r.clicked() {
            *nav = Some(Go::Push(Route::Plate));
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().title("Appearance").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
        let mut a = snap.appearance;
        if widgets::segmented(
            ui,
            pal,
            &mut a,
            &[
                (Appearance::System, "Automatic"),
                (Appearance::Light, "Light"),
                (Appearance::Dark, "Dark"),
            ],
        ) {
            ctrl.send(Command::SetAppearance(a));
        }
        widgets::note(
            ui,
            pal,
            "Text size and reduced motion follow your phone's accessibility settings.",
        );
        let mut hide = snap.hide_figures;
        if widgets::switch_row(
            ui,
            pal,
            "Hide balances",
            "Show •••• instead of amounts",
            &mut hide,
        ) {
            ctrl.send(Command::SetHideFigures(hide));
        }
    });

    let _ = Card::new().title("Network").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        let mut net = snap.network;
        if widgets::segmented(
            ui,
            pal,
            &mut net,
            &[
                (Network::Testnet, "Practice"),
                (Network::Mainnet, "Mainnet"),
            ],
        ) {
            if net == Network::Mainnet {
                st.confirm_mainnet = true;
            } else {
                ctrl.send(Command::SetNetwork(net));
            }
        }
        if st.confirm_mainnet {
            let _ = Banner::warning("Mainnet uses real XCR.")
                .message("Payments there can't be undone.")
                .show(ui, &theme);
            if widgets::primary(ui, pal, "Switch to Mainnet", true).clicked() {
                ctrl.send(Command::SetNetwork(Network::Mainnet));
                st.confirm_mainnet = false;
            }
            if widgets::tertiary(ui, pal, "Stay on Practice").clicked() {
                st.confirm_mainnet = false;
            }
        }
        widgets::note(ui, pal, "The practice network uses free test coins.");
    });

    let _ = Card::new().title("Nodes").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            "This app keeps its own list of nodes. It meets them through the few built into the \
             app, nodes on the same Wi-Fi and nodes you add, and checks what one tells it against \
             another. Add a friend's node, or your own, to depend on nobody else's.",
        );
        let (_, add) = widgets::field_with_action(
            ui,
            pal,
            "Add a node",
            &mut st.node_text,
            "203.0.113.7 or 203.0.113.7:9501",
            Some("Add"),
        );
        if add && !st.node_text.trim().is_empty() {
            ctrl.send(Command::AddNode {
                address: std::mem::take(&mut st.node_text),
            });
        }
        super::home_node::entry(ui, pal, snap, nav);
    });

    let _ = Card::new().title("About").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let version = format!("Credits Mobile {}", xcr_primitives::FULL_VERSION);
        let _ = ListRow::new(&version)
            .avatar(Avatar::Icon(Icon::Phone, Tone::Neutral))
            .subtitle("A wallet. Mining and running a node stay in Credits Desktop.")
            .static_row()
            .show(ui, &theme);
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon(Icon::Report, Tone::Info),
            "Open-source licences",
            "The code inside this app and its terms",
            "›",
            None,
        )
        .clicked()
        {
            st.open_licences();
            *nav = Some(Go::Push(Route::Licences));
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Advanced
// ---------------------------------------------------------------------------------------------

pub fn advanced(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new()
        .title("Prove you own this wallet")
        .show(ui, &theme, |ui| ownership_proof(ui, pal, ctrl, st));
    let _ = Card::new().title("Tax records").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        tax_report_row(ui, pal, nav);
    });
    let _ = Card::new()
        .title("Your public address")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::address_groups(ui, pal, &snap.full_address_hex);
            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy address").clicked() {
                ui.ctx().copy_text(snap.full_address_hex.clone());
            }
            widgets::note(
                ui,
                pal,
                "Payments to it are public. For private payments, share your private address from Receive.",
            );
        });
}

/// "Prove you own this wallet": signs an exchange's challenge so it can check this
/// self-hosted wallet before sending to it (`docs/FINANCIAL_REGULATION.md` 2.2).
fn ownership_proof(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State) {
    let theme = widgets::th(ui, pal);
    ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
    widgets::note(
        ui,
        pal,
        "For an exchange that asks before sending to you. Paste the challenge text it gives you. The proof shows you control your address and reveals nothing else: no balance, no history.",
    );
    let error = match &st.proof {
        Some(Err(msg)) => Some(msg.clone()),
        _ => None,
    };
    let r = TextField::new("Challenge from the exchange", &mut st.challenge)
        .hint("e.g. ExampleX withdrawal 4f1c")
        .error(error.as_deref())
        .show(ui, &theme);
    if r.changed() {
        st.proof = None;
    }
    if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
        st.paste_requested = true;
    }
    match &st.proof {
        Some(Ok(proof)) => {
            widgets::ok_line(
                ui,
                pal,
                "Proof ready. Copy it and paste it where the exchange asks.",
            );
            let copied = st
                .proof_copied_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
            if widgets::primary(ui, pal, if copied { "Copied" } else { "Copy proof" }, true)
                .clicked()
            {
                ui.ctx().copy_text(proof.clone());
                st.proof_copied_at = Some(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_secs(2));
            }
        }
        _ => {
            let can = !st.challenge.trim().is_empty();
            let label = if can {
                "Create proof"
            } else {
                "Paste the exchange's challenge"
            };
            if widgets::primary(ui, pal, label, can).clicked() {
                st.proof = Some(match ctrl.prove_ownership(&st.challenge) {
                    Some(Ok(p)) => Ok(p),
                    Some(Err(e)) => Err(e.to_string()),
                    None => Err("Unlock your wallet first.".into()),
                });
            }
        }
    }
}

/// The way into the tax report (`ui/tax`), from Advanced and from Activity.
pub fn tax_report_row(ui: &mut Ui, pal: &Palette, nav: &mut Option<Go>) {
    if widgets::list_row(
        ui,
        pal,
        Leading::Icon(Icon::Report, Tone::Info),
        "Tax report",
        "A year's payments with prices, gains and losses, built on this phone",
        "›",
        None,
    )
    .clicked()
    {
        *nav = Some(Go::Push(Route::TaxReport));
    }
}

// ---------------------------------------------------------------------------------------------
// Open-source licences
// ---------------------------------------------------------------------------------------------

/// Licence texts are wrapped for print at about 80 columns. Joins each paragraph's lines so
/// they wrap to the phone's width instead.
fn reflow(text: &str) -> String {
    text.split("\n\n")
        .map(|para| {
            para.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// A row with a title and the licence it's under that opens or closes the text below it.
fn licence_row(ui: &mut Ui, pal: &Palette, title: &str, sub: &str, open: bool) -> bool {
    let theme = widgets::th(ui, pal);
    let mut row = ListRow::new(title).subtitle(sub);
    row = if open {
        row.chip(StatusChip::new(Tone::Info, Icon::Expand, "Open"))
    } else {
        row.chevron()
    };
    row.show(ui, &theme).clicked()
}

fn licence_text(ui: &mut Ui, pal: &Palette, text: &str) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add(egui::Label::new(TextRole::Caption.text(reflow(text)).color(pal.text)).wrap());
    });
}

/// "Open-source licences": the app's own licence, then every library compiled into it.
pub fn licences(ui: &mut Ui, pal: &Palette, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let notices = crate::licences::bundled();
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
        widgets::note(
            ui,
            pal,
            "Credits Mobile is free and open-source software, licensed under GNU AGPL v3.0 with Section 7 Additional Permission:",
        );
        let src_url = crate::licences::source_url();
        ui.hyperlink_to(TextRole::Subhead.text(src_url), src_url);
    });
    let toggle = |st: &mut State, row: LicenceRow| {
        st.open_licence = if st.open_licence == Some(row) {
            None
        } else {
            Some(row)
        };
    };
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let open = st.open_licence == Some(LicenceRow::App);
        if licence_row(ui, pal, "Credits Mobile", "AGPL-3.0-only + §7", open) {
            toggle(st, LicenceRow::App);
        }
        if open {
            licence_text(ui, pal, crate::licences::APP_STORE_LICENCE);
        }
    });
    widgets::note(
        ui,
        pal,
        &format!(
            "It's built with {} open-source libraries. Where a library offers a choice of licences, the one this app uses is shown.",
            notices.components.len()
        ),
    );
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for (i, c) in notices.components.iter().enumerate() {
            let sub = if c.licence == c.used_under {
                c.licence.clone()
            } else {
                format!("{}, used under {}", c.licence, c.used_under)
            };
            let row = LicenceRow::Component(i);
            let open = st.open_licence == Some(row);
            let title = format!("{} {}", c.name, c.version);
            if ui
                .push_id(("licence", i), |ui| {
                    licence_row(ui, pal, &title, &sub, open)
                })
                .inner
            {
                toggle(st, row);
            }
            if open {
                for &t in &c.texts {
                    licence_text(ui, pal, &notices.texts[t]);
                    ui.add_space(6.0);
                }
            }
        }
    });
}
