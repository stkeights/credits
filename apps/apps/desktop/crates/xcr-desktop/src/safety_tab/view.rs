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

//! The safeguards under Security and recovery: their input state, the layout of each part and
//! the live-veto banner.

use std::sync::mpsc::Sender;

use eframe::egui;
use xcr_primitives::Address;
use xcr_ui::{Banner, Button, Icon, space};

use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::kit;
use crate::state::{DEFAULT_LEGACY_GRACE_DAYS, DEFAULT_LEGACY_INACTIVITY_DAYS, LegacyDraftRow};
use crate::theme_qr::ThemePalette;

use super::command::SafetyCommand;
use super::duress_card::duress_card;
use super::estate_card::{EstateForm, estate_card};
use super::legacy_card::legacy_split_card;
use super::notebook_cards::{alerts_card, check_words_card, contacts_card, envelopes_card};
use super::shamir_card::shamir_backup_card;
use super::shield_card::{ShieldForm, shield_cards};
use super::sos_card::{SosForm, sos_card};

/// Input boxes on the Safeguards tab.
pub struct SafetyUi {
    pub(super) loaded_for: Option<(Address, ActiveNetworkMode)>,
    pub(super) contact_name: String,
    pub(super) contact_address: String,
    /// The address the check words are for, and which of my addresses I gave them.
    pub(super) check_their: String,
    pub(super) check_mine: usize,
    pub(super) check_typed: String,
    pub(super) env_name: String,
    pub(super) env_limit: String,
    pub(super) duress_password: String,
    pub(super) duress_pin: String,
    pub(super) duress_pin_again: String,
    pub(super) duress_words: String,
    pub(super) duress_off_password: String,
    // On-chain Safety Vault quick controls:
    // Multi-recipient Heartbeat Legacy Split builder:
    pub legacy_rows: Vec<LegacyDraftRow>,
    pub legacy_batch_spec: String,
    pub legacy_inactivity_days: String,
    pub legacy_grace_days: String,
    pub legacy_deeds_index: u8,
    // Shamir k-of-n Guardian Share backup:
    pub shamir_threshold: u8,
    pub shamir_total: u8,
    pub shamir_combine_input: String,
    // The scam shield and the co-pilot, estate cards and Silent SOS:
    pub daily_limit: crate::daily_limit_card::DailyLimitForm,
    pub(super) shield: ShieldForm,
    pub estate: EstateForm,
    pub sos: SosForm,
}

impl SafetyUi {
    /// Drops what was typed that must not outlive the session: passwords, PINs, cards.
    pub fn scrub_secrets(&mut self) {
        self.daily_limit.clear();
        self.sos.scrub();
        self.estate.scrub();
        self.shield.cancel_code.clear();
    }
}

impl Default for SafetyUi {
    fn default() -> Self {
        Self {
            loaded_for: None,
            contact_name: String::new(),
            contact_address: String::new(),
            check_their: String::new(),
            check_mine: 0,
            check_typed: String::new(),
            env_name: String::new(),
            env_limit: String::new(),
            duress_password: String::new(),
            duress_pin: String::new(),
            duress_pin_again: String::new(),
            duress_words: String::new(),
            duress_off_password: String::new(),
            legacy_rows: vec![LegacyDraftRow {
                recipient: String::new(),
                percent: String::from("100"),
                personal_note: String::new(),
            }],
            legacy_batch_spec: String::new(),
            legacy_inactivity_days: DEFAULT_LEGACY_INACTIVITY_DAYS.to_string(),
            legacy_grace_days: DEFAULT_LEGACY_GRACE_DAYS.to_string(),
            legacy_deeds_index: 0,
            shamir_threshold: 2,
            shamir_total: 3,
            shamir_combine_input: String::new(),
            daily_limit: crate::daily_limit_card::DailyLimitForm::default(),
            shield: ShieldForm::default(),
            estate: EstateForm::default(),
            sos: SosForm::default(),
        }
    }
}

/// Reads the vault and Legacy plan once for each wallet and network, whichever part of
/// Security and recovery is open: the checkup and Home both show what it finds.
pub fn keep_loaded(snap: &UiSnapshot, st: &mut SafetyUi, cmd_tx: &Sender<UserCommand>) {
    if !snap.initialized || snap.locked {
        return;
    }
    let scope = (snap.account_address, snap.active_mode);
    if st.loaded_for != Some(scope) {
        st.loaded_for = Some(scope);
        let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::RefreshVaultAndLegacy));
    }
}

/// What can't wait, above every part of Security and recovery: a Legacy claim someone started
/// on this wallet.
pub fn urgent(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    if snap.initialized && !snap.locked {
        live_veto_banner(ui, snap, pal, cmd_tx);
    }
}

/// Security and recovery, Everyday payments: the scam shield and its co-pilot, then alerts,
/// contacts with check words and budgets side by side.
pub fn render_payments(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let th = kit::theme(pal);
    crate::daily_limit_card::render(ui, snap, &th, &mut st.daily_limit, cmd_tx);
    shield_cards(ui, snap, &th, &mut st.shield, cmd_tx);
    kit::split(
        ui,
        st,
        |ui, st| {
            contacts_card(ui, snap, pal, st, cmd_tx);
            check_words_card(ui, snap, pal, st, cmd_tx);
        },
        |ui, st| {
            alerts_card(ui, snap, pal, cmd_tx);
            envelopes_card(ui, snap, pal, st, cmd_tx);
        },
    );
}

/// Security and recovery, Savings and heirs: the Legacy plan and estate cards (what happens to
/// the money later), then backup shares. The Safety Vault itself is on Grow.
pub fn render_savings(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let th = kit::theme(pal);
    kit::split(
        ui,
        st,
        |ui, st| {
            legacy_split_card(ui, snap, pal, st, cmd_tx);
            shamir_backup_card(ui, snap, pal, st, cmd_tx);
        },
        |ui, st| {
            estate_card(ui, snap, &th, &mut st.estate, cmd_tx);
        },
    );
}

/// Security and recovery, Family and emergencies: the duress PIN and Silent SOS, the owner's
/// side. Shown the same way in every session (`backend/sos.rs`).
pub fn render_emergencies(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let th = kit::theme(pal);
    kit::split(
        ui,
        st,
        |ui, st| duress_card(ui, snap, pal, st, cmd_tx),
        |ui, st| sos_card(ui, snap, &th, &mut st.sos, cmd_tx),
    );
}

/// The banner shown whenever someone started a claim on this wallet's Legacy plan and it hasn't
/// finished: the one thing here that cannot wait, with its two answers next to it. Cancel is
/// the destructive one, so it sits apart from "Check in" (DESIGN.md §1.7).
fn live_veto_banner(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    if snap.legacy.pending_claim_epoch().is_none() {
        return;
    }
    let th = kit::theme(pal);
    let _ = Banner::danger("Someone started a Legacy claim on your wallet")
        .icon(Icon::Alert)
        .message(
            "If you're here, cancel it: it stops at once and has no network fee. Checking in also shows the wallet is in use.",
        )
        .show(ui, &th);
    ui.add_space(space::XS);
    ui.horizontal_wrapped(|ui| {
        if Button::destructive("Cancel claim")
            .icon(Icon::Warning)
            .show(ui, &th)
            .clicked()
        {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CancelLegacyClaim));
        }
        ui.add_space(space::LG);
        if Button::secondary("Check in")
            .icon(Icon::Check)
            .show(ui, &th)
            .on_hover_text("Tells the network this wallet is in use, as any payment does.")
            .clicked()
        {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ProofOfLife));
        }
    });
    ui.add_space(space::SM);
}
