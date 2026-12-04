// SPDX-License-Identifier: Apache-2.0

//! The Safeguards tab itself: its input state, the layout and the live-veto banner.

use std::sync::mpsc::Sender;

use eframe::egui;
use xcr_types::Address;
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
use super::vault_card::onchain_vault_card;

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
    pub(super) vault_amount: String,
    pub(super) vault_withdraw_dest: String,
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
    pub(super) shield: ShieldForm,
    pub estate: EstateForm,
    pub sos: SosForm,
}

impl SafetyUi {
    /// Drops what was typed that must not outlive the session: passwords, PINs, cards.
    pub fn scrub_secrets(&mut self) {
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
            vault_amount: String::new(),
            vault_withdraw_dest: String::new(),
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
            shield: ShieldForm::default(),
            estate: EstateForm::default(),
            sos: SosForm::default(),
        }
    }
}

/// Draws the tab.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let scope = (snap.pocket_address, snap.active_mode);
    if st.loaded_for != Some(scope) {
        st.loaded_for = Some(scope);
        let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::RefreshVaultAndLegacy));
    }

    live_veto_banner(ui, snap, pal, cmd_tx);
    alerts_card(ui, snap, pal, cmd_tx);
    contacts_card(ui, snap, pal, st, cmd_tx);
    check_words_card(ui, snap, pal, st, cmd_tx);
    envelopes_card(ui, snap, pal, st, cmd_tx);
    let th = kit::theme(pal);
    shield_cards(ui, snap, &th, &mut st.shield, cmd_tx);
    onchain_vault_card(ui, snap, pal, st, cmd_tx);
    legacy_split_card(ui, snap, pal, st, cmd_tx);
    estate_card(ui, snap, &th, &mut st.estate, cmd_tx);
    shamir_backup_card(ui, snap, pal, st, cmd_tx);
    duress_card(ui, snap, pal, st, cmd_tx);
    sos_card(ui, snap, &th, &mut st.sos, cmd_tx);
}

/// Prominent 1-Tap Live Veto Banner shown whenever `legacy_owner_status.claim_started_epoch.is_some()`.
fn live_veto_banner(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    let Some(started_epoch) = snap.legacy.pending_claim_epoch() else {
        return;
    };
    let th = kit::theme(pal);
    let _ = Banner::danger("Someone started a Legacy claim on your wallet — tap Cancel Legacy Claim to stop it immediately")
        .message(&format!(
            "Claim opened at epoch #{started_epoch}. Cancelling is instant and costs zero network fee."
        ))
        .show(ui, &th);
    ui.add_space(space::XS);
    ui.horizontal_wrapped(|ui| {
        if Button::destructive("Cancel Legacy Claim")
            .icon(Icon::Warning)
            .show(ui, &th)
            .clicked()
        {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CancelLegacyClaim));
        }
        if Button::secondary("Check In (Heartbeat Ping)")
            .icon(Icon::Check)
            .show(ui, &th)
            .clicked()
        {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::HeartbeatPing));
        }
    });
    ui.add_space(space::SM);
}
