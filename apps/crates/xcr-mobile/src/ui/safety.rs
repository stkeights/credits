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

//! The safeguards (listed on Security, grouped in `hub.rs`, each opening on its own screen): On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian
//! Cancel), Heartbeat Legacy Splits + 1-Tap Live Veto + Finalized-Only Legacy Gift Scanner,
//! Shamir `k`-of-`n` Guardian Share Backup, alerts, contacts and check words, envelopes, and the
//! duress PIN. Also the send screen's contact and envelope chips, and the review sheet's
//! recipient check.

use std::time::{Duration, Instant};

use egui::Ui;
use xcr_wallet::wallet_safety::SafetyAction;

use super::Review;
use super::theme::Palette;
use crate::core::controller::safety::SafetyCommand;
use crate::core::{Command, Controller, Network, Snapshot};

mod alerts;
/// The co-pilot's side: the people this wallet looks after.
mod co_pilot;
mod contacts;
mod duress;
mod envelopes;
/// The estate seal: inheritance cards and claiming them.
mod estate;
/// The safeguards grouped on the Security screen.
pub(in crate::ui) mod hub;
mod legacy;
mod send;
mod shamir;
/// The scam shield and the co-pilot, owner's side.
pub(super) mod shield;
/// Silent SOS, the owner's setup.
mod sos;
/// Silent SOS, the guardian's side.
mod sos_guard;
mod vault;

use alerts::alerts;
pub use co_pilot::looked_after;
use contacts::contacts;
use duress::duress;
use envelopes::envelopes;
pub use estate::forget_unless_shown as forget_estate_unless_shown;
pub use hub::hub;
use legacy::legacy_split;
pub use legacy::live_veto_banner;
pub(super) use send::annotate;
pub use send::send_extras;
use shamir::shamir_backup;
use vault::safety_vault;

const REFRESH_EVERY: Duration = Duration::from_secs(30);

/// Sections of the Safeguards screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Alerts,
    Contacts,
    Envelopes,
    Duress,
    Vault,
    Legacy,
    Shamir,
    /// The scam shield and the co-pilot.
    Shield,
    /// The estate seal.
    Estate,
    /// Silent SOS.
    Sos,
}

/// Which input a Paste button in Safeguards fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    VaultDestination,
    LegacySpecs,
    /// Structured Legacy Split row recipient address/handle.
    LegacyRowWho(usize),
    ShamirShares,
    /// Shield: the co-pilot's private address or @handle.
    CoPilotTo,
    /// Shield: the co-pilot's code, to register on the network.
    CoPilotCode,
    /// Shield: a recipient to trust.
    TrustAddress,
    /// Co-pilot side: who to look after.
    WardWho,
    /// Co-pilot side: their private address.
    WardPrivate,
    /// Co-pilot side: a cancel code they sent.
    UndoCode,
    /// Estate: a card, or some of its parts.
    EstateCard,
    /// SOS: a guardian's private address or @handle.
    SosGuardianTo,
    /// SOS: a pack someone sent this wallet.
    SosPack,
}

/// One structured recipient row in the Heartbeat Legacy Split form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct LegacyRow {
    pub(super) who: String,
    pub(super) share: String,
    pub(super) note: String,
}

pub struct State {
    pub(super) section: Section,
    pub(super) paste: Option<PasteField>,
    last_refresh: Option<(Instant, Network)>,
    contact_name: String,
    contact_address: String,
    check_their: String,
    check_mine: usize,
    check_typed: String,
    env_name: String,
    env_limit: String,
    passcode: String,
    pin: String,
    pin_again: String,
    decoy_words: String,
    off_passcode: String,
    // On-Chain Safety Vault:
    pub(super) vault_deposit: String,
    pub(super) vault_timelock_hours: u64,
    pub(super) vault_withdraw: String,
    pub(super) vault_destination: String,
    // Heartbeat Legacy Split:
    pub(super) legacy_rows: Vec<LegacyRow>,
    pub(super) legacy_raw_open: bool,
    pub(super) legacy_specs: String,
    pub(super) legacy_inactivity_days: u64,
    pub(super) legacy_grace_days: u64,
    show_executor_qr: bool,
    // Shamir k-of-n Guardian Share Backup:
    shamir_threshold: u8,
    shamir_total: u8,
    shamir_qr_index: Option<u8>,
    shamir_words_index: Option<u8>,
    shamir_combine_input: String,
    shamir_show_recovered_words: bool,
    // The scam shield and the co-pilot:
    shield: shield::Form,
    // The estate seal:
    estate: estate::Form,
    // Silent SOS:
    sos: sos::Form,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::Alerts,
            paste: None,
            last_refresh: None,
            contact_name: String::new(),
            contact_address: String::new(),
            check_their: String::new(),
            check_mine: 0,
            check_typed: String::new(),
            env_name: String::new(),
            env_limit: String::new(),
            passcode: String::new(),
            pin: String::new(),
            pin_again: String::new(),
            decoy_words: String::new(),
            off_passcode: String::new(),
            vault_deposit: String::new(),
            vault_timelock_hours: 24,
            vault_withdraw: String::new(),
            vault_destination: String::new(),
            legacy_rows: vec![LegacyRow::default()],
            legacy_raw_open: false,
            legacy_specs: String::new(),
            legacy_inactivity_days: 365,
            legacy_grace_days: 30,
            show_executor_qr: false,
            shamir_threshold: 2,
            shamir_total: 3,
            shamir_qr_index: None,
            shamir_words_index: None,
            shamir_combine_input: String::new(),
            shamir_show_recovered_words: false,
            shield: shield::Form::default(),
            estate: estate::Form::default(),
            sos: sos::Form::default(),
        }
    }
}

impl State {
    /// Drops every passcode, PIN, decoy recovery phrase, Shamir share, and SOS/estate secret
    /// held in memory when leaving the screen, locking, or under screen capture.
    pub fn scrub_secrets(&mut self) {
        super::backup::scrub_string(&mut self.passcode);
        super::backup::scrub_string(&mut self.pin);
        super::backup::scrub_string(&mut self.pin_again);
        super::backup::scrub_string(&mut self.decoy_words);
        super::backup::scrub_string(&mut self.off_passcode);
        super::backup::scrub_string(&mut self.shamir_combine_input);
        super::backup::scrub_string(&mut self.estate.input);
        self.shamir_qr_index = None;
        self.shamir_words_index = None;
        self.shamir_show_recovered_words = false;
        self.sos.scrub();
    }

    pub fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let trimmed = text.trim().to_owned();
        match field {
            PasteField::VaultDestination => self.vault_destination = trimmed,
            PasteField::LegacySpecs => {
                if self.legacy_specs.trim().is_empty() {
                    self.legacy_specs = trimmed;
                } else {
                    self.legacy_specs.push('\n');
                    self.legacy_specs.push_str(&trimmed);
                }
                self.legacy_rows = legacy::parse_raw_into_rows(&self.legacy_specs);
            }
            PasteField::LegacyRowWho(idx) => {
                if let Some(row) = self.legacy_rows.get_mut(idx) {
                    row.who = trimmed;
                }
            }
            PasteField::ShamirShares => {
                if self.shamir_combine_input.trim().is_empty() {
                    self.shamir_combine_input = trimmed;
                } else {
                    self.shamir_combine_input.push('\n');
                    self.shamir_combine_input.push_str(&trimmed);
                }
            }
            PasteField::CoPilotTo => self.shield.co_pilot_to = trimmed,
            PasteField::CoPilotCode => self.shield.co_pilot_code = trimmed,
            PasteField::TrustAddress => self.shield.trust_address = trimmed,
            PasteField::WardWho => self.shield.ward_who = trimmed,
            PasteField::WardPrivate => self.shield.ward_private = trimmed,
            PasteField::UndoCode => self.shield.cancel_code = trimmed,
            PasteField::EstateCard => {
                if !self.estate.input.trim().is_empty() {
                    self.estate.input.push('\n');
                }
                self.estate.input.push_str(&trimmed);
            }
            PasteField::SosGuardianTo => self.sos.guardian_to = trimmed,
            PasteField::SosPack => self.sos.pack = trimmed,
        }
    }
}

fn act(ctrl: &Controller, a: SafetyAction) {
    ctrl.send(Command::Safety(SafetyCommand::Notebook(a)));
}

fn mainnet(snap: &Snapshot) -> bool {
    snap.network == Network::Mainnet
}

/// One safeguard's screen (which one is `st.section`), and the review of anything in it that
/// signs. Security lists them all ([`hub`]).
pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    if !snap.ready() {
        return None;
    }
    if matches!(
        st.section,
        Section::Vault | Section::Legacy | Section::Estate
    ) {
        let due = st
            .last_refresh
            .is_none_or(|(t, n)| t.elapsed() >= REFRESH_EVERY || n != snap.network);
        if due {
            st.last_refresh = Some((Instant::now(), snap.network));
            ctrl.send(Command::Safety(SafetyCommand::RefreshVaultAndLegacy));
        }
        ui.ctx().request_repaint_after(REFRESH_EVERY);
    }

    // Prominent Live Veto Banner across all Safeguards sections whenever a claim is open:
    let veto_review = live_veto_banner(ui, pal, snap);

    if st.section == Section::Shield {
        return veto_review.or_else(|| shield::shield(ui, pal, snap, ctrl, st));
    }
    if st.section == Section::Estate {
        return veto_review.or_else(|| estate::estate(ui, pal, snap, ctrl, st));
    }
    if st.section == Section::Sos {
        return veto_review.or_else(|| sos::sos(ui, pal, snap, ctrl, st));
    }
    let body_review = match st.section {
        Section::Alerts => {
            alerts(ui, pal, snap, ctrl);
            None
        }
        Section::Contacts => {
            contacts(ui, pal, snap, ctrl, st);
            None
        }
        Section::Envelopes => {
            envelopes(ui, pal, snap, ctrl, st);
            None
        }
        Section::Duress => {
            duress(ui, pal, snap, ctrl, st);
            None
        }
        Section::Vault => safety_vault(ui, pal, snap, st),
        Section::Legacy => legacy_split(ui, pal, snap, ctrl, st),
        Section::Shamir => {
            shamir_backup(ui, pal, snap, ctrl, st);
            None
        }
        Section::Shield | Section::Estate | Section::Sos => None,
    };
    veto_review.or(body_review)
}

#[cfg(test)]
mod tests;
