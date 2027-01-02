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

//! What the snapshot shows for the wallet that is open: state scoped to a network, the
//! notebook (alerts, contacts, envelopes), and the decoy session's view of it.

use xcr_primitives::{Address, Amount, Hash32, VaultState};
use xcr_sdk::{DEFAULT_SAFETY_VAULT_TIMELOCK_MS, SlotRole, UnlockedSeed, WalletNotebook};
use xcr_wallet::wallet_safety::{self, SafetyAction, SafetyView, notebook_path};

use crate::core::controller::shared::apply_identity_for_wallet;
use crate::core::controller::{Shared, Worker, mutate, read, toast};
use crate::core::net::Network;
use crate::core::state::{LegacyView, ShamirView, Snapshot};
use crate::core::storage::{
    Paths, Settings, load_network_handle, load_vault_for_network, save_network_handle,
};

/// Cleanly resets and re-scopes all network-dependent account, balance, Safety Vault, Legacy Split,
/// `@handle`, swap, market, and panel state when switching between Practice (`Testnet`) and
/// `Mainnet`, so Testnet state never bleeds into Mainnet views.
pub(crate) fn reset_network_scoped_state(
    paths: &Paths,
    st: &mut Snapshot,
    target_network: Network,
    unlocked: Option<&UnlockedSeed>,
) {
    if st.network != target_network && !st.handle.is_empty() {
        save_network_handle(paths, st.network, &st.handle);
    }
    let saved_settings = Settings::load(paths);
    st.network = target_network;
    st.handle = load_network_handle(paths, target_network, &saved_settings);
    st.vault = VaultState::new(
        Amount::ZERO,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        2,
        Hash32::ZERO,
    );
    // The vault's ledger is sealed for the wallet's seed on that network: read once unlocked.
    if let Some(s) = unlocked {
        load_vault_for_network(paths, target_network, s.as_bytes(), &mut st.vault);
    }
    st.balance = st.total_in_vault();
    st.legacy = LegacyView::default();
    st.shamir = ShamirView::default();
    st.market = Default::default();
    st.swaps = Default::default();
    st.fiat = Default::default();
    crate::core::controller::swaps::clear_expected_swap_claims();
    st.online = false;
    st.endpoint.clear();
    st.epoch = 0;
    st.last_sync = None;
    st.activity.clear();
    st.ownership = Default::default();
    st.payments = Default::default();
    st.merchant = Default::default();
    st.together = Default::default();
    st.group_tabs = Default::default();
    st.milestones = Default::default();
    st.offline = Default::default();
    st.family = Default::default();
    st.guardian = Default::default();
    st.cancellable = Default::default();
    st.shield = Default::default();
    st.estate = Default::default();
    st.sos = Default::default();
    st.private_pool = Default::default();
    st.key_upgrade = Default::default();
    st.subscriptions = Default::default();
    st.multisig = Default::default();
    st.cold_sign = Default::default();
    st.safety.alerts.clear();
    st.safety.unseen = 0;
    st.safety.send_envelope = None;

    if let Some(s) = unlocked {
        let wallet_path = (!paths.decoy_open()).then(|| paths.wallet());
        if let Some(wp) = &wallet_path {
            xcr_wallet::key_change::register_active_account_wallet_for_network(
                s.as_bytes(),
                wp.clone(),
                target_network.profile(),
            );
        }
        apply_identity_for_wallet(st, s, wallet_path.as_deref());
        reload_notebook(paths, st, s.as_bytes());
        crate::core::controller::swaps::load_scoped_swaps_and_fiat(paths, st);
    } else {
        st.address = Address::default();
        st.short_address.clear();
        st.full_address_hex.clear();
        st.stealth_uri.clear();
        st.stealth_code.clear();
        st.trade_key_hex.clear();
    }
}

pub(super) fn mainnet(st: &Snapshot) -> bool {
    st.network == Network::Mainnet
}

/// Loads the wallet's notebook and its sealed Safety Vault ledger into the snapshot after an
/// unlock. `seed` is the wallet's seed on the network in use.
pub(crate) fn load_view(paths: &Paths, st: &mut Snapshot, seed: &[u8; 32], role: SlotRole) {
    st.vault = VaultState::new(
        Amount::ZERO,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        2,
        Hash32::ZERO,
    );
    load_vault_for_network(paths, st.network, seed, &mut st.vault);
    // Until the node has answered, the balance is what the vault's ledger holds, as at start.
    if st.last_sync.is_none() {
        st.balance = st.total_in_vault();
    }
    let mut safety = SafetyView::default();
    safety.notebook = WalletNotebook::load(&notebook_path(&paths.data(), st.address), seed);
    safety.duress_on = role == SlotRole::Guarded;
    st.safety = safety;
}

/// After switching network: the notebook of the wallet's address there (keys and addresses are
/// per network). The rest of the session stays as it is.
pub(crate) fn reload_notebook(paths: &Paths, st: &mut Snapshot, seed: &[u8; 32]) {
    st.safety.notebook = WalletNotebook::load(&notebook_path(&paths.data(), st.address), seed);
}

/// Forgets everything shown for the wallet that was open, for a decoy session that must start
/// from nothing.
pub(crate) fn clear_wallet_view(st: &mut Snapshot) {
    let fresh = Snapshot::default();
    st.handle = fresh.handle;
    st.balance = fresh.balance;
    st.vault = fresh.vault;
    st.swaps = fresh.swaps;
    st.fiat = fresh.fiat;
    st.activity = fresh.activity;
    st.wallet_move = fresh.wallet_move;
    st.ownership = fresh.ownership;
    st.payments = fresh.payments;
    st.merchant = fresh.merchant;
    st.together = fresh.together;
    st.group_tabs = fresh.group_tabs;
    st.milestones = fresh.milestones;
    st.offline = fresh.offline;
    st.outbox = fresh.outbox;
    st.family = fresh.family;
    st.guardian = fresh.guardian;
    st.safety = fresh.safety;
    st.legacy = fresh.legacy;
    st.shamir = fresh.shamir;
    st.cancellable = fresh.cancellable;
    st.shield = fresh.shield;
    st.estate = fresh.estate;
    st.sos = fresh.sos;
    st.tax = fresh.tax;
    st.private_pool = fresh.private_pool;
    st.key_upgrade = fresh.key_upgrade;
    st.subscriptions = fresh.subscriptions;
    st.multisig = fresh.multisig;
    st.cold_sign = fresh.cold_sign;
    st.last_sync = None;
    // A decoy made on this phone was never "backed up" here; don't nag about it.
    st.backup_confirmed = true;
}

/// After a decoy session: the real wallet's saved settings and files again.
pub(crate) fn restore_real_view(paths: &Paths, st: &mut Snapshot) {
    clear_wallet_view(st);
    let s = Settings::load(paths);
    st.backup_confirmed = s.backup_confirmed;
    st.appearance = s.appearance;
    st.hide_figures = s.hide_figures;
    st.network = s.network;
    st.handle = load_network_handle(paths, s.network, &s);
    // The real wallet is locked now: its sealed vault ledger, swap secrets, and fiat escrows
    // are read only when it next opens (`load_view` / `load_swaps_and_fiat`).
    st.balance = st.total_in_vault();
}

/// After the history noticed a balance change, or a private payment came in.
pub(crate) fn alert(state: &Shared, kind: &str, amount: Amount) {
    mutate(state, |st| {
        if let Some(text) = wallet_safety::after_balance_change(&mut st.safety, kind, amount) {
            toast(st, text, true);
        }
    });
}

impl Worker {
    /// Starts or ends the decoy session for what just opened, and loads its notebook.
    pub(crate) fn begin_session(&self, role: SlotRole) {
        super::duress::forget_session_decoy();
        if role.is_decoy() {
            self.paths.begin_decoy();
        } else {
            self.paths.end_decoy();
        }
        mutate(&self.state, |st| {
            if role.is_decoy() {
                clear_wallet_view(st);
            }
        });
    }

    /// After the identity is applied: the notebook for this wallet.
    pub(crate) fn load_notebook(&self, seed: &[u8; 32], role: SlotRole) {
        mutate(&self.state, |st| load_view(&self.paths, st, seed, role));
    }

    /// On lock: ends a decoy session and puts the real wallet's view back.
    pub(crate) fn end_session(&self) {
        super::duress::forget_session_decoy();
        let was_decoy = self.paths.end_decoy();
        mutate(&self.state, |st| {
            st.safety = SafetyView::default();
            st.shamir = ShamirView::default();
            st.estate = Default::default();
            st.legacy.executor_card = None;
            if was_decoy {
                restore_real_view(&self.paths, st);
            }
        });
        crate::core::controller::settings::tell_core_network(read(&self.state).network);
    }

    /// Applies a change to alerts, contacts, check words or envelopes, and saves it.
    pub(super) fn notebook(&self, action: SafetyAction) {
        let Some(seed) = self.seed() else { return };
        let mut view = read(&self.state).safety.clone();
        let res = wallet_safety::apply(action, &mut view);
        mutate(&self.state, |st| st.safety = view);
        match res {
            Ok(true) => self.save_notebook(&seed),
            Ok(false) => {}
            Err(e) => self.fail(e),
        }
    }

    pub(super) fn save_notebook(&self, seed: &[u8; 32]) {
        let st = read(&self.state);
        let path = notebook_path(&self.paths.data(), st.address);
        let _ = st.safety.notebook.save(&path, seed);
    }

    /// After a send went through: remember the recipient, fill the envelope, raise alerts.
    pub(crate) fn safety_after_send(&self, seed: &[u8; 32], to: &str, amount: Amount) {
        mutate(&self.state, |st| {
            let main = mainnet(st);
            wallet_safety::after_send(&mut st.safety, to, amount, main);
        });
        self.save_notebook(seed);
    }
}
