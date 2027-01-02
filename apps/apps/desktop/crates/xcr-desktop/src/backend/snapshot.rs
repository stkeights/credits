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

//! What the UI reads: [`UiSnapshot`], the shared state that holds it, and the enums it is built from.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Instant;

use xcr_consensus::NetworkProfile;
use xcr_crypto::PublicKey;
use xcr_primitives::{Address, Amount, Hash32, VaultState};
use xcr_wallet::atomic_swaps::AtomicSwapSnapshot;
use xcr_wallet::fiat_escrow::P2pFiatSnapshot;

use crate::exchange::ExchangeSnapshot;
use crate::updater::AutoUpdateStatus;

use super::{cancellable, cold_sign, group_tabs, key_rotation, milestones, multisig, ownership};
use super::{cash_links, metered, presigned_later, shielded_pool, subscriptions, trade_keys};
use super::{estate, shield, sos};

/// User theme choice: follow the OS, force Light, or force Dark.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemePreference {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s.trim() {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => Self::System,
        }
    }

    /// Resolves effective dark mode using `os_dark` when set to [`Self::System`].
    pub const fn resolves_dark(self, os_dark: bool) -> bool {
        match self {
            Self::System => os_dark,
            Self::Light => false,
            Self::Dark => true,
        }
    }
}

/// Live network telemetry beyond the four headline tiles: elastic fee rooms, supply-line work
/// rate, and 24-hour peer reachability.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeTelemetryExtra {
    pub peers_seen_24h: u32,
    pub finalized_tx_count: u64,
    pub fee_market_loaded: bool,
    pub elastic_fee_active: bool,
    pub fast_pay_min_fee_bits: u128,
    pub contract_min_fee_bits: u128,
    pub pool_min_fee_bits: u128,
    pub work_rate_loaded: bool,
    pub last_verified_work: u64,
    pub last_distributed_bits: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveNetworkMode {
    PracticeTestnet,
    MainnetLiveOrStandby,
}

impl ActiveNetworkMode {
    /// The network this mode uses.
    pub fn network(self) -> NetworkProfile {
        match self {
            Self::PracticeTestnet => NetworkProfile::TestnetBeta,
            Self::MainnetLiveOrStandby => NetworkProfile::Mainnet,
        }
    }

    /// Domain tag + genesis hash committed by signatures on this network.
    pub fn chain_domain(self) -> xcr_primitives::ChainDomain {
        self.network().chain_domain()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuPowerMode {
    Eco,
    Balanced,
    Max,
}

impl CpuPowerMode {
    pub fn total_system_cores() -> usize {
        thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(1)
            .clamp(1, 32)
    }

    pub fn thread_count(self) -> usize {
        let total = Self::total_system_cores();
        match self {
            Self::Eco => 1,
            Self::Balanced => (total / 2).max(1),
            Self::Max => total,
        }
    }

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Eco => "eco",
            Self::Balanced => "balanced",
            Self::Max => "max",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s.trim() {
            "eco" => Self::Eco,
            "max" => Self::Max,
            _ => Self::Balanced,
        }
    }
}

/// Moving to a new wallet, for a wallet whose seed an earlier build made guessable
/// (`xcr_sdk::is_current_seed`).
#[derive(Clone, Default, PartialEq, Eq)]
pub enum WalletMove {
    #[default]
    Idle,
    /// The new wallet is made and saved. The user writes down its words before any money moves.
    Ready { words: String, new_short: String },
    /// The move payment is on its way.
    Moving,
    /// Done: `moved` went to the new wallet, which is now the wallet in use.
    Done { moved: Amount },
}

impl std::fmt::Debug for WalletMove {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Idle => f.write_str("Idle"),
            Self::Ready { new_short, .. } => f
                .debug_struct("Ready")
                .field("words", &"<redacted>")
                .field("new_short", new_short)
                .finish(),
            Self::Moving => f.write_str("Moving"),
            Self::Done { moved } => f.debug_struct("Done").field("moved", moved).finish(),
        }
    }
}

impl Drop for WalletMove {
    fn drop(&mut self) {
        if let Self::Ready { words, .. } = self {
            let mut bytes = std::mem::take(words).into_bytes();
            xcr_crypto::zeroize_vec(&mut bytes);
        }
    }
}

#[derive(Clone, Debug)]
pub struct UiSnapshot {
    pub initialized: bool,
    pub onboarding_done: bool,
    pub locked: bool,
    pub encrypted_on_disk: bool,
    pub dark_mode: bool,
    pub theme_preference: ThemePreference,
    pub high_contrast: bool,
    pub reduce_motion: bool,
    pub hide_figures: bool,
    /// Non-empty while the background worker is signing, proving, or submitting a transaction.
    pub busy_label: Option<String>,
    pub earning_enabled: bool,
    pub auto_mainnet_armed: bool,
    pub cpu_power_mode: CpuPowerMode,
    pub active_threads: usize,
    pub hashrate_hps: u64,
    pub local_epoch_weight: u64,
    pub gpu_boost_enabled: bool,
    pub gpu_device_name: String,
    pub gpu_evals_per_sec: u64,
    pub auto_update_enabled: bool,
    pub update_status: AutoUpdateStatus,
    pub active_mode: ActiveNetworkMode,
    pub account_address: Address,
    pub account_pubkey: Option<PublicKey>,
    /// The wallet's earning key on the practice network and on mainnet (keys are per network).
    pub practice_pubkey: Option<PublicKey>,
    pub mainnet_pubkey: Option<PublicKey>,
    pub short_address: String,
    pub full_address_hex: String,
    pub stealth_uri: String,
    pub claimed_handle: String,
    pub practice_claimed_handle: String,
    pub mainnet_claimed_handle: String,
    pub balance: Amount,
    pub session_start_balance: Option<Amount>,
    pub session_earned: Amount,
    pub balance_history: Vec<f64>,
    pub epoch: u64,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub connected_peers: u32,
    pub active_miners: u32,
    pub node_online: bool,
    pub node_telemetry: NodeTelemetryExtra,
    /// A mainnet node has said mainnet is open (it has left genesis standby). Only asked once
    /// core says mainnet may be open ([`super::poller::mainnet_may_be_open`]).
    pub mainnet_open: bool,
    /// Seconds left until mainnet's official opening time (core's genesis time); `0` once it
    /// has passed. Mainnet can open earlier: `mainnet_open` says whether it has.
    pub seconds_to_mainnet: u64,
    pub last_epoch_change: Instant,
    pub vault: VaultState,
    /// `true` once `vault` reflects live on-chain `GetVaultState` (separate from liquid `balance`).
    pub vault_onchain: bool,
    pub legacy: crate::state::LegacyUiState,
    pub shamir: crate::state::ShamirUiState,
    pub exchange: ExchangeSnapshot,
    pub atomic_swaps: AtomicSwapSnapshot,
    pub p2p_fiat: P2pFiatSnapshot,
    pub recent_events: VecDeque<String>,
    /// Persistent encrypted activity history loaded from `AccountBook` (newest first).
    pub activity_history: Vec<xcr_sdk::ActivityEntry>,
    pub latest_drop: String,
    /// Where the last tax CSV was saved.
    pub last_tax_export: String,
    /// The wallet's seed was made by an earlier build and can be guessed: move to a new wallet.
    pub seed_outdated: bool,
    /// The person checked their written recovery phrase against this wallet
    /// (`phrase_check.rs`).
    pub phrase_checked: bool,
    pub wallet_move: WalletMove,
    /// Deeds, endorsements and the deposit filter.
    pub ownership: ownership::OwnershipSnapshot,
    pub toast: Option<(String, bool, Instant)>,
    /// What the toast's one action undoes, and the toast (by its time) it belongs to.
    pub undo: Option<(Instant, Undo)>,
    /// Limited keys, covered fees, pre-signed transfers, pay buttons and local-currency invoices.
    pub payments: xcr_wallet::payments::PaymentsView,
    /// Offline allowances and payments, and relayed payments (`offline_tab`).
    pub offline: xcr_wallet::offline::OfflineView,
    /// Payments waiting for a connection: this wallet's and codes passed on for others.
    pub outbox: crate::outbox::OutboxView,
    /// Lightning invoices this wallet is paying, or paying for others (`lightning_tab`).
    pub lightning: crate::lightning::LightningView,
    /// Use this computer from your phone: the node's port, its code, and the phone it earns for.
    pub home_node: super::home_node::HomeNodeView,
    /// The Together tab: group pledges, polls, burn receipts and held payments.
    pub together: xcr_wallet::community::CommunitySnapshot,
    /// Together, "Split costs": this wallet's groups, balances and the code to pass on.
    pub group_tabs: group_tabs::GroupTabsView,
    /// The pledges paid in stages this wallet follows on this network.
    pub milestones: milestones::MilestonesView,
    /// Pay, More ways to pay: this wallet's cash links and the link being claimed.
    pub cash_links: cash_links::CashLinksView,
    /// Pay, More ways to pay: metered cheques written and received.
    pub metered: metered::MeteredView,
    /// Pay, More ways to pay: limited keys that may only trade.
    pub trade_keys: trade_keys::TradeKeysView,
    /// The tax report for the year being looked at. Cleared on lock.
    pub tax: super::tax::TaxView,
    /// Pay, pre-signed sends: dated ones being prepared, signed or sent.
    pub presigned_later: presigned_later::LaterView,
    /// Family Accounts, as parent and as child (`family_tab`).
    pub family: xcr_wallet::family::FamilyView,
    /// The vault guardian key (`family_tab`).
    pub guardian: xcr_wallet::guardian::GuardianView,
    /// Alerts, contacts, envelopes and the duress PIN (the Safeguards tab).
    pub safety: xcr_wallet::wallet_safety::SafetyView,
    /// Receipts, refunds and reserves checks (`merchant_tab`).
    pub merchant: xcr_wallet::merchant::MerchantView,
    /// Tills: this computer's name and number, and the payments that came in (`tills_tab`).
    pub tills: crate::tills::TillsView,
    /// Warranty cards this wallet holds and issued, and the last one checked (`warranty_tab`).
    pub warranty: crate::warranty::WarrantyView,
    /// Cancellable sends: pending payments both ways, and the new-recipient threshold.
    pub cancellable: cancellable::CancellableView,
    /// The scam shield, the co-pilot and the people this wallet looks after.
    pub shield: shield::ShieldView,
    /// Estate cards being handed over or brought together. Memory only.
    pub estate: estate::EstateView,
    /// Silent SOS: the owner's settings while open, and the guardian's side.
    pub sos: sos::SosView,
    /// Post-quantum shielded pool balance, viewing keys, and Proof of Innocence state.
    pub shielded_pool: shielded_pool::ShieldedPoolView,
    /// Post-quantum account key rotation and FORS escape key status.
    pub key_rotation: key_rotation::KeyRotationView,
    /// Multisig accounts (`m`-of-`n`) outputs.
    pub multisig: multisig::MultisigView,
    /// Air-gapped cold signing and watch-only (`xcrwatch1:`) outputs.
    pub cold_sign: cold_sign::ColdSignView,
    /// Subscriptions (`XCRSUBS1`) and recurring pull mandates.
    pub subscriptions: subscriptions::SubscriptionsView,
    /// Everyday Pocket daily spending limit (`<wallet>.dailylimit`).
    pub daily_limit: crate::daily_limit_card::DailyLimitPolicy,
}

impl Default for UiSnapshot {
    fn default() -> Self {
        Self {
            initialized: false,
            onboarding_done: false,
            locked: false,
            encrypted_on_disk: false,
            dark_mode: false,
            theme_preference: ThemePreference::System,
            high_contrast: false,
            reduce_motion: false,
            hide_figures: false,
            busy_label: None,
            earning_enabled: true,
            auto_mainnet_armed: true,
            cpu_power_mode: CpuPowerMode::Balanced,
            active_threads: CpuPowerMode::Balanced.thread_count(),
            hashrate_hps: 0,
            local_epoch_weight: 0,
            gpu_boost_enabled: true,
            gpu_device_name: String::from("Looking for a graphics card…"),
            gpu_evals_per_sec: 0,
            auto_update_enabled: true,
            update_status: AutoUpdateStatus::UpToDate,
            active_mode: ActiveNetworkMode::PracticeTestnet,
            account_address: Address::default(),
            account_pubkey: None,
            practice_pubkey: None,
            mainnet_pubkey: None,
            short_address: String::new(),
            full_address_hex: String::new(),
            stealth_uri: String::new(),
            claimed_handle: String::new(),
            practice_claimed_handle: String::new(),
            mainnet_claimed_handle: String::new(),
            balance: Amount::ZERO,
            session_start_balance: None,
            session_earned: Amount::ZERO,
            balance_history: Vec::new(),
            epoch: 0,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            connected_peers: 0,
            active_miners: 0,
            node_online: false,
            node_telemetry: NodeTelemetryExtra::default(),
            mainnet_open: false,
            seconds_to_mainnet: 0,
            last_epoch_change: Instant::now(),
            vault: VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO),
            vault_onchain: false,
            legacy: Default::default(),
            shamir: Default::default(),
            exchange: ExchangeSnapshot::default(),
            atomic_swaps: AtomicSwapSnapshot::default(),
            p2p_fiat: P2pFiatSnapshot::default(),
            recent_events: VecDeque::new(),
            activity_history: Vec::new(),
            latest_drop: String::new(),
            last_tax_export: String::new(),
            seed_outdated: false,
            phrase_checked: false,
            wallet_move: WalletMove::Idle,
            ownership: ownership::OwnershipSnapshot::default(),
            toast: None,
            undo: None,
            payments: Default::default(),
            offline: Default::default(),
            outbox: Default::default(),
            lightning: Default::default(),
            home_node: Default::default(),
            together: Default::default(),
            group_tabs: Default::default(),
            milestones: Default::default(),
            cash_links: Default::default(),
            metered: Default::default(),
            trade_keys: Default::default(),
            tax: Default::default(),
            presigned_later: Default::default(),
            family: Default::default(),
            guardian: Default::default(),
            safety: Default::default(),
            merchant: Default::default(),
            tills: Default::default(),
            warranty: Default::default(),
            cancellable: Default::default(),
            shield: Default::default(),
            estate: Default::default(),
            sos: Default::default(),
            shielded_pool: Default::default(),
            key_rotation: Default::default(),
            multisig: Default::default(),
            cold_sign: Default::default(),
            subscriptions: Default::default(),
            daily_limit: Default::default(),
        }
    }
}

impl UiSnapshot {
    /// Total funds currently held inside the Safety Vault (parked + pending 24h withdrawals).
    pub fn total_in_vault(&self) -> Amount {
        let pending_sum = self
            .vault
            .pending
            .iter()
            .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount));
        self.vault.balance.saturating_add(pending_sum)
    }

    /// Liquid wallet balance immediately spendable right now.
    pub fn available_wallet_balance(&self) -> Amount {
        if self.vault_onchain {
            self.balance
        } else {
            self.balance
                .checked_sub(self.total_in_vault())
                .unwrap_or(Amount::ZERO)
        }
    }

    /// Formats an `Amount` respecting the user's `hide_figures` privacy toggle.
    pub fn display_amount(&self, amt: Amount) -> String {
        if self.hide_figures {
            String::from("•••• XCR")
        } else {
            amt.format_display()
        }
    }
}

pub type SharedUiState = Arc<Mutex<Arc<UiSnapshot>>>;

thread_local! {
    /// The wallet view a background pass on this thread is for ([`pass_for_view`]).
    static PASS_VIEW: std::cell::Cell<Option<(Address, ActiveNetworkMode)>> =
        const { std::cell::Cell::new(None) };
}

/// While held, this thread works for the view of `address` on `mode`: once another wallet or
/// network is on screen, its changes to the view are made on a copy and dropped. A background
/// pass takes one for its whole run, so what it finds for one wallet never shows on another's
/// screen, the decoy's above all.
pub(crate) struct ViewPass(());

impl Drop for ViewPass {
    fn drop(&mut self) {
        PASS_VIEW.set(None);
    }
}

pub(crate) fn pass_for_view(address: Address, mode: ActiveNetworkMode) -> ViewPass {
    PASS_VIEW.set(Some((address, mode)));
    ViewPass(())
}

/// Acquires `m`, recovering cleanly if another thread panicked while holding the lock.
#[inline]
pub(crate) fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[inline]
pub(crate) fn mutate_state<R>(state: &SharedUiState, f: impl FnOnce(&mut UiSnapshot) -> R) -> R {
    let mut guard = lock_unpoisoned(state);
    if let Some((address, mode)) = PASS_VIEW.get()
        && (guard.account_address != address || guard.active_mode != mode)
    {
        let mut elsewhere = UiSnapshot::clone(&guard);
        return f(&mut elsewhere);
    }
    f(Arc::make_mut(&mut *guard))
}

#[inline]
pub(crate) fn read_state(state: &SharedUiState) -> Arc<UiSnapshot> {
    Arc::clone(&lock_unpoisoned(state))
}

pub(crate) fn mode_net_tag(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    }
}

/// An action a toast can offer to undo at once (`docs/DESIGN.md` §6: the snackbar has "Undo
/// where an undo exists"). Each one brings the person's own money back or closes what they
/// just opened; it still goes through the review, like every action that signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undo {
    /// Cancels a payment still in its cancel window.
    CancelSend(Hash32),
    /// Cancels a metered cheque before anyone cashes it.
    CancelCheque(Hash32),
}

/// [`set_toast`] for a success, with the toast offering to undo it. Loss aversion: the moment
/// right after an action is when a mistake is noticed, so the way back is offered there (it
/// also stays where the feature lists it).
pub(crate) fn set_toast_with_undo(st: &mut UiSnapshot, msg: impl Into<String>, undo: Undo) {
    set_toast(st, msg, true);
    st.undo = st.toast.as_ref().map(|t| (t.2, undo));
}

pub(crate) fn set_toast(st: &mut UiSnapshot, msg: impl Into<String>, ok: bool) {
    let s = msg.into();
    if ok {
        st.recent_events.push_front(s.clone());
        while st.recent_events.len() > 25 {
            st.recent_events.pop_back();
        }
    }
    st.toast = Some((s, ok, Instant::now()));
}

// ---------------------------------------------------------------------------------------------
// Tax records: the wallet's encrypted history, kept in step with its balance (xcr_sdk::AccountBook)
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn wallet_move_ready_debug_redacts_words() {
        let mv = WalletMove::Ready {
            words: String::from("abandon ability able secretphraseword"),
            new_short: String::from("abcd1234"),
        };
        let dbg = format!("{mv:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(dbg.contains("abcd1234"), "{dbg}");
        assert!(!dbg.contains("secretphraseword"), "leaked words: {dbg}");
        assert!(!dbg.contains("abandon"), "leaked words: {dbg}");
    }
}
