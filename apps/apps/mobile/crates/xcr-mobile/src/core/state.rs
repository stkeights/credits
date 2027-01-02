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

//! The read-only snapshot the UI renders every frame.

use std::collections::VecDeque;
use std::time::Instant;

use xcr_p2p::LegacyOwnerStatusWire;
use xcr_primitives::{Address, Amount, Hash32, VaultState};
use xcr_sdk::ShamirShare;
use xcr_wallet::atomic_swaps::AtomicSwapSnapshot;
use xcr_wallet::fiat_escrow::P2pFiatSnapshot;
use xcr_wallet::inheritance::DiscoveredFinalizedLegacy;
use xcr_wallet::ownership_panel::OwnershipSnapshot;

use super::market::MarketSnapshot;
use super::net::Network;
use super::secure::Biometric;

/// Heartbeat Legacy Split owner status, exported executor card, and finalized incoming gifts.
///
/// Follows the strict **"Never Inform While Alive"** invariant: `finalized_gifts` holds only
/// finalized distributions (`finalized_epoch > 0`), never living or grace-window policies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyView {
    /// Metadata-only status for this wallet's own Heartbeat Legacy Split plan.
    pub status: LegacyOwnerStatusWire,
    /// True once `status` has been queried on the active network.
    pub synced: bool,
    /// Exported shielded-pool Executor Card (`(owner_address, "xcrlegacy1_...")`), if shown.
    pub executor_card: Option<(Address, String)>,
    /// Finalized Legacy Split shares addressed to this wallet (`finalized_epoch.is_some()`).
    pub finalized_gifts: Vec<DiscoveredFinalizedLegacy>,
    /// True once the user has run a finalized-gifts check in this session.
    pub scanned: bool,
}

/// Result of reconstructing a master seed from `k` Shamir Guardian Shares in Safeguards.
#[derive(Clone, PartialEq, Eq)]
pub struct ShamirCombineOutcome {
    /// True when the combined secret matches the currently unlocked wallet's master seed.
    pub matches_current_wallet: bool,
    /// Short Account address on the active network derived from the reconstructed seed.
    pub recovered_short_address: String,
    /// Reconstructed 24-word recovery phrase (`encode_mnemonic_24`).
    pub recovery_words: String,
}

impl std::fmt::Debug for ShamirCombineOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShamirCombineOutcome")
            .field("matches_current_wallet", &self.matches_current_wallet)
            .field("recovered_short_address", &self.recovered_short_address)
            .field("recovery_words", &"<redacted>")
            .finish()
    }
}

impl Drop for ShamirCombineOutcome {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.recovery_words).into_bytes();
        xcr_crypto::zeroize_vec(&mut bytes);
    }
}

/// Shamir `k`-of-`n` Guardian Share backup state for the Safeguards screen.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ShamirView {
    /// Newly split Guardian Shares for the unlocked wallet (cleared on lock or network switch).
    pub shares: Vec<ShamirShare>,
    /// Outcome of the latest `combine_secret_shamir` check (cleared on lock or network switch).
    pub combined: Option<ShamirCombineOutcome>,
}

impl std::fmt::Debug for ShamirView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShamirView")
            .field("shares", &format_args!("[{} redacted]", self.shares.len()))
            .field("combined", &self.combined)
            .finish()
    }
}

impl Drop for ShamirView {
    fn drop(&mut self) {
        self.shares.clear();
        self.combined = None;
    }
}

/// One line in the activity feed.
#[derive(Clone, Debug)]
pub struct Activity {
    pub text: String,
    pub ok: bool,
    /// When it happened, in seconds since the Unix epoch (UTC).
    pub at_unix: u64,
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

/// Everything the UI needs to draw a frame. The controller swaps in a new `Arc<Snapshot>` when
/// something changes, so the UI never blocks on the network.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// A wallet file exists on this device.
    pub initialized: bool,
    /// The wallet file exists but the seed isn't in memory yet.
    pub locked: bool,
    /// The user has seen and confirmed their 24 recovery words.
    pub backup_confirmed: bool,

    pub appearance: Appearance,
    pub hide_figures: bool,
    pub network: Network,

    pub address: Address,
    pub short_address: String,
    pub full_address_hex: String,
    pub stealth_uri: String,
    /// Short code (`xcrsid1_`) for `stealth_uri` once it's published to the node; empty until then.
    pub stealth_code: String,
    pub handle: String,
    /// The wallet file only opens on this device (see `secure`).
    pub device_bound: bool,
    /// The biometric this phone offers, if any, and whether unlock with it is on.
    pub biometric: Option<Biometric>,
    pub biometric_unlock: bool,
    /// The seed was made by an earlier build and can be guessed: move to a new wallet.
    pub seed_outdated: bool,
    pub wallet_move: WalletMove,
    /// Deeds, endorsements and the deposit filter, for this wallet on this network.
    pub ownership: OwnershipSnapshot<(Address, Network)>,

    pub balance: Amount,
    pub vault: VaultState,
    pub market: MarketSnapshot,
    /// Cross-chain swap offers, HTLCs and our saved swap secrets.
    pub swaps: AtomicSwapSnapshot,
    /// P2P fiat offers, our escrows and trade reputation.
    pub fiat: P2pFiatSnapshot,
    /// Our public key as the hex a fiat seller asks a buyer for.
    pub trade_key_hex: String,
    /// This wallet's public key on the network in use as 66 hex characters, for a computer to
    /// earn into (`core::home_node::watch_key_hex`).
    pub watch_key_hex: String,
    /// Your own computer as this phone's node, for the wallet and network it was read for.
    pub home_node: super::home_node::HomeNodeView,
    /// Lightning invoices paid through someone who has Lightning, for the wallet and network
    /// they were read for.
    pub lightning: super::lightning::LightningView,

    pub online: bool,
    pub endpoint: String,
    pub epoch: u64,
    pub last_sync: Option<Instant>,

    /// A command is running in the background; the UI disables actions that would race it.
    pub busy: Option<String>,
    pub toast: Option<(String, bool, Instant)>,
    /// What the snackbar's one action undoes, and the toast (by its time) it belongs to.
    pub undo: Option<(Instant, Undo)>,
    pub activity: VecDeque<Activity>,

    /// Limited keys, covered fees, pre-signed transfers, pay buttons and local-currency invoices.
    pub payments: xcr_wallet::payments::PaymentsView,
    /// Receipts, refunds and reserves checks.
    pub merchant: xcr_wallet::merchant::MerchantView,
    /// Tills: this device's name and number, and the payments that came in.
    pub tills: super::tills::TillsView,
    /// Warranty cards this wallet holds and issued, and the last one checked.
    pub warranty: super::warranty::WarrantyView,
    /// The Together screen: held payments, group pledges, burn receipts and polls.
    pub together: xcr_wallet::community::CommunitySnapshot,
    /// Together, "Split": groups that share costs, their balances and codes to pass on.
    pub group_tabs: super::controller::group_tabs::GroupTabsView,
    /// Together, "Pledges": the pledges paid in stages that this wallet follows.
    pub milestones: super::controller::milestones::MilestonesView,
    /// Offline allowances and payments, and relayed payments.
    pub offline: xcr_wallet::offline::OfflineView,
    /// Payments waiting for a connection: this wallet's and codes passed on for others.
    pub outbox: super::outbox::OutboxView,
    /// Family Accounts, as parent and as child.
    pub family: xcr_wallet::family::FamilyView,
    /// The vault guardian key.
    pub guardian: xcr_wallet::guardian::GuardianView,
    /// Alerts, contacts, envelopes and the duress PIN (the Safeguards screen).
    pub safety: xcr_wallet::wallet_safety::SafetyView,
    /// Heartbeat Legacy Split owner status, executor card, and finalized legacy gifts.
    pub legacy: LegacyView,
    /// Shamir `k`-of-`n` Guardian Share backup and recovery verification state.
    pub shamir: ShamirView,
    /// Cancellable sends: pending payments both ways, and the new-recipient threshold.
    pub cancellable: xcr_wallet::cancellable::CancellableView,
    /// Cash links this wallet made, and the one being claimed.
    pub cash_links: super::controller::cash_links::CashLinksView,
    /// Metered cheques this wallet wrote, and the one being cashed.
    pub metered: super::controller::metered::MeteredView,
    /// A dated pre-signed send being passed between its steps.
    pub presigned_later: super::controller::presigned_later::LaterView,
    /// Trading keys bound from this phone.
    pub trade_keys: super::controller::trade_keys::TradeKeysView,
    /// The tax report for the year being looked at. Cleared on lock.
    pub tax: super::controller::tax::TaxView,
    /// The scam shield, the co-pilot and the people this wallet looks after.
    pub shield: super::controller::safety::shield::ShieldView,
    /// Estate cards being handed over or brought together. Never saved.
    pub estate: super::controller::safety::estate::EstateView,
    /// Silent SOS: the owner's guardians (while opened with the duress PIN) and the people this
    /// wallet guards.
    pub sos: super::controller::safety::sos::SosView,
    /// Private balance, viewing keys (`FVK` / `IVK`), and Proof of Innocence (`InnocentPayment`).
    pub private_pool: super::controller::private_pool::PrivatePoolView,
    /// Account post-quantum key suite, rotation generation, and FORS escape key status.
    pub key_upgrade: super::controller::key_upgrade::KeyUpgradeView,
    /// Recurring subscriptions (`XCRSUBS2` local pull-free schedules + network recurring mandates).
    pub subscriptions: super::controller::subscriptions::SubscriptionsView,
    /// Shared accounts (`m`-of-`n` multisig) public key, policy, shares, and combined replies.
    pub multisig: super::controller::multisig::MultisigView,
    /// Watch-only (`xcrwatch1:`) descriptor & air-gapped offline signing state.
    pub cold_sign: super::controller::cold_sign::ColdSignView,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            initialized: false,
            locked: false,
            backup_confirmed: false,
            appearance: Appearance::System,
            hide_figures: false,
            network: Network::default_for_now(),
            address: Address::default(),
            short_address: String::new(),
            full_address_hex: String::new(),
            stealth_uri: String::new(),
            stealth_code: String::new(),
            handle: String::new(),
            device_bound: false,
            biometric: None,
            biometric_unlock: false,
            seed_outdated: false,
            wallet_move: WalletMove::Idle,
            ownership: OwnershipSnapshot::default(),
            balance: Amount::ZERO,
            vault: VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO),
            market: MarketSnapshot::default(),
            swaps: AtomicSwapSnapshot::default(),
            fiat: P2pFiatSnapshot::default(),
            trade_key_hex: String::new(),
            watch_key_hex: String::new(),
            home_node: Default::default(),
            lightning: Default::default(),
            online: false,
            endpoint: String::new(),
            epoch: 0,
            last_sync: None,
            busy: None,
            toast: None,
            undo: None,
            activity: VecDeque::new(),
            payments: Default::default(),
            merchant: Default::default(),
            tills: Default::default(),
            warranty: Default::default(),
            together: Default::default(),
            group_tabs: Default::default(),
            milestones: Default::default(),
            offline: Default::default(),
            outbox: Default::default(),
            family: Default::default(),
            guardian: Default::default(),
            safety: Default::default(),
            legacy: Default::default(),
            shamir: Default::default(),
            cancellable: Default::default(),
            cash_links: Default::default(),
            metered: Default::default(),
            presigned_later: Default::default(),
            trade_keys: Default::default(),
            tax: Default::default(),
            shield: Default::default(),
            estate: Default::default(),
            sos: Default::default(),
            private_pool: Default::default(),
            key_upgrade: Default::default(),
            subscriptions: Default::default(),
            multisig: Default::default(),
            cold_sign: Default::default(),
        }
    }
}

impl Snapshot {
    /// The wallet is set up, unlocked and ready to transact.
    pub fn ready(&self) -> bool {
        self.initialized && !self.locked
    }

    /// Funds held in the 24-hour Safety Vault (parked plus pending withdrawals).
    pub fn total_in_vault(&self) -> Amount {
        let pending = self
            .vault
            .pending
            .iter()
            .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount));
        self.vault.balance.saturating_add(pending)
    }

    /// XCR that can be spent right now.
    pub fn available(&self) -> Amount {
        self.balance
            .checked_sub(self.total_in_vault())
            .unwrap_or(Amount::ZERO)
    }

    /// XCR plus every asset valued at its market mid price.
    pub fn portfolio_value_bits(&self) -> u128 {
        let assets: u128 = self
            .market
            .assets
            .iter()
            .filter(|a| a.owner_balance > 0)
            .map(|a| {
                self.market
                    .mid_price_bits(&a.asset_id)
                    .map_or(0, |p| p.saturating_mul(u128::from(a.owner_balance)))
            })
            .fold(0u128, u128::saturating_add);
        self.balance.bits().saturating_add(assets)
    }

    /// Formats an amount, honouring the hide-figures toggle.
    pub fn show(&self, amount: Amount) -> String {
        super::format_xcr_bits(amount.bits(), self.hide_figures)
    }

    /// Open orders placed by this wallet.
    pub fn my_orders(&self) -> impl Iterator<Item = &super::market::OrderRow> {
        let me = self.address;
        self.market.orders.iter().filter(move |o| o.maker == me)
    }
}

/// An action a toast can undo at once, from the snackbar (`docs/DESIGN.md` §6: "with Undo where
/// an undo exists"). Each one only brings the person's own money back or closes what they just
/// opened, so it needs no review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undo {
    /// Cancels a payment still in its cancel window.
    CancelSend(Hash32),
    /// Cancels a metered cheque before anyone cashes it.
    CancelCheque(Hash32),
}

/// Light, dark, or follow the phone (the default, as both Apple and Google recommend).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    pub fn code(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => Self::System,
        }
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn shamir_and_wallet_move_debug_redact_secrets() {
        let outcome = ShamirCombineOutcome {
            matches_current_wallet: true,
            recovered_short_address: String::from("abcd1234"),
            recovery_words: String::from("abandon ability able secretshamirwords"),
        };
        let dbg_outcome = format!("{outcome:?}");
        assert!(dbg_outcome.contains("<redacted>"), "{dbg_outcome}");
        assert!(!dbg_outcome.contains("secretshamirwords"), "{dbg_outcome}");

        let view = ShamirView {
            shares: vec![ShamirShare {
                threshold: 2,
                total_shares: 3,
                index: 1,
                set_id: [0x11, 0x22, 0x33, 0x44],
                y: [0xA5; 32],
                mac_share: Some([0xB6; 4]),
            }],
            combined: Some(outcome),
        };
        let dbg_view = format!("{view:?}");
        assert!(dbg_view.contains("redacted"), "{dbg_view}");
        assert!(!dbg_view.contains("165"), "{dbg_view}");
        assert!(!dbg_view.contains("secretshamirwords"), "{dbg_view}");

        let mv = WalletMove::Ready {
            words: String::from("abandon ability able secretmovewords"),
            new_short: String::from("deadbeef"),
        };
        let dbg_mv = format!("{mv:?}");
        assert!(dbg_mv.contains("<redacted>"), "{dbg_mv}");
        assert!(dbg_mv.contains("deadbeef"), "{dbg_mv}");
        assert!(!dbg_mv.contains("secretmovewords"), "{dbg_mv}");
    }
}
