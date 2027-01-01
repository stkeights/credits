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

//! [`UserCommand`]: everything the UI can ask the background worker to do.

use xcr_primitives::{Amount, Hash32};

use super::snapshot::{ActiveNetworkMode, CpuPowerMode, ThemePreference};
use super::tills::TillsCommand;
use super::warranty::WarrantyCommand;
use super::{
    cancellable, cold_sign, group_tabs, key_rotation, milestones, multisig, ownership, together,
};
use super::{cash_links, metered, presigned_later, shielded_pool, subscriptions, trade_keys};
use super::{estate, shield, sos};

pub enum UserCommand {
    CreateOrSetupWallet {
        password: Option<String>,
        recovery_words: Option<String>,
    },
    UnlockWallet {
        password: String,
    },
    LockWallet,
    CompleteOnboarding {
        enable_earning: bool,
        arm_mainnet: bool,
    },
    SetEarningEnabled(bool),
    SetDarkMode(bool),
    SetThemePreference(ThemePreference),
    SetHighContrast(bool),
    SetReduceMotion(bool),
    /// Reloads persistent encrypted activity entries from `AccountBook` into the snapshot.
    RefreshActivityHistory,
    /// Something asked of the wallet's assets on other chains (`xcr_multichain::app`).
    External(xcr_multichain::app::Action),
    /// Shows a message from the other-chain engine where every other message shows.
    Notify {
        text: String,
        ok: bool,
    },
    SetHideFigures(bool),
    SetCpuPowerMode(CpuPowerMode),
    SetGpuBoostEnabled(bool),
    SetAutoUpdateEnabled(bool),
    CheckForUpdatesNow,
    ApplyUpdateAndRestart,
    SetActiveNetwork(ActiveNetworkMode),
    /// Adds a node the user typed (an IP address, port optional) to the active network's list.
    AddNode(String),
    SendSimplePayment {
        to: String,
        amount_str: String,
        memo: String,
    },
    ClaimHandle {
        handle: String,
    },
    CreateDrop {
        each_amount_str: String,
        claims: u16,
    },
    RedeemGiftOrHeldPayment {
        code_or_id: String,
    },
    VaultDeposit {
        amount_str: String,
    },
    VaultQueueWithdraw {
        amount_str: String,
    },
    VaultEmergencyUndo {
        id: u64,
    },
    /// Saves a tax CSV of this wallet's history on this network, for one UTC year or all.
    ExportTaxRecords {
        year: Option<i64>,
    },
    SelectExchangeAsset(Hash32),
    RefreshExchangeNow,
    ExecuteBestPriceSwap {
        asset_id: Hash32,
        ticker: String,
        is_buy_asset: bool,
        amount_in_bits_or_units: u128,
        min_out_units_or_bits: u128,
    },
    /// Pays `to` with up to `max_in_units` of one token, converted through the order book so
    /// they get exactly `min_out` XCR bits (`out_asset_id` = `None`) or at least `min_out` units
    /// of another token. Quoted with `xcr_sdk::quote_converting_payment` on the review screen.
    PayConverting {
        to: String,
        in_asset_id: Hash32,
        in_ticker: String,
        max_in_units: u64,
        out_asset_id: Option<Hash32>,
        min_out: u128,
    },
    /// Runs up to 16 steps all-or-nothing, signed with `max_xcr_debit` from
    /// `xcr_sdk::check_bundle` (see `crate::bundles`).
    RunBundle {
        steps: Vec<xcr_sdk::BundleStep>,
        max_xcr_debit: Amount,
    },
    PlaceLimitOrder {
        asset_id: Hash32,
        ticker: String,
        is_sell_asset: bool,
        units: u64,
        price_bits_per_unit: u128,
        immediate_or_cancel: bool,
    },
    CancelLimitOrder {
        order_id: Hash32,
    },
    ModifyPoolLiquidity {
        asset_id: Hash32,
        ticker: String,
        is_remove: bool,
        xcr_amount_str: String,
        units_or_lp_str: String,
    },
    /// Starts the spread bot, or gives a running one new limits: binds its trading key under
    /// `band`, which names the token.
    StartSpreadBot {
        half_spread_bps: u64,
        units_per_side: u64,
        max_xcr_str: String,
        band: xcr_sdk::TradeKeyBand,
    },
    /// Stops the spread bot and revokes its trading key.
    StopSpreadBot,
    LaunchAssetAndOptionalPool {
        ticker: String,
        total_supply: u64,
        pool_xcr_str: String,
        pool_units: u64,
    },
    PostCrossChainOffer {
        counter_asset: String,
        counter_amount: String,
        xcr_amount_str: String,
        timelock_secs: u64,
    },
    AcceptSwapOffer {
        offer_id: Hash32,
    },
    CancelSwapOffer {
        offer_id: Hash32,
    },
    LockCrossChainHtlc {
        recipient: String,
        xcr_amount_str: String,
        hashlock: Hash32,
        timelock_secs: u64,
    },
    ClaimCrossChainHtlc {
        escrow_hex: String,
        preimage_hex: String,
    },
    RefundCrossChainHtlc {
        escrow_id: Hash32,
    },
    ProbeBitcoinP2wshAddress {
        address: String,
        expected_sats: Option<u64>,
    },
    PostP2pFiatOffer {
        fiat_rail_code: String,
        fiat_amount_str: String,
        xcr_amount_str: String,
    },
    LockP2pFiatEscrow {
        buyer_pubkey_hex66: String,
        mediator_pubkey_hex66: String,
        trade_xcr_str: String,
        bond_pct: u64,
        fiat_label: String,
    },
    ImportP2pFiatTicket {
        ticket: String,
    },
    BuyerSignFiatSent {
        vault_id: Hash32,
    },
    SellerReleaseFiatEscrow {
        vault_id: Hash32,
        buyer_cosig_hex: String,
    },
    SendNativeCurrency {
        asset_id: Hash32,
        ticker: String,
        recipient: String,
        units: u64,
        fee_in_token: bool,
    },
    /// Makes (or reloads) the replacement wallet and shows its words. `password` must open the
    /// current wallet file; the new one is encrypted with it.
    PrepareWalletMove {
        password: String,
    },
    /// Moves the money to the prepared wallet and switches to it.
    ConfirmWalletMove,
    DismissWalletMove,
    /// The person picked every word of the recovery phrase check correctly.
    ConfirmPhraseChecked,
    /// The person read back every group of the metal plate check correctly.
    ConfirmPlateChecked,
    /// Adds a password to the open wallet (`current` is `None` when it has none) or changes it.
    ChangeWalletPassword {
        current: Option<String>,
        new: String,
    },
    /// Deeds, endorsements and the deposit filter.
    Ownership(ownership::OwnershipCommand),
    /// Group pledges, polls, burn receipts and held payments.
    Together(together::TogetherCommand),
    /// Splitting shared costs with friends (Together, "Split costs").
    GroupTabs(group_tabs::GroupTabCommand),
    /// Pledges paid in stages: open, back, look up, veto. Signing ones arrive after the review.
    Milestones(milestones::MilestoneCommand),
    /// Cash links with a PIN told separately. Making one arrives after the review.
    CashLinks(cash_links::CashLinkCommand),
    /// Metered cheques, as payer and as payee. Signing ones arrive after the review.
    Metered(metered::MeteredCommand),
    /// Limited keys that may only trade inside a price band.
    TradeKeys(trade_keys::TradeKeyCommand),
    /// The tax report: working it out, the currency and method, prices typed in, saving it.
    Tax(super::tax::TaxCommand),
    /// Pre-signed sends with a "can be sent from" date, and cancelling a lane.
    PresignedLater(presigned_later::LaterCommand),
    /// Sending with a cancel window, cancelling, and the new-recipient threshold.
    Cancellable(cancellable::CancellableCommand),
    /// The scam shield and the co-pilot. Signing ones arrive after the review.
    Shield(shield::ShieldCommand),
    /// Estate cards, owner and heir. Making cards and claiming arrive after the review.
    Estate(estate::EstateCommand),
    /// Silent SOS, owner and guardian. Signing ones arrive after the review.
    Sos(sos::SosCommand),
    ShutdownAll,
    /// Limited keys, covered fees, pre-signed transfers, pay buttons and local-currency invoices
    /// (`payments_tab`). Money-moving actions arrive here only after the review dialog.
    Payments(xcr_wallet::payments::PaymentsAction),
    /// Offline and relayed payments (`offline_tab`). Money-moving actions arrive here only
    /// after the review dialog.
    Offline(xcr_wallet::offline::OfflineAction),
    /// The outbox (`outbox_tab`): keeping someone's code to pass on, sending what waits, Try
    /// again, Remove.
    Outbox(super::outbox::OutboxCommand),
    /// Lightning invoices (`lightning_tab`): locking XCR for an invoice, checking a payer's
    /// lock, claiming with the payment proof, taking an unclaimed lock back. Locks and claims
    /// arrive here only after the review dialog.
    Lightning(super::lightning::LightningCommand),
    /// Use this computer from your phone (`phone_link_tab`): the node's port, and rewards to a
    /// phone's wallet after the person agreed on the card.
    HomeNode(super::home_node::HomeNodeCommand),
    /// Family Accounts (`family_tab`). Actions that sign arrive only after the review dialog.
    Family(xcr_wallet::family::FamilyAction),
    /// The vault guardian key (`family_tab`).
    Guardian(xcr_wallet::guardian::GuardianAction),
    /// Alerts, contacts, check words, envelopes and the duress PIN (`safety_tab`).
    Safety(crate::safety_tab::SafetyCommand),
    /// Receipts, travel-rule details, refunds and reserves checks (`merchant_tab`).
    /// Money-moving actions arrive here only after the review dialog.
    Merchant(xcr_wallet::merchant::MerchantAction),
    /// Tills (`tills_tab`): this computer's name and number, and refunds from a till. A
    /// refund arrives here only after the review dialog.
    Tills(TillsCommand),
    /// Warranty cards (`warranty_tab`): issuing one as a deed (only after the review dialog),
    /// keeping and checking a card's text, and the shop's void note.
    Warranty(WarrantyCommand),
    /// Post-quantum shielded pool operations (Pay, Private pool).
    ShieldedPool(shielded_pool::ShieldedPoolCommand),
    /// Post-quantum account key rotation and FORS escape key registration.
    KeyRotation(key_rotation::KeyRotationCommand),
    /// Multisig accounts (`m`-of-`n`) creation, signing, and combining.
    Multisig(multisig::MultisigCommand),
    /// Air-gapped cold signing and watch-only descriptors (`xcrwatch1:`).
    ColdSign(cold_sign::ColdSignCommand),
    /// Local pull-free subscriptions (`XCRSUBS1`) and recurring pull mandates.
    Subscriptions(subscriptions::SubscriptionsCommand),
    /// Everyday Pocket daily spending limit (`<wallet>.dailylimit`) with 24-hour raise cooldown.
    DailyLimit(crate::daily_limit_card::DailyLimitCommand),
}
