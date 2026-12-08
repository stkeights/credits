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

//! [`Command`]: everything the UI can ask the wallet to do.

use xcr_primitives::{Amount, Hash32};
use xcr_sdk::Recipient;

use super::home_node::HomeNodeCommand;
use super::lightning::LightningCommand;
use super::tills::TillsCommand;
use super::warranty::WarrantyCommand;
use super::{
    cancellable, cash_links, group_tabs, metered, milestones, presigned_later, safety, together,
    trade_keys,
};
use crate::core::net::Network;
use crate::core::state::Appearance;

/// Everything the UI can ask the wallet to do. Amounts are parsed and range-checked by the UI;
/// the controller re-checks balances before signing.
#[derive(Debug)]
pub enum Command {
    CreateWallet {
        passcode: String,
        recovery_words: Option<String>,
    },
    Unlock {
        passcode: String,
    },
    /// Shows the system Face ID / fingerprint prompt and unlocks on success.
    UnlockWithBiometric,
    /// Checks the passcode, then keeps a copy of the seed behind biometrics.
    EnableBiometric {
        passcode: String,
    },
    DisableBiometric,
    Lock,
    ConfirmBackup,
    /// Makes (or reloads) the wallet that replaces one an earlier build made guessable, and
    /// shows its words. `passcode` must open the current wallet.
    PrepareWalletMove {
        passcode: String,
    },
    /// Moves the money to the prepared wallet and switches to it.
    ConfirmWalletMove,
    DismissWalletMove,
    /// Deeds, endorsements and the deposit filter (`xcr_wallet::ownership_panel`).
    Ownership(xcr_wallet::ownership_panel::OwnershipCommand),
    SetAppearance(Appearance),
    SetHideFigures(bool),
    SetNetwork(Network),
    Refresh,
    /// Adds a node the user typed to the current network's list of nodes.
    AddNode {
        address: String,
    },
    /// Your own computer as this phone's node (Settings, Your computer).
    HomeNode(HomeNodeCommand),
    /// Paying a Lightning invoice through someone who has Lightning, from either side.
    Lightning(LightningCommand),
    DismissToast,
    /// Shows a message from a part of the wallet that runs beside the controller (the
    /// other-chain engine), in the same place as every other message.
    Notify {
        text: String,
        ok: bool,
    },
    Send {
        to: Recipient,
        amount: Amount,
        memo: String,
    },
    SendAsset {
        asset_id: Hash32,
        ticker: String,
        to: String,
        units: u64,
        fee_in_asset: bool,
    },
    /// Pay `to` with up to `max_in_units` of one token, converted through the order book so
    /// they get exactly `min_out` XCR bits (`out_asset_id` = `None`) or at least `min_out`
    /// units of another token. See `controller/trade_plans.rs`.
    PayConverting {
        to: String,
        in_asset_id: Hash32,
        in_ticker: String,
        max_in_units: u64,
        out_asset_id: Option<Hash32>,
        min_out: u64,
    },
    /// Run up to 16 steps all-or-nothing, signed with `max_xcr_debit` from
    /// `xcr_sdk::check_bundle`. See `controller/trade_plans.rs`.
    RunBundle {
        steps: Vec<xcr_sdk::BundleStep>,
        max_xcr_debit: Amount,
    },
    Swap {
        asset_id: Hash32,
        ticker: String,
        buy_asset: bool,
        amount_in: u64,
        min_out: u64,
    },
    PlaceOrder {
        asset_id: Hash32,
        ticker: String,
        sell_asset: bool,
        units: u64,
        price_bits: u64,
        immediate_or_cancel: bool,
    },
    CancelOrder {
        order_id: Hash32,
    },
    AddLiquidity {
        asset_id: Hash32,
        ticker: String,
        xcr: Amount,
        units: u64,
    },
    RemoveLiquidity {
        asset_id: Hash32,
        ticker: String,
        lp_shares: u64,
    },
    VaultDeposit(Amount),
    VaultWithdraw(Amount),
    VaultUndo(u64),
    ClaimHandle(String),
    /// Asks the practice network for its 25 starter XCR again.
    GetPracticeCoins,

    // Cross-chain swaps (see `xcr_wallet::atomic_swaps`).
    /// Offer `xcr` for `counter_amount` of another chain's coin. Makes and saves the secret.
    PostSwapOffer {
        counter_asset: String,
        counter_amount: String,
        xcr: Amount,
        timelock_secs: u64,
    },
    /// Take an offer: lock `xcr` to its maker under the offer's hashlock.
    LockHtlc {
        recipient: String,
        xcr: Amount,
        hashlock: Hash32,
        timelock_secs: u64,
    },
    RefundHtlc(Hash32),

    // P2P fiat.
    PostFiatOffer {
        rail: String,
        fiat_amount: String,
        xcr: Amount,
    },
    /// Seller: lock the trade and bond with the buyer whose key is `buyer_key_hex`.
    LockFiatEscrow {
        buyer_key_hex: String,
        trade: Amount,
        bond_pct: u64,
        label: String,
    },
    /// Buyer: add the ticket the seller sent.
    ImportFiatTicket(String),
    /// Buyer: "I've paid". Signs the release; the signature is copied to send to the seller.
    FiatPaid(Hash32),
    /// Seller: the money arrived. Adds our signature and releases the XCR.
    FiatRelease {
        vault_id: Hash32,
        buyer_cosig_hex: String,
    },
    /// Limited keys, covered fees, pre-signed transfers, pay buttons and local-currency
    /// invoices (`xcr_wallet::payments`). Money-moving actions come here only after a review.
    Payments(xcr_wallet::payments::PaymentsAction),
    /// Receipts, travel-rule details, refunds and reserves checks (`xcr_wallet::merchant`).
    /// Money-moving actions come here only after a review.
    Merchant(xcr_wallet::merchant::MerchantAction),
    /// Tills: this device's name and number, and refunds from a till. A refund comes here
    /// only after a review.
    Tills(TillsCommand),
    /// Warranty cards: issuing one as a deed (only from the review sheet), keeping and
    /// checking a card's text, and the shop's void note.
    Warranty(WarrantyCommand),

    /// Held payments, group pledges, burn receipts and polls.
    Together(together::TogetherCommand),
    /// Groups that split shared costs. Actions that sign come here only after a review.
    GroupTabs(group_tabs::GroupTabCommand),
    /// Pledges paid in stages. Actions that sign come here only after a review.
    Milestones(milestones::MilestoneCommand),
    /// Family Accounts (`xcr_wallet::family`). Actions that sign come here only after a review.
    Family(xcr_wallet::family::FamilyAction),
    /// The vault guardian key (`xcr_wallet::guardian`).
    Guardian(xcr_wallet::guardian::GuardianAction),

    /// Offline allowances and payments, and payments passed on by someone else
    /// (`xcr_wallet::offline`). Money-moving actions come here only after a review.
    Offline(xcr_wallet::offline::OfflineAction),
    /// The outbox: keeping someone's code to pass on, sending what waits, Try again, Remove.
    Outbox(super::outbox::OutboxCommand),
    /// Alerts, contacts, check words, envelopes and the duress PIN.
    Safety(safety::SafetyCommand),
    /// Sending with a cancel window, cancelling, and the new-recipient threshold.
    Cancellable(cancellable::CancellableCommand),
    /// Cash links: money sent as a link, with a PIN told another way.
    CashLinks(cash_links::CashLinkCommand),
    /// Metered cheques: a ceiling, cashed for what a signed meter reading says.
    Metered(metered::MeteredCommand),
    /// Pre-signed sends with a date, and cancelling a lane's unsent ones up to a point.
    PresignedLater(presigned_later::LaterCommand),
    /// Trading keys: orders for one token inside an owner-set price band.
    TradeKeys(trade_keys::TradeKeyCommand),
    /// The tax report: working it out, the currency and method, and prices typed in.
    Tax(super::tax::TaxCommand),
}
