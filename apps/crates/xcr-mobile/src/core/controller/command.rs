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

use std::fmt;

use xcr_primitives::{Amount, Hash32};
use xcr_sdk::Recipient;

use super::home_node::HomeNodeCommand;
use super::lightning::LightningCommand;
use super::tills::TillsCommand;
use super::warranty::WarrantyCommand;
use super::{
    cancellable, cash_links, cold_sign, group_tabs, key_upgrade, metered, milestones, multisig,
    presigned_later, private_pool, safety, subscriptions, together, trade_keys,
};
use crate::core::net::Network;
use crate::core::state::Appearance;

/// Everything the UI can ask the wallet to do. Amounts are parsed and range-checked by the UI;
/// the controller re-checks balances before signing.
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
        min_out: u128,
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
        amount_in: u128,
        min_out: u128,
    },
    PlaceOrder {
        asset_id: Hash32,
        ticker: String,
        sell_asset: bool,
        units: u64,
        price_bits: u128,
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
    AcceptSwapOffer(Hash32),
    CancelSwapOffer(Hash32),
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
        mediator_key_hex: String,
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
    /// Private balance: deposits, private spends, withdrawals, viewing keys, clean-funds proofs.
    PrivatePool(private_pool::PrivatePoolCommand),
    /// Account key upgrades (`ML-DSA-87` / `SLH-DSA-256s`) and FORS escape keys.
    KeyUpgrade(key_upgrade::KeyUpgradeCommand),
    /// Recurring subscriptions (`XCRSUBS2` local pull-free schedules + network recurring mandates).
    Subscriptions(subscriptions::SubscriptionsCommand),
    /// Shared accounts (`m`-of-`n` multisig).
    Multisig(multisig::MultisigCommand),
    /// Watch-only audit (`xcrwatch1:`) and offline signing (`cold_sign`).
    ColdSign(cold_sign::ColdSignCommand),
}

impl fmt::Debug for Command {
    /// Passcodes, recovery phrases, and nested secret commands are redacted so they never reach logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateWallet { recovery_words, .. } => f
                .debug_struct("CreateWallet")
                .field("passcode", &"<redacted>")
                .field("has_recovery_words", &recovery_words.is_some())
                .finish(),
            Self::Unlock { .. } => f.write_str("Unlock { passcode: <redacted> }"),
            Self::UnlockWithBiometric => f.write_str("UnlockWithBiometric"),
            Self::EnableBiometric { .. } => f.write_str("EnableBiometric { passcode: <redacted> }"),
            Self::DisableBiometric => f.write_str("DisableBiometric"),
            Self::Lock => f.write_str("Lock"),
            Self::ConfirmBackup => f.write_str("ConfirmBackup"),
            Self::PrepareWalletMove { .. } => {
                f.write_str("PrepareWalletMove { passcode: <redacted> }")
            }
            Self::ConfirmWalletMove => f.write_str("ConfirmWalletMove"),
            Self::DismissWalletMove => f.write_str("DismissWalletMove"),
            Self::Ownership(_) => f.write_str("Ownership(..)"),
            Self::SetAppearance(a) => f.debug_tuple("SetAppearance").field(a).finish(),
            Self::SetHideFigures(v) => f.debug_tuple("SetHideFigures").field(v).finish(),
            Self::SetNetwork(n) => f.debug_tuple("SetNetwork").field(n).finish(),
            Self::Refresh => f.write_str("Refresh"),
            Self::AddNode { address } => {
                f.debug_struct("AddNode").field("address", address).finish()
            }
            Self::HomeNode(c) => f.debug_tuple("HomeNode").field(c).finish(),
            Self::Lightning(c) => f.debug_tuple("Lightning").field(c).finish(),
            Self::DismissToast => f.write_str("DismissToast"),
            Self::Notify { ok, .. } => f.debug_struct("Notify").field("ok", ok).finish(),
            Self::Send { to, amount, .. } => f
                .debug_struct("Send")
                .field("to", to)
                .field("amount", amount)
                .finish(),
            Self::SendAsset {
                asset_id,
                ticker,
                units,
                fee_in_asset,
                ..
            } => f
                .debug_struct("SendAsset")
                .field("asset_id", asset_id)
                .field("ticker", ticker)
                .field("units", units)
                .field("fee_in_asset", fee_in_asset)
                .finish(),
            Self::PayConverting {
                in_ticker,
                max_in_units,
                min_out,
                ..
            } => f
                .debug_struct("PayConverting")
                .field("in_ticker", in_ticker)
                .field("max_in_units", max_in_units)
                .field("min_out", min_out)
                .finish(),
            Self::RunBundle {
                steps,
                max_xcr_debit,
            } => f
                .debug_struct("RunBundle")
                .field("steps", &steps.len())
                .field("max_xcr_debit", max_xcr_debit)
                .finish(),
            Self::Swap {
                ticker,
                buy_asset,
                amount_in,
                min_out,
                ..
            } => f
                .debug_struct("Swap")
                .field("ticker", ticker)
                .field("buy_asset", buy_asset)
                .field("amount_in", amount_in)
                .field("min_out", min_out)
                .finish(),
            Self::PlaceOrder {
                ticker,
                sell_asset,
                units,
                price_bits,
                immediate_or_cancel,
                ..
            } => f
                .debug_struct("PlaceOrder")
                .field("ticker", ticker)
                .field("sell_asset", sell_asset)
                .field("units", units)
                .field("price_bits", price_bits)
                .field("immediate_or_cancel", immediate_or_cancel)
                .finish(),
            Self::CancelOrder { order_id } => f
                .debug_struct("CancelOrder")
                .field("order_id", order_id)
                .finish(),
            Self::AddLiquidity {
                ticker, xcr, units, ..
            } => f
                .debug_struct("AddLiquidity")
                .field("ticker", ticker)
                .field("xcr", xcr)
                .field("units", units)
                .finish(),
            Self::RemoveLiquidity {
                ticker, lp_shares, ..
            } => f
                .debug_struct("RemoveLiquidity")
                .field("ticker", ticker)
                .field("lp_shares", lp_shares)
                .finish(),
            Self::VaultDeposit(a) => f.debug_tuple("VaultDeposit").field(a).finish(),
            Self::VaultWithdraw(a) => f.debug_tuple("VaultWithdraw").field(a).finish(),
            Self::VaultUndo(id) => f.debug_tuple("VaultUndo").field(id).finish(),
            Self::ClaimHandle(h) => f.debug_tuple("ClaimHandle").field(h).finish(),
            Self::GetPracticeCoins => f.write_str("GetPracticeCoins"),
            Self::PostSwapOffer {
                counter_asset,
                xcr,
                timelock_secs,
                ..
            } => f
                .debug_struct("PostSwapOffer")
                .field("counter_asset", counter_asset)
                .field("xcr", xcr)
                .field("timelock_secs", timelock_secs)
                .finish(),
            Self::AcceptSwapOffer(id) => f.debug_tuple("AcceptSwapOffer").field(id).finish(),
            Self::CancelSwapOffer(id) => f.debug_tuple("CancelSwapOffer").field(id).finish(),
            Self::LockHtlc {
                xcr,
                hashlock,
                timelock_secs,
                ..
            } => f
                .debug_struct("LockHtlc")
                .field("xcr", xcr)
                .field("hashlock", hashlock)
                .field("timelock_secs", timelock_secs)
                .finish(),
            Self::RefundHtlc(id) => f.debug_tuple("RefundHtlc").field(id).finish(),
            Self::PostFiatOffer { rail, xcr, .. } => f
                .debug_struct("PostFiatOffer")
                .field("rail", rail)
                .field("xcr", xcr)
                .finish(),
            Self::LockFiatEscrow {
                trade, bond_pct, ..
            } => f
                .debug_struct("LockFiatTrade")
                .field("trade", trade)
                .field("bond_pct", bond_pct)
                .finish(),
            Self::ImportFiatTicket(_) => f.write_str("ImportFiatTicket(<redacted>)"),
            Self::FiatPaid(id) => f.debug_tuple("FiatPaid").field(id).finish(),
            Self::FiatRelease { vault_id, .. } => f
                .debug_struct("FiatRelease")
                .field("vault_id", vault_id)
                .field("buyer_cosig_hex", &"<redacted>")
                .finish(),
            Self::Payments(_) => f.write_str("Payments(..)"),
            Self::Merchant(_) => f.write_str("Merchant(..)"),
            Self::Tills(c) => f.debug_tuple("Tills").field(c).finish(),
            Self::Warranty(c) => f.debug_tuple("Warranty").field(c).finish(),
            Self::Together(c) => f.debug_tuple("Together").field(c).finish(),
            Self::GroupTabs(c) => f.debug_tuple("GroupTabs").field(c).finish(),
            Self::Milestones(c) => f.debug_tuple("Milestones").field(c).finish(),
            Self::Family(_) => f.write_str("Family(..)"),
            Self::Guardian(_) => f.write_str("Guardian(..)"),
            Self::Offline(_) => f.write_str("Offline(..)"),
            Self::Outbox(c) => f.debug_tuple("Outbox").field(c).finish(),
            Self::Safety(c) => f.debug_tuple("Safety").field(c).finish(),
            Self::Cancellable(c) => f.debug_tuple("Cancellable").field(c).finish(),
            Self::CashLinks(c) => f.debug_tuple("CashLinks").field(c).finish(),
            Self::Metered(c) => f.debug_tuple("Metered").field(c).finish(),
            Self::PresignedLater(c) => f.debug_tuple("PresignedLater").field(c).finish(),
            Self::TradeKeys(c) => f.debug_tuple("TradeKeys").field(c).finish(),
            Self::Tax(c) => f.debug_tuple("Tax").field(c).finish(),
            Self::PrivatePool(c) => f.debug_tuple("PrivatePool").field(c).finish(),
            Self::KeyUpgrade(c) => f.debug_tuple("KeyUpgrade").field(c).finish(),
            Self::Subscriptions(c) => f.debug_tuple("Subscriptions").field(c).finish(),
            Self::Multisig(c) => f.debug_tuple("Multisig").field(c).finish(),
            Self::ColdSign(c) => f.debug_tuple("ColdSign").field(c).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_debug_redacts_secrets() {
        let secret_pass = "super-secret-passcode-9981";
        let secret_words = "alpha bravo charlie delta echo foxtrot";
        let secret_pin = "847291";
        let secret_link = "xcr://claim#deadbeef0123456789";
        let secret_share = "xcrshare1_secretpayloaddata";
        let preimage = [0xab; 32];

        let samples = [
            format!(
                "{:?}",
                Command::CreateWallet {
                    passcode: secret_pass.into(),
                    recovery_words: Some(secret_words.into()),
                }
            ),
            format!(
                "{:?}",
                Command::Unlock {
                    passcode: secret_pass.into(),
                }
            ),
            format!(
                "{:?}",
                Command::EnableBiometric {
                    passcode: secret_pass.into(),
                }
            ),
            format!(
                "{:?}",
                Command::PrepareWalletMove {
                    passcode: secret_pass.into(),
                }
            ),
            format!(
                "{:?}",
                Command::Safety(safety::SafetyCommand::SetDuressPin {
                    passcode: secret_pass.into(),
                    pin: secret_pin.into(),
                    decoy_words: secret_words.into(),
                })
            ),
            format!(
                "{:?}",
                Command::Safety(safety::SafetyCommand::RemoveDuressPin {
                    passcode: secret_pass.into(),
                })
            ),
            format!(
                "{:?}",
                Command::Safety(safety::SafetyCommand::CombineShamirShares {
                    raw_shares: secret_share.into(),
                })
            ),
            format!(
                "{:?}",
                Command::CashLinks(cash_links::CashLinkCommand::Look(secret_link.into()))
            ),
            format!(
                "{:?}",
                Command::CashLinks(cash_links::CashLinkCommand::Claim {
                    link: secret_link.into(),
                    pin: secret_pin.into(),
                })
            ),
            format!(
                "{:?}",
                Command::Lightning(LightningCommand::Claim {
                    escrow_id: Hash32([1; 32]),
                    preimage,
                })
            ),
        ];

        for out in samples {
            assert!(!out.contains(secret_pass), "leaked passcode in {out}");
            assert!(!out.contains(secret_words), "leaked words in {out}");
            assert!(!out.contains(secret_pin), "leaked pin in {out}");
            assert!(!out.contains(secret_link), "leaked link in {out}");
            assert!(!out.contains(secret_share), "leaked share in {out}");
            assert!(!out.contains("171, 171"), "leaked preimage in {out}");
        }
    }
}
