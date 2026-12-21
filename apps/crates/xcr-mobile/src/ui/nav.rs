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

//! Where the app can be: the five tabs, the screens pushed over them, and what a screen can
//! ask the shell to open.

use xcr_ui::Icon;

use super::{
    cold_sign, family, lightning, merchant, multisig, offline, onboarding, p2p, payments,
    private_pool, safety, together,
};

/// A screen inside the Trade tab, for deep links and screenshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeScreen {
    /// Best-price swap of tokens on Credits.
    Swap,
    /// Limit orders, the live book and your open orders.
    Orders,
    /// Several steps, all or nothing.
    Bundle,
    CoinOffers,
    MakeCoinOffer,
    MySwaps,
    BuyForCash,
    SellForCash,
    CashTrades,
}

/// The five destinations in the bottom bar (`docs/DESIGN.md` §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Home,
    Pay,
    Trade,
    Grow,
    You,
}

impl Tab {
    pub const ALL: [Tab; 5] = [Tab::Home, Tab::Pay, Tab::Trade, Tab::Grow, Tab::You];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Home => "Home",
            Tab::Pay => "Pay",
            Tab::Trade => "Trade",
            Tab::Grow => "Grow",
            Tab::You => "You",
        }
    }

    pub(super) fn icon(self) -> Icon {
        match self {
            Tab::Home => Icon::Home,
            Tab::Pay => Icon::Pay,
            Tab::Trade => Icon::Trade,
            Tab::Grow => Icon::Grow,
            Tab::You => Icon::You,
        }
    }
}

/// A screen pushed over a tab. Back pops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// All recent activity, grouped by day.
    Activity,
    /// Writing down the recovery phrase, then checking it by choosing words.
    Backup,
    /// The same secret as a metal plate of numbers to stamp, then checking three groups.
    Plate,
    /// One of the "More ways to pay" (which one is in the payments state).
    Payments,
    /// Your `@handle`.
    Handle,
    /// Held payments, group pledges, burn receipts and polls.
    Together,
    /// Deeds, endorsements and the deposit filter.
    Ownership,
    /// Family accounts and guardian keys: a home for them, not yet filled.
    Family,
    /// The security checkup, the safeguards grouped by what they are for, lock and recovery
    /// phrase.
    Security,
    /// One safeguard, opened from Security (which one is in the safety state).
    Safeguards,
    /// Network, sync and connection status.
    Connectivity,
    /// Appearance, hide balances, network.
    Settings,
    /// Open-source licences.
    Licences,
    /// Proving ownership to an exchange, tax records, the public address.
    Advanced,
    /// Paying and getting paid with no internet, and sending through someone else's connection.
    Offline,
    /// Payments waiting for a connection, sent by the phone itself (from Offline).
    Outbox,
    /// Your own computer as this phone's node, and the key it can earn into (from Settings).
    HomeNode,
    /// Receipts, refunds and exchange reserves: the merchant tools.
    Merchant,
    /// Paying a Lightning invoice with XCR through someone who has Lightning, and paying
    /// someone's for XCR (from Pay, or a scanned invoice or code).
    Lightning,
    /// Bitcoin, Ether, stablecoins and the other assets held on their own chains.
    OtherAssets,
    /// Everything on Home that needs the person, most urgent first ("See all").
    NeedsYou,
    /// A year's payments with prices, cost and gains, and the spreadsheet of them.
    TaxReport,
    /// The warranty cards this wallet holds, and checking one (from You).
    Warranties,
    /// Private balance: deposits, private spends, viewing keys, and clean-funds proofs.
    PrivatePool,
    /// Post-quantum account key suite, rotation, and FORS escape key (from Security).
    KeyUpgrade,
    /// Shared accounts (`m`-of-`n` multisig, from Security).
    Multisig,
    /// Watch-only audit (`xcrwatch1:`) and air-gapped offline signing (from Security).
    ColdSign,
}

impl Route {
    pub(super) fn tab(self) -> Tab {
        match self {
            Route::Activity | Route::Backup | Route::OtherAssets => Tab::Home,
            Route::NeedsYou => Tab::Home,
            Route::Payments
            | Route::Handle
            | Route::Offline
            | Route::Merchant
            | Route::PrivatePool => Tab::Pay,
            Route::Outbox => Tab::Pay,
            Route::Lightning => Tab::Pay,
            _ => Tab::You,
        }
    }
}

impl Route {
    /// Opened from more than one tab (the tax report: from You and from Activity), so it opens
    /// over the tab in use and Back returns to where the person came from.
    pub(super) fn over_any_tab(self) -> bool {
        matches!(self, Route::TaxReport)
    }
}

/// Where a screen asked to go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Go {
    Tab(Tab),
    Push(Route),
    Send,
    Receive,
    Swap,
    Scan,
    Payments(payments::Section),
    Trade(TradeScreen),
    /// Grow, on the Safety Vault.
    Vault,
    /// Together, on one of its sections.
    Together(together::Section),
    /// Family and recovery, on one of its sections.
    Family(family::Section),
    /// Security, on one safeguard (Back returns to Security).
    Safeguards(safety::Section),
    /// Pay, Cash links, on one of its parts.
    CashLinks(payments::CashMode),
    /// Pay, Metered cheques, on the payer's or the payee's side.
    Metered(payments::MeterMode),
}

/// Which Paste button asked for the clipboard.
pub(super) enum PasteTo {
    Send,
    P2p(p2p::PasteField),
    Challenge,
    Payments(payments::PasteField),
    EndorsementProof,
    Together(together::PasteField),
    Merchant(merchant::PasteField),
    Offline(offline::PasteField),
    Family(family::PasteField),
    Safety(safety::PasteField),
    /// The recipient box of a send on another chain.
    External,
    /// The code from your computer (Settings, Your computer).
    HomeNode,
    /// An invoice, an address, a payer's code or a payment proof (Pay, Lightning invoices).
    Lightning(lightning::PasteField),
    /// A warranty card to keep or check (You › Warranties).
    Warranty,
    /// Restoring a wallet: 24 words, metal plate code, or damaged-phrase address.
    Onboarding(onboarding::PasteField),
    /// Private balance fields (Pay › Private balance).
    PrivatePool(private_pool::PasteField),
    /// New recovery phrase for account key rotation (You › Security › Account keys).
    KeyUpgrade,
    /// Shared accounts (`m`-of-`n` multisig) fields.
    Multisig(multisig::PasteField),
    /// Watch-only and offline signing fields.
    ColdSign(cold_sign::PasteField),
}
