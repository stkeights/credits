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

//! Non-blocking background node controller, `XCRENC01` keystore manager, and async RPC worker.
//!
//! [`DesktopController`] (`controller`) loads the wallet at startup and spawns the worker
//! threads. The command worker (`dispatch`) hands each [`UserCommand`] to the module for its
//! topic; the poller (`poller`) keeps the [`UiSnapshot`] (`snapshot`) in step with the network.

// What the UI sees and sends.
mod command;
mod display;
mod snapshot;

// Startup and the worker threads.
/// What a decoy session may change for the whole app, kept and put back at lock.
mod app_wide;
mod controller;
mod dispatch;
mod node_supervisor;
mod poller;
mod rpc_pool;
/// The wallet one poller tick works for, read once.
mod tick_wallet;
mod updates;

// The wallet itself: its identity per network and its files.
mod history;
mod password_ops;
mod persist;
mod phrase_check;
mod session;

// Command handlers, by topic.
mod dex_ops;
mod fiat_ops;
mod keystore_ops;
mod pay_ops;
mod settings_ops;
mod spread_bot;
mod swap_ops;
// What the network says about a trade, in the app's words.
mod trade_words;
// Commands the tabs carry out themselves (`payments_tab`, `safety_tab`, ...).
mod tab_ops;
// Converting payments and bundles: their command handlers (`backend/trade_plans.rs`).
mod trade_plans;
mod vault_ops;
mod wallet_move_ops;

/// Group pledges, polls, burn receipts and held payments (the Together tab).
pub mod cancellable;
/// Cash links: money anyone with the link and its PIN can claim (Pay, More ways to pay).
pub mod cash_links;
/// Air-gapped cold signing and watch-only descriptors (Security, Keys and cold sign).
pub mod cold_sign;
/// Estate cards for the owner and the heirs (Security and recovery, beside Legacy).
pub mod estate;
/// Other chains: the `xcr_multichain` engine and keeping it in step with the wallet.
pub mod external;
/// Splitting shared costs with friends (Together, "Split costs").
pub mod group_tabs;
/// Use this computer from your phone: the node's fixed port, the code a phone reads, and
/// rewards to a phone's wallet (Node).
pub mod home_node;
/// Post-quantum account key rotation and FORS escape key registration (Security, Keys and cold sign).
pub mod key_rotation;
/// Paying a Lightning invoice with XCR through someone who has Lightning (Pay, More).
pub mod lightning;
/// Metered cheques: pay as a meter reading comes in, up to a cap (Pay, More ways to pay).
pub mod metered;
/// Pledges paid in stages that their backers can stop (Together).
pub mod milestones;
/// Multisig accounts (`m`-of-`n`) policy creation, signing, and share combining.
pub mod multisig;
/// Payments waiting for a connection, sent once the app reaches the network (Node).
pub mod outbox;
/// Deeds, endorsements and the deposit filter (`ownership::OwnershipCommand`).
pub mod ownership;
/// Pre-signed sends that can only go out from a date, and cancelling a lane (Pay).
pub mod presigned_later;
/// The scam shield and the co-pilot, both sides (Security and recovery).
pub mod shield;
/// Post-quantum shielded pool: deposits, private spends, viewing keys, and Proof of Innocence.
pub mod shielded_pool;
/// Silent SOS: the duress PIN owner's guardians, and the guardian's side (Security and recovery).
pub mod sos;
/// Recurring schedules (`XCRSUBS1`) and bounded recurring pull mandates (Pay, More).
pub mod subscriptions;
/// The tax report: a year's payments with prices, cost and gains (Activity, Tax report).
pub mod tax;
/// Tills: this computer's name and number, and refunds from a till (Pay, Request).
pub mod tills;
pub mod together;
/// Limited keys that may only trade, inside a price band (Pay, More ways to pay).
pub mod trade_keys;
/// Where wallet requests go: Desktop's own node once it has caught up, else the fallback.
mod wallet_route;
/// Warranty cards issued as deeds, kept, checked and voided (Pay, Request; Activity).
pub mod warranty;
/// What the newer command handlers share on the command thread.
mod worker;

#[cfg(test)]
mod checkup_decoy_tests;
#[cfg(test)]
mod lightning_tests;
#[cfg(test)]
mod mask_tests;
#[cfg(test)]
mod outbox_tests;
#[cfg(test)]
mod password_tests;
#[cfg(test)]
mod pay_link_decoy_tests;
#[cfg(test)]
mod test_app;
#[cfg(test)]
mod tick_tests;

/// Tests that open a decoy session, switch network or arm core's guards change process-wide
/// state (the decoy session, core's network and armed wallet): they hold this while they run.
#[cfg(test)]
pub(crate) fn guards_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// Seed nodes have one home: `xcr_consensus`.

/// The unlocked wallet: its master seed and the seed for the network in use. Every key that
/// signs, receives or shows an address comes from the network's seed, so a payment made on the
/// practice network can't be replayed on mainnet.
pub use xcr_sdk::UnlockedSeed;

pub(crate) use app_wide::{AppWide, app_wide_now};
pub use command::UserCommand;
pub use controller::{DesktopController, default_app_data_dir};
pub use display::{
    coarse_span, format_utc_moment, format_vault_remaining, mainnet_opens_in, mainnet_opens_text,
    mask_figures_in_line, vault_unlock_progress,
};
pub(crate) use history::record_in_book;
pub use password_ops::{MIN_PASSWORD_LEN, PasswordRefusal};
pub(crate) use persist::format_settings_body;
pub use rpc_pool::{PollerRpcPool, rpc_call_prefer_primary_pooled};
#[cfg(test)]
pub use snapshot::NodeTelemetryExtra;
pub use snapshot::{
    ActiveNetworkMode, CpuPowerMode, SharedUiState, ThemePreference, UiSnapshot, Undo, WalletMove,
};
pub(crate) use snapshot::{mutate_state, read_state, set_toast};
pub(crate) use vault_ops::{
    probe_device_wots_guardian, refresh_vault_and_legacy_from_node, submit_vault_queue_withdraw,
};
pub use wallet_move_ops::wallet_move_blocker;
pub(crate) use wallet_route::{fallback_rpc_endpoint, wallet_rpc_endpoint};

// For the child modules that reach these through `super::`.
use dex_ops::refresh_exchange_snapshot;
use dispatch::CommandCtx;
