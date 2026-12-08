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

//! Wallet library (`xcr-wallet`) speaking `NodeRpcRequest` over UDP: what the desktop and
//! mobile apps, the gateway and `xcr-cli` all use to hold a wallet and talk to a node.
//!
//! Manages local sovereign seed files, syncs account nonces from a running `xcr-headless-node daemon`,
//! generates compact **672-byte 64-bit Logarithmic Bulletproofs (`BulletproofRange64`)**, and
//! submits 1-RTT `FastTransfer` payments.

pub mod atomic_swaps;
pub mod backup;
pub mod batch_fast_pay;
pub mod bolt11_swaps;
pub mod bundles;
pub mod burn_receipts;
pub mod cancellable;
pub mod cash_links;
pub mod cheques;
pub mod cold_signing;
pub mod community;
pub mod community_book;
pub mod cosigner_cancel;
pub mod credscript;
pub mod deeds;
pub mod deposit_filter;
pub mod drops;
pub mod duress_pin;
pub mod endorsements;
pub mod estate_seal;
pub mod family;
pub mod fiat_escrow;
pub mod free_transfers;
pub mod group_pledges;
pub mod group_tabs;
pub mod guardian;
pub mod handle_onboarding;
pub mod handles;
pub mod held_payments;
mod helpers;
pub mod htlc;
pub mod swap_schedule;
pub mod inheritance;
pub mod invoices;
pub mod key_change;
pub mod lanes;
pub mod merchant;
pub mod metered_cheques;
pub mod milestone_pledges;
pub mod multisig_accounts;
pub mod node_rpc;
pub mod offline;
pub mod oracle_feeds;
pub mod ownership_panel;
pub mod paychan;
pub mod payments;
pub mod payouts;
pub mod polls;
pub mod pools;
pub mod pq_wallet;
pub mod presigned;
pub mod private_default;
pub mod raw_lane_export;
pub mod recipient_shield;
pub mod restricted;
pub mod safe_send;
pub mod session_keys;
pub mod silent_sos;
pub mod stealth;
pub mod subscriptions;
pub mod tokens;
pub mod trading;
pub mod transfers;
pub mod vault;
pub mod vouchers;
pub mod wallet_file;
pub mod wallet_safety;
pub mod watch_only;

// xcr-rename: keep-begin (deprecated module shims; docs/NAMING_MIGRATION.md)
#[deprecated(since = "0.5.8", note = "renamed to `recipient_shield`")]
pub mod co_pilot {
    pub use crate::recipient_shield::*;
}

#[deprecated(since = "0.5.8", note = "renamed to `cosigner_cancel`")]
pub mod copilot_chain {
    pub use crate::cosigner_cancel::*;
}

#[deprecated(since = "0.5.8", note = "renamed to `metered_cheques`")]
pub mod metered_checks {
    pub use crate::metered_cheques::*;
}

#[deprecated(since = "0.5.8", note = "renamed to `handles`")]
pub mod names {
    pub use crate::handles::*;
}

#[deprecated(since = "0.5.8", note = "renamed to `inheritance`")]
pub mod legacy_cli {
    pub use crate::inheritance::*;
}

#[deprecated(since = "0.5.8", note = "renamed to `vault`")]
pub mod vault_cli {
    pub use crate::vault::*;
}

#[deprecated(since = "0.5.8", note = "split into `atomic_swaps` and `fiat_escrow`")]
pub mod swaps {
    #[allow(deprecated)]
    pub use crate::atomic_swaps::*;
    #[allow(deprecated)]
    pub use crate::fiat_escrow::*;
}

#[deprecated(since = "0.5.8", note = "split into `htlc`, `paychan`, and `cheques`")]
pub mod escrow {
    pub use crate::cheques::*;
    pub use crate::htlc::*;
    pub use crate::paychan::*;
}

#[deprecated(
    since = "0.5.8",
    note = "split into `oracle_feeds` and `free_transfers`"
)]
pub mod prices {
    pub use crate::free_transfers::*;
    pub use crate::oracle_feeds::*;
}

#[deprecated(since = "0.5.8", note = "split into `credscript` and `session_keys`")]
pub mod script_vaults {
    pub use crate::credscript::*;
    pub use crate::session_keys::*;
}

#[deprecated(
    since = "0.5.8",
    note = "split into `bolt11_swaps` and `raw_lane_export`"
)]
pub mod bitcoin_swaps {
    pub use crate::bolt11_swaps::*;
    pub use crate::raw_lane_export::*;
}
// xcr-rename: keep-end

mod release_probe;
pub use release_probe::release_probe;

/// Compile-time source corpus of `xcr-wallet` modules whose text is shown in Desktop and
/// Mobile UIs, allowing `xcr-ui` font-glyph tests to verify glyph coverage across repositories
/// without relative `../../` file paths. `const` emits zero bytes into release binaries.
#[doc(hidden)]
pub const CLI_UI_MESSAGE_SOURCES: &[(&str, &str)] = &[
    ("community.rs", include_str!("community.rs")),
    ("community_book.rs", include_str!("community_book.rs")),
    ("cancellable.rs", include_str!("cancellable.rs")),
    ("offline.rs", include_str!("offline.rs")),
    ("offline/view.rs", include_str!("offline/view.rs")),
    ("offline/book.rs", include_str!("offline/book.rs")),
    ("offline/actions.rs", include_str!("offline/actions.rs")),
    ("offline/payments.rs", include_str!("offline/payments.rs")),
    ("offline/network.rs", include_str!("offline/network.rs")),
    ("offline/relay.rs", include_str!("offline/relay.rs")),
    ("wallet_safety.rs", include_str!("wallet_safety.rs")),
    ("merchant.rs", include_str!("merchant.rs")),
    ("merchant/actions.rs", include_str!("merchant/actions.rs")),
    ("merchant/files.rs", include_str!("merchant/files.rs")),
    ("merchant/paying.rs", include_str!("merchant/paying.rs")),
    ("merchant/shop.rs", include_str!("merchant/shop.rs")),
    ("merchant/reserves.rs", include_str!("merchant/reserves.rs")),
    ("group_tabs.rs", include_str!("group_tabs.rs")),
    ("silent_sos.rs", include_str!("silent_sos.rs")),
    ("private_default.rs", include_str!("private_default.rs")),
    ("cold_signing.rs", include_str!("cold_signing.rs")),
    (
        "cold_signing/claims.rs",
        include_str!("cold_signing/claims.rs"),
    ),
    ("key_change.rs", include_str!("key_change.rs")),
];

pub use backup::*;
pub use batch_fast_pay::*;
pub use bolt11_swaps::*;
pub use bundles::*;
pub use burn_receipts::*;
pub use cheques::*;
pub use cold_signing::*;
pub use credscript::*;
pub use deeds::*;
pub use deposit_filter::cli_set_deposit_filter;
pub use drops::{
    cli_drop_claim, cli_drop_claim_with_seed, cli_drop_create, cli_drop_create_with_seed,
    cli_drop_reclaim, cli_drop_reclaim_with_seed,
};
pub use endorsements::*;
pub use free_transfers::*;
pub use group_pledges::*;
pub use handle_onboarding::*;
pub use handles::*;
pub use held_payments::*;
pub use htlc::*;
pub use swap_schedule::{CounterLock, SwapChain, refuse_unsafe_counter_lock};
pub use inheritance::{
    PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC, cli_export_presigned_heartbeats,
    cli_submit_due_presigned_heartbeat, decode_presigned_heartbeat_schedule,
    encode_presigned_heartbeat_schedule, select_due_presigned_heartbeat,
};
pub use invoices::*;
pub use lanes::*;
pub use metered_cheques::*;
pub use milestone_pledges::*;
pub use multisig_accounts::*;
pub use node_rpc::*;
pub use oracle_feeds::*;
pub use paychan::*;
pub use payouts::*;
pub use polls::*;
pub use pools::*;
pub use presigned::*;
pub use raw_lane_export::*;
pub use restricted::*;
pub use safe_send::*;
pub use session_keys::*;
pub use stealth::*;
pub use subscriptions::*;
pub use tokens::{
    cli_issue_token, cli_issue_token_with_seed, cli_list_tokens, cli_send_token,
    cli_send_token_with_seed,
};
pub use trading::*;
pub use transfers::*;
pub use vouchers::*;
pub use wallet_file::*;
pub use watch_only::*;
