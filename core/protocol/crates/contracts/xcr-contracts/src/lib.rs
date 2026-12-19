// Frozen. A change here breaks the network.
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

//! Layer-1 contract rules for Credits (`XCR`): deterministic types, signing digests, and
//! signature checks with zero operating-system access.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod account_registration;
pub mod amm_pools;
pub mod atomic_swap_offers;
pub mod bundles;
pub mod burn_receipts;
pub mod cancellable_sends;
pub mod century_backup;
pub mod cheques;
pub mod consensus_tx;
pub mod cosigner_cancel;
pub mod credscript;
pub mod cross_shard;
pub mod deeds;
pub mod deposit_filter;
pub mod drops;
pub mod endorsements;
pub mod extension_rollup;
pub mod fee_sponsorship;
pub mod fiat_indexed_pay;
pub mod free_transfers;
pub mod gateway_interop;
pub mod group_pledges;
pub mod guardian_keys;
pub mod handles;
pub mod held_payments;
pub mod htlc;
pub mod inheritance;
pub mod key_rotation;
pub mod keys;
pub mod lanes;
pub mod metered_cheques;
pub mod milestone_pledges;
pub mod mnemonic;
pub mod multipart_qr;
pub mod offline_allowance;
pub mod oracle_feeds;
pub mod order_book;
pub mod paychan;
pub mod payment_uri;
pub mod polls;
pub mod recurring_mandates;
pub mod restricted_keys;
pub mod sealed_blobs;
pub mod session_keys;
pub mod shamir_codec;
pub mod smart_order_router;
pub mod token_payments;
pub mod tokens;
pub mod unified_address;
pub mod vault;
pub mod watch_uri;
pub mod wire;

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;

#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.7", note = "renamed to `cosigner_cancel`")]
pub mod cancel_copilot {
    pub use super::cosigner_cancel::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.7", note = "renamed to `cheques`")]
pub mod checks {
    pub use super::cheques::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.7", note = "split into `htlc` and `atomic_swap_offers`")]
pub mod htlc_offers {
    pub use super::atomic_swap_offers::*;
    pub use super::htlc::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.7", note = "renamed to `inheritance`")]
pub mod legacy {
    pub use super::inheritance::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.7",
    note = "split into `session_keys` and `fee_sponsorship`"
)]
pub mod limited_keys {
    pub use super::fee_sponsorship::*;
    pub use super::session_keys::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.7",
    note = "split into `amm_pools` and `smart_order_router`"
)]
pub mod liquidity_pools {
    pub use super::amm_pools::*;
    pub use super::smart_order_router::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.7", note = "renamed to `metered_cheques`")]
pub mod metered_checks {
    pub use super::metered_cheques::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.7", note = "renamed to `handles`")]
pub mod onchain_names {
    pub use super::handles::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.7",
    note = "split into `oracle_feeds` and `fiat_indexed_pay`"
)]
pub mod price_feeds {
    pub use super::fiat_indexed_pay::*;
    pub use super::oracle_feeds::*;
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.7",
    note = "renamed to `account_registration` (docs/NAMING_MIGRATION.md)"
)]
pub mod pocket_registration {
    pub use super::account_registration::*;
}
// xcr-rename: keep-end

#[cfg(test)]
pub(crate) const TEST_CHAIN: xcr_primitives::ChainDomain =
    xcr_primitives::ChainDomain::new("xcr-contracts-test", xcr_primitives::Hash32([0x9a; 32]));
