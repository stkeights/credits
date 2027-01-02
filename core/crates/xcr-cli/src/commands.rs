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

//! One module per group of `xcr-cli` commands. `main` parses the arguments into `CliOpts` and
//! calls one `cmd_*` function here.

pub mod bolt11_swaps;
pub mod bundles;
pub mod burn_receipts;
pub mod cheques;
pub mod cold_signing;
pub mod credscript;
pub mod daily_limit;
pub mod deeds;
pub mod deposit_filter;
pub mod drops;
pub mod fiat_escrow;
pub mod free_transfers;
pub mod group_pledges;
pub mod guardian;
pub mod handles;
pub mod held_payments;
pub mod htlc;
pub mod inheritance;
pub mod key_change;
pub mod lanes;
pub mod metered_cheques;
pub mod milestone_pledges;
pub mod multisig;
pub mod node;
pub mod offline;
pub mod oracle_feeds;
pub mod pay;
pub mod paychan;
pub mod payouts;
pub mod polls;
pub mod pools;
pub mod presigned;
pub mod raw_lane_export;
pub mod records;
pub mod release;
pub mod restricted;
pub mod session_keys;
pub mod shielded_pool;
pub mod stage2;
pub mod stealth;
pub mod subscriptions;
pub mod tokens;
pub mod trading;
pub mod vault;
pub mod wallet;

/// Early command dispatcher for subcommands that accept dedicated flags or positional arguments
/// (`export-watch-key`, `import-watch-key`, `watch-balance`, `watch-tax-export`, `swap-maker`,
/// `mandate-create`, `mandate-pull`, `mandate-undo`, `mandate-cancel`, `mandate-list`,
/// `guardian`, and Stage-2 protocol / archival / revival commands).
pub(crate) fn main_command(args: &[String]) -> Option<i32> {
    wallet::main_command(args)
        .or_else(|| daily_limit::main_command(args))
        .or_else(|| bolt11_swaps::main_command(args))
        .or_else(|| subscriptions::main_command(args))
        .or_else(|| guardian::main_command(args))
        .or_else(|| stage2::main_command(args))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn main_command_routes_watch_swap_maker_and_mandate_subcommands() {
        // Unrelated commands return `None` so `main.rs` runs its standard `CliOpts` table.
        for other in ["status", "pay", "liquidity-add", "liquidity-remove", "swap"] {
            assert_eq!(main_command(&vec_args(&[other])), None);
        }

        // Stage C1 (`IFR-19` watch-only + `IFR-15` swap-maker) and Stage C2 (`IFR-18` mandates)
        // are all intercepted by `commands::main_command` (returning `Some(exit_code)` on bad flag).
        for routed in [
            "daily-limit",
            "export-watch-key",
            "import-watch-key",
            "watch-balance",
            "watch-tax-export",
            "swap-maker",
            "mandate-create",
            "mandate-pull",
            "mandate-undo",
            "mandate-cancel",
            "mandate-list",
            "guardian",
            "guardian-register",
            "guardian-status",
            "guardian-rotate",
            "guardian-authorize",
            "revive-account",
            "stableswap-pool",
            "pool-liquidity-curve",
            "stableswap",
            "batch-auction",
            "atomic-bundle",
            "agent-quota",
            "dtn-voucher",
            "htlc-claim-spv",
            "multisig-escape",
            "claim-cross-shard-receipt",
            "fee-market-4d",
            "legacy-revive",
            "register-extension-rollup",
            "submit-extension-batch-da",
        ] {
            assert!(
                main_command(&vec_args(&[routed, "--definitely-unknown-flag"])).is_some(),
                "`{routed}` was not intercepted by commands::main_command"
            );
        }
    }
}
