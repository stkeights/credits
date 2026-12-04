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

//! Guardian Share backups: splitting the wallet's master seed into Shamir shares, and putting
//! pasted shares back together.

use xcr_crypto::os_random_32;
use xcr_sdk::split_secret_shamir;

use crate::backend::{mutate_state, read_state, set_toast};

use super::handler::SafetyCtx;
use super::session::reconstruct_from_share_lines;

pub(super) fn split_shares(threshold: u8, total_shares: u8, ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let entropy = os_random_32();
    match split_secret_shamir(&wallet.master_seed, threshold, total_shares, &entropy) {
        Ok(shares) => {
            let cards: Vec<(u8, String, String)> = shares
                .iter()
                .map(|sh| (sh.index, sh.to_uri(), sh.format_guardian_card()))
                .collect();
            mutate_state(ctx.state, |st| {
                st.shamir.threshold = threshold;
                st.shamir.total_shares = total_shares;
                st.shamir.generated_shares = cards;
                set_toast(
                    st,
                    format!(
                        "Generated {total_shares} Guardian Share cards (any {threshold} reconstruct your wallet)."
                    ),
                    true,
                );
            });
        }
        Err(e) => ctx.toast(format!("Shamir split error: {e}"), false),
    }
}

/// Takes the generated cards and any reconstructed phrase off the screen. Works while locked.
pub(super) fn clear_shares(ctx: &SafetyCtx<'_>) {
    mutate_state(ctx.state, |st| {
        st.shamir.generated_shares.clear();
        st.shamir.reconstructed = None;
    });
}

/// Rebuilds the recovery phrase from pasted shares. Works while locked: that is when a wallet
/// is being recovered.
pub(super) fn combine_shares(raw_shares: &str, ctx: &SafetyCtx<'_>) {
    let mode = read_state(ctx.state).active_mode;
    match reconstruct_from_share_lines(raw_shares, mode) {
        Ok((short_addr, words)) => {
            mutate_state(ctx.state, |st| {
                st.shamir.reconstructed = Some((short_addr.clone(), words));
                set_toast(
                    st,
                    format!("Reconstructed 24-word recovery phrase for wallet {short_addr}."),
                    true,
                );
            });
        }
        Err(e) => {
            mutate_state(ctx.state, |st| {
                st.shamir.reconstructed = None;
                set_toast(st, format!("Shamir reconstruction failed: {e}"), false);
            });
        }
    }
}
