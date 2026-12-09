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

//! Guardian Shares: splitting the master seed into Shamir `k`-of-`n` shares, and combining
//! shares to check them or recover a wallet's words.

use xcr_crypto::os_random_32;
use xcr_sdk::{encode_mnemonic_24, split_secret_shamir};

use super::parse_and_combine_shamir_uris;
use crate::core::controller::{Worker, mutate, read};
use crate::core::state::{ShamirCombineOutcome, ShamirView};

impl Worker {
    pub(super) fn split_shamir_shares(&self, threshold: u8, total_shares: u8) {
        let Some(master) = self.master_seed() else {
            return;
        };
        match split_secret_shamir(&master, threshold, total_shares, &os_random_32()) {
            Ok(shares) => {
                mutate(&self.state, |st| st.shamir.shares = shares);
                self.ok(format!(
                    "Created {total_shares} Guardian Shares (any {threshold} recover wallet)."
                ));
            }
            Err(e) => self.fail(e.to_string()),
        }
    }

    /// Combines pasted shares and says whether they rebuild the wallet that is open.
    pub(super) fn combine_shamir_shares(&self, raw_shares: &str) {
        let Some(master) = self.master_seed() else {
            return;
        };
        match parse_and_combine_shamir_uris(raw_shares) {
            Ok((recovered, _)) => {
                let matches_current_wallet = *recovered.as_bytes() == master;
                let net = read(&self.state).network.profile();
                let recovered_short_address =
                    xcr_sdk::account_keypair(&xcr_sdk::network_seed(recovered.as_bytes(), net))
                        .address()
                        .short_hex();
                let recovery_words = encode_mnemonic_24(recovered.as_bytes());
                mutate(&self.state, |st| {
                    st.shamir.combined = Some(ShamirCombineOutcome {
                        matches_current_wallet,
                        recovered_short_address: recovered_short_address.clone(),
                        recovery_words,
                    });
                });
                if matches_current_wallet {
                    self.ok("Verified: these Guardian Shares reconstruct this wallet.");
                } else {
                    self.ok(format!(
                        "Guardian Shares combined into wallet {recovered_short_address}."
                    ));
                }
            }
            Err(e) => self.fail(e),
        }
    }

    pub(super) fn clear_shamir(&self) {
        mutate(&self.state, |st| st.shamir = ShamirView::default());
    }
}
