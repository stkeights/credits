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

//! Multisig accounts (`m`-of-`n`): create `xcrmsig1_` policies, sign member shares
//! (`xcrmsigshare1_`), and combine shares into an `xcrsigned2_` reply.

use xcr_wallet::cold_signing::cli_export_watch_pubkey_hex_with_seed;
use xcr_wallet::multisig_accounts::{
    cli_multisig_combine, cli_multisig_create, cli_multisig_sign_with_seed,
};

use super::snapshot::mutate_state;
use super::worker::{Worker, sentence};

/// Commands sent by the Multisig UI card.
#[derive(Debug)]
pub enum MultisigCommand {
    /// Loads this wallet's 66-hex public key so it can be added to a multisig policy.
    LoadMyKey,
    /// Creates an `m`-of-`n` multisig policy from a comma- or newline-separated list of 66-hex keys.
    CreatePolicy { threshold: u8, members_csv: String },
    /// Signs a cold transfer request as one member of `policy_uri` (review-gated).
    SignShare {
        policy_uri: String,
        request_text: String,
    },
    /// Combines member `xcrmsigshare1_` shares into an `xcrsigned2_` reply.
    CombineShares {
        policy_uri: String,
        shares_csv: String,
        unsigned_uri: String,
    },
}

/// Snapshot of multisig results shown in the UI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultisigView {
    pub my_pubkey_hex66: String,
    pub created_policy_uri: Option<String>,
    pub created_account_hex66: Option<String>,
    pub created_address: Option<String>,
    pub signed_share_uri: Option<String>,
    pub signed_review_lines: Vec<String>,
    pub combined_signed_uri: Option<String>,
    pub last_error: Option<String>,
}

impl Worker<'_> {
    pub(super) fn handle_multisig(&self, cmd: MultisigCommand) {
        match cmd {
            MultisigCommand::LoadMyKey => {
                let Some(seed) = self.seed_quiet() else {
                    return;
                };
                let (_, key_hex) = cli_export_watch_pubkey_hex_with_seed(&seed);
                mutate_state(self.state(), |st| {
                    st.multisig.my_pubkey_hex66 = key_hex;
                    st.multisig.last_error = None;
                });
            }
            MultisigCommand::CreatePolicy {
                threshold,
                members_csv,
            } => {
                let normalized = members_csv
                    .split([',', '\n', ' '])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(",");
                match cli_multisig_create(threshold, &normalized) {
                    Ok((policy_uri, account_hex, addr)) => {
                        mutate_state(self.state(), |st| {
                            st.multisig.created_policy_uri = Some(policy_uri);
                            st.multisig.created_account_hex66 = Some(account_hex);
                            st.multisig.created_address = Some(format!(
                                "address:{}",
                                xcr_primitives::Hash32(addr.0).to_hex()
                            ));
                            st.multisig.last_error = None;
                        });
                        self.ok("Created multisig policy and shared account address.");
                    }
                    Err(e) => {
                        let msg = sentence(&e.to_string());
                        mutate_state(self.state(), |st| {
                            st.multisig.last_error = Some(msg.clone())
                        });
                        self.fail(msg);
                    }
                }
            }
            MultisigCommand::SignShare {
                policy_uri,
                request_text,
            } => {
                let Some(seed) = self.seed() else {
                    return;
                };
                match cli_multisig_sign_with_seed(
                    &seed,
                    policy_uri.trim(),
                    request_text.trim(),
                    None,
                ) {
                    Ok((review, share_uri)) => {
                        let lines = review.lines();
                        mutate_state(self.state(), |st| {
                            st.multisig.signed_share_uri = Some(share_uri);
                            st.multisig.signed_review_lines = lines;
                            st.multisig.last_error = None;
                        });
                        self.ok("Signed multisig share. Pass it to the combiner.");
                    }
                    Err(e) => {
                        let msg = sentence(&e.to_string());
                        mutate_state(self.state(), |st| {
                            st.multisig.last_error = Some(msg.clone())
                        });
                        self.fail(msg);
                    }
                }
            }
            MultisigCommand::CombineShares {
                policy_uri,
                shares_csv,
                unsigned_uri,
            } => {
                let normalized = shares_csv
                    .split([',', '\n', ' '])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(",");
                match cli_multisig_combine(policy_uri.trim(), &normalized, unsigned_uri.trim()) {
                    Ok(signed_uri) => {
                        mutate_state(self.state(), |st| {
                            st.multisig.combined_signed_uri = Some(signed_uri);
                            st.multisig.last_error = None;
                        });
                        self.ok("Combined multisig shares into a signed transfer reply.");
                    }
                    Err(e) => {
                        let msg = sentence(&e.to_string());
                        mutate_state(self.state(), |st| {
                            st.multisig.last_error = Some(msg.clone())
                        });
                        self.fail(msg);
                    }
                }
            }
        }
    }
}
