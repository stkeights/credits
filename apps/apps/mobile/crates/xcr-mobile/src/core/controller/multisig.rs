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

//! Shared accounts (`m`-of-`n` post-quantum multisig) backed by
//! [`xcr_wallet::multisig_accounts`]: creating `xcrmsig1_` policies, reviewing & signing
//! member shares (`xcrmsigshare1_`), and combining `k` shares into a ready `xcrsigned2_` reply.

use xcr_wallet::multisig_accounts::{
    cli_multisig_combine, cli_multisig_create, cli_multisig_sign_with_seed,
};

use super::Worker;
use super::shared::mutate;

/// Snapshot view of shared-account (`m`-of-`n`) multisig keys and outputs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultisigView {
    /// This wallet's 66-hex hybrid public key to share with co-signers.
    pub my_signing_key_hex: String,
    /// Created policy: `(xcrmsig1_uri, watch_pubkey_hex, short_address)`.
    pub created_policy: Option<(String, String, String)>,
    /// Most recently signed member share (`xcrmsigshare1_…`).
    pub signed_share_uri: Option<String>,
    /// Most recently combined reply (`xcrsigned2_…`).
    pub combined_reply_uri: Option<String>,
}

/// Commands for Security › Shared accounts.
#[derive(Clone, Debug)]
pub enum MultisigCommand {
    CreatePolicy {
        threshold: u8,
        members_csv: String,
    },
    SignShare {
        policy_uri: String,
        request_text: String,
    },
    CombineShares {
        policy_uri: String,
        shares_csv: String,
        request_text: String,
    },
}

impl MultisigCommand {
    pub(super) fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::CreatePolicy { .. } => Some("Building shared account…"),
            Self::SignShare { .. } => Some("Signing your share…"),
            Self::CombineShares { .. } => Some("Combining signatures…"),
        }
    }
}

impl Worker {
    pub(super) fn handle_multisig(&self, cmd: MultisigCommand) {
        let Some(seed) = self.seed() else { return };
        match cmd {
            MultisigCommand::CreatePolicy {
                threshold,
                members_csv,
            } => match cli_multisig_create(threshold, &members_csv) {
                Ok((policy_uri, watch_hex, addr)) => {
                    let short_addr = addr.short_hex();
                    mutate(&self.state, |st| {
                        st.multisig.created_policy = Some((policy_uri, watch_hex, short_addr));
                    });
                    self.ok("Shared account policy created. Share it with every co-signer.");
                }
                Err(e) => self.fail(format!("Couldn't create shared account: {e}")),
            },
            MultisigCommand::SignShare {
                policy_uri,
                request_text,
            } => match cli_multisig_sign_with_seed(
                &seed,
                policy_uri.trim(),
                request_text.trim(),
                None,
            ) {
                Ok((_review, share_uri)) => {
                    mutate(&self.state, |st| {
                        st.multisig.signed_share_uri = Some(share_uri);
                    });
                    self.ok("Signed your share. Send it to whoever is combining signatures.");
                }
                Err(e) => self.fail(format!("Couldn't sign share: {e}")),
            },
            MultisigCommand::CombineShares {
                policy_uri,
                shares_csv,
                request_text,
            } => match cli_multisig_combine(
                policy_uri.trim(),
                shares_csv.trim(),
                request_text.trim(),
            ) {
                Ok(signed_uri) => {
                    mutate(&self.state, |st| {
                        st.multisig.combined_reply_uri = Some(signed_uri);
                    });
                    self.ok("Combined enough member signatures. Ready to broadcast.");
                }
                Err(e) => self.fail(format!("Couldn't combine shares: {e}")),
            },
        }
    }
}
