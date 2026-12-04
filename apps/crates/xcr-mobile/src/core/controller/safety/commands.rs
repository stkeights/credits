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

//! The command thread's router for [`SafetyCommand`]. The handlers are in the modules beside
//! this one, by topic.

use super::SafetyCommand;
use crate::core::controller::Worker;

impl Worker {
    pub(crate) fn handle_safety(&self, cmd: SafetyCommand) {
        match cmd {
            // Alerts, contacts, check words and envelopes (`view.rs`).
            SafetyCommand::Notebook(action) => self.notebook(action),

            // The duress PIN (`duress.rs`).
            SafetyCommand::SetDuressPin {
                passcode,
                pin,
                decoy_words,
            } => self.set_duress_pin(&passcode, &pin, &decoy_words),
            SafetyCommand::RemoveDuressPin { passcode } => self.remove_duress_pin(&passcode),

            // The Safety Vault (`vault.rs`).
            SafetyCommand::RefreshVaultAndLegacy => self.refresh_vault_and_legacy(),
            SafetyCommand::VaultDeposit {
                amount,
                timelock_ms,
            } => self.vault_deposit(amount, timelock_ms),
            SafetyCommand::VaultQueueWithdrawal {
                amount,
                destination,
            } => self.vault_queue_withdrawal(amount, &destination),
            SafetyCommand::VaultEmergencyCancel { withdrawal_id } => {
                self.vault_emergency_cancel(withdrawal_id)
            }

            // Heartbeat Legacy Splits (`legacy.rs`).
            SafetyCommand::SaveLegacyPolicy {
                recipients_spec,
                inactivity_days,
                grace_days,
            } => self.save_legacy_policy(&recipients_spec, inactivity_days, grace_days),
            SafetyCommand::ClearLegacyPolicy => self.clear_legacy_policy(),
            SafetyCommand::HeartbeatPing => self.heartbeat_ping(),
            SafetyCommand::CancelLegacyClaim => self.cancel_legacy_claim(),
            SafetyCommand::ExportExecutorCard => self.export_executor_card(),
            SafetyCommand::DismissExecutorCard => self.dismiss_executor_card(),
            SafetyCommand::CheckFinalizedLegacyGifts => self.check_finalized_legacy_gifts(),

            // Guardian Shares (`shamir.rs`).
            SafetyCommand::SplitShamirShares {
                threshold,
                total_shares,
            } => self.split_shamir_shares(threshold, total_shares),
            SafetyCommand::CombineShamirShares { raw_shares } => {
                self.combine_shamir_shares(&raw_shares)
            }
            SafetyCommand::ClearShamir => self.clear_shamir(),

            // The scam shield and the co-pilot (`shield.rs`).
            SafetyCommand::Shield(c) => self.handle_shield(c),

            // The estate seal (`estate.rs`).
            SafetyCommand::Estate(c) => self.handle_estate(c),

            // Silent SOS (`sos.rs`).
            SafetyCommand::Sos(c) => self.handle_sos(c),
        }
    }
}
