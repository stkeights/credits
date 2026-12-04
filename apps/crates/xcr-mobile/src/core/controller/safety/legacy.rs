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

//! Heartbeat Legacy Splits: saving and clearing the plan, the check-in, the Live Veto, the
//! Executor Card and claiming finalized gifts. The wallet-side logic is in
//! `xcr_cli::vault_and_legacy_cli`.

use xcr_cli::payments::PaymentsCtx;
use xcr_cli::vault_and_legacy_cli::{
    self, build_legacy_policy_from_specs, cancel_legacy_claim_with_seed, heartbeat_ping_with_seed,
    parse_legacy_recipient_specs, scan_and_optionally_claim_finalized_legacies_with_seed,
    set_legacy_policy_with_seed,
};
use xcr_types::Amount;

use super::view::alert;
use super::{EPOCHS_PER_DAY, LEGACY_GRACE_DAYS_RANGE, LEGACY_INACTIVITY_DAYS_RANGE};
use crate::core::controller::{Worker, fee, mutate, network_error, now_secs, read, receipt};

impl Worker {
    /// Saves a Legacy Split plan for `recipients_spec`, after checking both windows are in range.
    pub(super) fn save_legacy_policy(
        &self,
        recipients_spec: &str,
        inactivity_days: u64,
        grace_days: u64,
    ) {
        let Some(seed) = self.seed() else { return };
        let specs = match parse_legacy_recipient_specs(recipients_spec) {
            Ok(s) => s,
            Err(e) => return self.fail(e),
        };
        if !(LEGACY_INACTIVITY_DAYS_RANGE.0..=LEGACY_INACTIVITY_DAYS_RANGE.1)
            .contains(&inactivity_days)
        {
            return self.fail(format!(
                "Inactivity window must be between {} and {} days.",
                LEGACY_INACTIVITY_DAYS_RANGE.0, LEGACY_INACTIVITY_DAYS_RANGE.1
            ));
        }
        if !(LEGACY_GRACE_DAYS_RANGE.0..=LEGACY_GRACE_DAYS_RANGE.1).contains(&grace_days) {
            return self.fail(format!(
                "Live-veto grace window must be between {} and {} days.",
                LEGACY_GRACE_DAYS_RANGE.0, LEGACY_GRACE_DAYS_RANGE.1
            ));
        }
        if !self.spendable_check(fee()) {
            return;
        }
        let ep = self.endpoint();
        let policy = match build_legacy_policy_from_specs(
            &seed,
            None,
            &specs,
            inactivity_days.saturating_mul(EPOCHS_PER_DAY),
            grace_days.saturating_mul(EPOCHS_PER_DAY),
            0,
            ep,
        ) {
            Ok(p) => p,
            Err(e) => return self.fail(network_error(&e)),
        };
        match receipt(set_legacy_policy_with_seed(&seed, Some(policy), fee(), ep)) {
            Ok(_) => {
                self.sync_vault_and_legacy(&seed, ep);
                self.ok(
                    "Heartbeat Legacy Split saved. Beneficiaries are never informed while you are alive.",
                );
            }
            Err(e) => self.fail(format!("Couldn't save Legacy Split plan: {e}")),
        }
    }

    pub(super) fn clear_legacy_policy(&self) {
        let Some(seed) = self.seed() else { return };
        if !self.spendable_check(fee()) {
            return;
        }
        let ep = self.endpoint();
        match receipt(set_legacy_policy_with_seed(&seed, None, fee(), ep)) {
            Ok(_) => {
                self.sync_vault_and_legacy(&seed, ep);
                self.ok("Heartbeat Legacy Split plan cleared.");
            }
            Err(e) => self.fail(format!("Couldn't clear Legacy Split plan: {e}")),
        }
    }

    /// The owner's check-in, which restarts the inactivity window.
    pub(super) fn heartbeat_ping(&self) {
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        match receipt(heartbeat_ping_with_seed(&seed, ep)) {
            Ok(_) => {
                self.sync_vault_and_legacy(&seed, ep);
                self.ok("Heartbeat check-in recorded.");
            }
            Err(e) => self.fail(format!("Heartbeat check-in failed: {e}")),
        }
    }

    /// The Live Veto: stops a Legacy claim in its grace window, signing with this phone's
    /// guardian key if it is ready and with the owner's key otherwise.
    pub(super) fn cancel_legacy_claim(&self) {
        let Some(seed) = self.seed() else { return };
        let snap = read(&self.state);
        let data_dir = self.paths.data();
        let ep = self.endpoint();
        let net_tag = snap.network.tag();
        let ctx = PaymentsCtx {
            seed: Some(seed),
            node: ep,
            dir: &data_dir,
            network: net_tag,
            now_unix: now_secs(),
        };
        let use_guardian = self.guardian_ready_on_device(&ctx);
        let res = if use_guardian {
            match cancel_legacy_claim_with_seed(&seed, Some(&ctx), ep) {
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                    cancel_legacy_claim_with_seed(&seed, None, ep)
                }
                other => other,
            }
        } else {
            cancel_legacy_claim_with_seed(&seed, None, ep)
        };
        match receipt(res) {
            Ok(_) => {
                if use_guardian {
                    let _ = self.guardian_ready_on_device(&ctx);
                }
                self.sync_vault_and_legacy(&seed, ep);
                self.ok("Legacy claim vetoed. Your wallet remains active.");
            }
            Err(e) => self.fail(format!("Couldn't cancel Legacy claim: {e}")),
        }
    }

    pub(super) fn export_executor_card(&self) {
        let Some(seed) = self.seed() else { return };
        let (owner, card_uri) = vault_and_legacy_cli::export_executor_card(&seed);
        mutate(&self.state, |st| {
            st.legacy.executor_card = Some((owner, card_uri));
        });
    }

    pub(super) fn dismiss_executor_card(&self) {
        mutate(&self.state, |st| st.legacy.executor_card = None);
    }

    /// Finds finalized Legacy gifts addressed to this wallet, claims them and records each.
    pub(super) fn check_finalized_legacy_gifts(&self) {
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        match scan_and_optionally_claim_finalized_legacies_with_seed(&seed, None, true, ep) {
            Ok(mut found) => {
                // Strict "Never Inform While Alive" invariant: retain strictly finalized
                // distributions (`finalized_epoch > 0`), never unfinalized plans.
                found.retain(|g| g.finalized_epoch > 0);
                let mut claimed_total = Amount::ZERO;
                for g in &found {
                    if g.claimed && !g.claimed_amount.is_zero() {
                        claimed_total = claimed_total.saturating_add(g.claimed_amount);
                        self.books.current(&self.paths.data(), &self.state, |b| {
                            b.record(
                                &seed,
                                xcr_sdk::KIND_RECEIVED,
                                g.claimed_amount,
                                "Legacy gift",
                                &g.personal_note,
                            );
                        });
                        alert(&self.state, xcr_sdk::KIND_RECEIVED, g.claimed_amount);
                    }
                }
                let count = found.len();
                mutate(&self.state, |st| {
                    st.legacy.finalized_gifts = found;
                    st.legacy.scanned = true;
                });
                if count == 0 {
                    self.ok("No finalized Legacy gifts found for this wallet.");
                } else if !claimed_total.is_zero() {
                    let shown = read(&self.state).show(claimed_total);
                    self.ok(format!("Claimed {shown} from finalized Legacy gift(s)."));
                } else {
                    self.ok(format!("Found {count} finalized Legacy gift(s)."));
                }
            }
            Err(e) => self.fail(network_error(&e)),
        }
    }
}
