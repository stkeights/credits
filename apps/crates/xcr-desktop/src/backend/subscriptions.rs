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

//! Subscriptions (`XCRSUBS1` local pull-free schedules) and bounded recurring pull mandates
//! backed by `xcr_sdk::SubscriptionBook` and `xcr_wallet::subscriptions`.

use std::path::PathBuf;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{SubscriptionBook, SubscriptionMandate};
use xcr_wallet::subscriptions::{
    cli_cancel_recurring_mandate_with_seed, cli_create_recurring_mandate_with_seed,
    cli_list_recurring_mandates, cli_pull_recurring_mandate_with_seed,
    cli_undo_recurring_mandate_pull_with_seed,
};

use super::snapshot::mutate_state;
use super::worker::{Worker, network_error, now_secs, sentence};

/// Commands sent by the Subscriptions & Mandates UI card.
#[derive(Debug)]
pub enum SubscriptionsCommand {
    /// Reloads encrypted local schedules and queries active recurring mandates from the node.
    Refresh,
    /// Adds a local pull-free recurring schedule to the encrypted `XCRSUBS1` book.
    AddLocalSchedule {
        label: String,
        recipient: String,
        amount_str: String,
        interval_days: u64,
    },
    /// Cancels a local schedule by ID.
    CancelLocalSchedule { id: u64 },
    /// Opens a bounded recurring mandate authorizing `payee` to pull up to `max_amount_str`
    /// per period with a payer undo window (review-gated).
    CreateMandate {
        payee: String,
        max_amount_str: String,
        period_days: u64,
        duration_days: u64,
        undo_hours: u64,
    },
    /// Pulls an installment as the authorized payee (review-gated).
    PullMandate {
        mandate_id_hex: String,
        amount_str: String,
    },
    /// Undoes the latest pending pull within its undo window as the payer (review-gated).
    UndoPull { mandate_id_hex: String },
    /// Cancels a recurring mandate outright and reclaims its deposit bond (review-gated).
    CancelMandate { mandate_id_hex: String },
}

/// One network recurring mandate row shown in the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringMandateRow {
    pub mandate_id_hex: String,
    pub payer: Address,
    pub payee: Address,
    pub max_amount_per_period: Amount,
    pub period_secs: u64,
    pub expires_unix: u64,
    pub undo_window_secs: u64,
    pub deposit_bond: Amount,
    pub pending_pull: Option<(Amount, u64)>,
    pub active: bool,
}

/// Snapshot of local schedules and network recurring mandates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionsView {
    pub loaded: bool,
    pub local_schedules: Vec<SubscriptionMandate>,
    pub mandates: Vec<RecurringMandateRow>,
    pub last_error: Option<String>,
}

fn subs_book_path(worker: &Worker<'_>) -> PathBuf {
    worker.data().join(format!(
        "subs-{}-{}.dat",
        worker.address().short_hex(),
        worker.net_tag()
    ))
}

fn fresh_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    xcr_crypto::os_random_fill(&mut salt);
    salt
}

impl Worker<'_> {
    pub(super) fn handle_subscriptions(&self, cmd: SubscriptionsCommand) {
        let Some(seed) = self.seed() else {
            return;
        };
        let path = subs_book_path(self);
        let endpoint = self.endpoint();

        match cmd {
            SubscriptionsCommand::Refresh => {
                let local = SubscriptionBook::load_checked(&path, &seed)
                    .map(|b| b.mandates().to_vec())
                    .unwrap_or_default();
                let addr_str = format!("address:{}", Hash32(self.address().0).to_hex());
                match cli_list_recurring_mandates(&addr_str, endpoint) {
                    Ok(NodeRpcResponse::RecurringMandateList { mandates, .. }) => {
                        let rows = mandates
                            .into_iter()
                            .map(
                                |(
                                    id,
                                    payer,
                                    payee,
                                    max_amt,
                                    period_secs,
                                    expires_unix,
                                    undo_window_secs,
                                    deposit_bond,
                                    _last_pull,
                                    pending,
                                    active,
                                )| RecurringMandateRow {
                                    mandate_id_hex: id.to_hex(),
                                    payer,
                                    payee,
                                    max_amount_per_period: max_amt,
                                    period_secs,
                                    expires_unix,
                                    undo_window_secs,
                                    deposit_bond,
                                    pending_pull: pending.map(|(_, amt, unlock)| (amt, unlock)),
                                    active,
                                },
                            )
                            .collect();
                        mutate_state(self.state(), |st| {
                            st.subscriptions.loaded = true;
                            st.subscriptions.local_schedules = local;
                            st.subscriptions.mandates = rows;
                            st.subscriptions.last_error = None;
                        });
                    }
                    Ok(NodeRpcResponse::Error(e)) => {
                        let msg = sentence(&e);
                        mutate_state(self.state(), |st| {
                            st.subscriptions.loaded = true;
                            st.subscriptions.local_schedules = local;
                            st.subscriptions.last_error = Some(msg);
                        });
                    }
                    Ok(_) => {
                        mutate_state(self.state(), |st| {
                            st.subscriptions.loaded = true;
                            st.subscriptions.local_schedules = local;
                        });
                    }
                    Err(e) => {
                        let msg = network_error(&e);
                        mutate_state(self.state(), |st| {
                            st.subscriptions.loaded = true;
                            st.subscriptions.local_schedules = local;
                            st.subscriptions.last_error = Some(msg);
                        });
                    }
                }
            }
            SubscriptionsCommand::AddLocalSchedule {
                label,
                recipient,
                amount_str,
                interval_days,
            } => {
                let label = label.trim();
                let recipient = recipient.trim();
                if label.is_empty() || recipient.is_empty() {
                    self.fail("Enter a label and recipient.");
                    return;
                }
                let Some(amount) =
                    xcr_sdk::parse_decimal_xcr(amount_str.trim()).filter(|a| !a.is_zero())
                else {
                    self.fail("Enter an amount greater than zero.");
                    return;
                };
                let interval_secs = interval_days.clamp(1, 365).saturating_mul(86_400);
                let mut book = match SubscriptionBook::load_checked(&path, &seed) {
                    Ok(b) => b,
                    Err(e) => {
                        self.fail(format!("Could not read local subscriptions: {e}"));
                        return;
                    }
                };
                book.add_mandate(label, recipient, amount, interval_secs, now_secs());
                if let Err(e) = book.save(&path, &seed) {
                    self.fail(format!("Could not save local subscriptions: {e}"));
                    return;
                }
                mutate_state(self.state(), |st| {
                    st.subscriptions.loaded = true;
                    st.subscriptions.local_schedules = book.mandates().to_vec();
                    st.subscriptions.last_error = None;
                });
                self.ok(format!("Saved recurring schedule for {label}."));
            }
            SubscriptionsCommand::CancelLocalSchedule { id } => {
                let mut book = match SubscriptionBook::load_checked(&path, &seed) {
                    Ok(b) => b,
                    Err(e) => {
                        self.fail(format!("Could not read local subscriptions: {e}"));
                        return;
                    }
                };
                if !book.cancel(id) {
                    self.fail("That schedule was not found.");
                    return;
                }
                if let Err(e) = book.save(&path, &seed) {
                    self.fail(format!("Could not save local subscriptions: {e}"));
                    return;
                }
                mutate_state(self.state(), |st| {
                    st.subscriptions.local_schedules = book.mandates().to_vec();
                });
                self.ok("Cancelled recurring schedule.");
            }
            SubscriptionsCommand::CreateMandate {
                payee,
                max_amount_str,
                period_days,
                duration_days,
                undo_hours,
            } => {
                let Some(max_amt) =
                    xcr_sdk::parse_decimal_xcr(max_amount_str.trim()).filter(|a| !a.is_zero())
                else {
                    self.fail("Enter a maximum amount per period greater than zero.");
                    return;
                };
                let salt = fresh_salt();
                let period_secs = period_days.clamp(1, 365).saturating_mul(86_400);
                let expires_unix =
                    now_secs().saturating_add(duration_days.clamp(1, 3650).saturating_mul(86_400));
                let undo_secs = undo_hours.min(168).saturating_mul(3_600);
                match cli_create_recurring_mandate_with_seed(
                    &seed,
                    payee.trim(),
                    max_amt,
                    period_secs,
                    expires_unix,
                    undo_secs,
                    salt,
                    endpoint,
                ) {
                    Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                        self.ok("Created recurring mandate.");
                        self.handle_subscriptions(SubscriptionsCommand::Refresh);
                    }
                    Ok(NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        message,
                        ..
                    }) => self.fail(sentence(&message)),
                    Ok(NodeRpcResponse::Error(e)) => self.fail(sentence(&e)),
                    Ok(other) => self.fail(format!("Unexpected reply from the node: {other:?}")),
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            SubscriptionsCommand::PullMandate {
                mandate_id_hex,
                amount_str,
            } => {
                let amount = if amount_str.trim().is_empty() {
                    Amount::ZERO
                } else {
                    match xcr_sdk::parse_decimal_xcr(amount_str.trim()) {
                        Some(a) => a,
                        None => {
                            self.fail("Enter a valid XCR amount (or leave blank to settle).");
                            return;
                        }
                    }
                };
                let salt = fresh_salt();
                match cli_pull_recurring_mandate_with_seed(
                    &seed,
                    mandate_id_hex.trim(),
                    amount,
                    salt,
                    endpoint,
                ) {
                    Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                        self.ok("Submitted recurring mandate pull.");
                        self.handle_subscriptions(SubscriptionsCommand::Refresh);
                    }
                    Ok(NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        message,
                        ..
                    }) => self.fail(sentence(&message)),
                    Ok(NodeRpcResponse::Error(e)) => self.fail(sentence(&e)),
                    Ok(other) => self.fail(format!("Unexpected reply from the node: {other:?}")),
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            SubscriptionsCommand::UndoPull { mandate_id_hex } => {
                let salt = fresh_salt();
                match cli_undo_recurring_mandate_pull_with_seed(
                    &seed,
                    mandate_id_hex.trim(),
                    salt,
                    endpoint,
                ) {
                    Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                        self.ok("Undid the pending recurring pull.");
                        self.handle_subscriptions(SubscriptionsCommand::Refresh);
                    }
                    Ok(NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        message,
                        ..
                    }) => self.fail(sentence(&message)),
                    Ok(NodeRpcResponse::Error(e)) => self.fail(sentence(&e)),
                    Ok(other) => self.fail(format!("Unexpected reply from the node: {other:?}")),
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            SubscriptionsCommand::CancelMandate { mandate_id_hex } => {
                let salt = fresh_salt();
                match cli_cancel_recurring_mandate_with_seed(
                    &seed,
                    mandate_id_hex.trim(),
                    salt,
                    endpoint,
                ) {
                    Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                        self.ok("Cancelled recurring mandate and reclaimed the bond.");
                        self.handle_subscriptions(SubscriptionsCommand::Refresh);
                    }
                    Ok(NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        message,
                        ..
                    }) => self.fail(sentence(&message)),
                    Ok(NodeRpcResponse::Error(e)) => self.fail(sentence(&e)),
                    Ok(other) => self.fail(format!("Unexpected reply from the node: {other:?}")),
                    Err(e) => self.fail(network_error(&e)),
                }
            }
        }
    }
}
