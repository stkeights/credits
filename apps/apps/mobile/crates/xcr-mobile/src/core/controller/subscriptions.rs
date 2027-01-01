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

//! Recurring subscriptions & mandates (`XCRSUBS2` AEAD local pull-free schedules via
//! [`xcr_sdk::SubscriptionBook`], plus bounded network recurring mandates via
//! [`xcr_sdk::recurring_mandates`]).

use std::path::PathBuf;
use std::time::Duration;

use xcr_p2p::{NodeRpcRequest, rpc_call};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::recurring_mandates::{
    MANDATE_DEPOSIT_BOND_BITS, RecurringMandateTerms, create_mandate_digest,
    undo_or_cancel_mandate_digest,
};
use xcr_sdk::{SubscriptionBook, SubscriptionMandate, hex_decode_array, parse_recipient};

const RPC_TIMEOUT: Duration = Duration::from_secs(12);

use super::Worker;
use super::shared::{mutate, network_error, now_secs, read, receipt};

/// Snapshot view of the wallet's saved recurring payment schedules (`XCRSUBS2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionsView {
    pub loaded: bool,
    pub mandates: Vec<SubscriptionMandate>,
    /// Most recently created network recurring mandate ID (64 hex chars).
    pub last_mandate_id: Option<String>,
}

/// Commands for Pay › Subscriptions.
#[derive(Clone, Debug)]
pub enum SubscriptionsCommand {
    Refresh,
    AddLocal {
        label: String,
        recipient: String,
        amount: Amount,
        interval_days: u64,
    },
    CancelLocal {
        id: u64,
    },
    PayDueCycle {
        id: u64,
    },
    CreateNetworkMandate {
        payee: String,
        max_amount: Amount,
        period_days: u64,
        undo_hours: u64,
    },
    CancelNetworkMandate {
        mandate_id_hex: String,
        is_cancel: bool,
    },
}

impl SubscriptionsCommand {
    pub(super) fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh | Self::AddLocal { .. } | Self::CancelLocal { .. } => None,
            Self::PayDueCycle { .. } => Some("Paying subscription cycle…"),
            Self::CreateNetworkMandate { .. } => Some("Creating recurring mandate…"),
            Self::CancelNetworkMandate { .. } => Some("Updating recurring mandate…"),
        }
    }
}

impl Worker {
    fn subs_path(&self) -> PathBuf {
        let snap = read(&self.state);
        self.paths.data().join(format!(
            "subs-{}-{}.subs",
            snap.address.short_hex(),
            snap.network.tag()
        ))
    }

    pub(super) fn handle_subscriptions(&self, cmd: SubscriptionsCommand) {
        let Some(master_seed) = self.master_seed() else {
            return;
        };
        let Some(net_seed) = self.seed() else { return };
        let path = self.subs_path();
        match cmd {
            SubscriptionsCommand::Refresh => {
                match SubscriptionBook::load_checked(&path, &master_seed) {
                    Ok(book) => {
                        let mandates = book.mandates().to_vec();
                        mutate(&self.state, |st| {
                            st.subscriptions.loaded = true;
                            st.subscriptions.mandates = mandates;
                        });
                    }
                    Err(e) => self.fail(format!("Couldn't open subscriptions book: {e}")),
                }
            }
            SubscriptionsCommand::AddLocal {
                label,
                recipient,
                amount,
                interval_days,
            } => {
                if label.trim().is_empty() || recipient.trim().is_empty() || amount.is_zero() {
                    return self.fail("Enter a name, recipient, and amount.");
                }
                let mut book = match SubscriptionBook::load_checked(&path, &master_seed) {
                    Ok(b) => b,
                    Err(e) => return self.fail(format!("Couldn't open subscriptions book: {e}")),
                };
                let interval_secs = interval_days.clamp(1, 365).saturating_mul(86_400);
                book.add_mandate(
                    label.trim(),
                    recipient.trim(),
                    amount,
                    interval_secs,
                    now_secs(),
                );
                if let Err(e) = book.save(&path, &master_seed) {
                    return self.fail(format!("Couldn't save subscription: {e}"));
                }
                let mandates = book.mandates().to_vec();
                mutate(&self.state, |st| {
                    st.subscriptions.loaded = true;
                    st.subscriptions.mandates = mandates;
                });
                self.ok(format!("Saved recurring schedule \"{}\".", label.trim()));
            }
            SubscriptionsCommand::CancelLocal { id } => {
                let mut book = match SubscriptionBook::load_checked(&path, &master_seed) {
                    Ok(b) => b,
                    Err(e) => return self.fail(format!("Couldn't open subscriptions book: {e}")),
                };
                if !book.cancel(id) {
                    return self.fail("Subscription not found.");
                }
                if let Err(e) = book.save(&path, &master_seed) {
                    return self.fail(format!("Couldn't update subscription: {e}"));
                }
                let mandates = book.mandates().to_vec();
                mutate(&self.state, |st| {
                    st.subscriptions.loaded = true;
                    st.subscriptions.mandates = mandates;
                });
                self.ok("Subscription cancelled locally. No future cycles will run.");
            }
            SubscriptionsCommand::PayDueCycle { id } => {
                let mut book = match SubscriptionBook::load_checked(&path, &master_seed) {
                    Ok(b) => b,
                    Err(e) => return self.fail(format!("Couldn't open subscriptions book: {e}")),
                };
                let Some(mandate) = book
                    .mandates()
                    .iter()
                    .find(|m| m.id == id && m.active)
                    .cloned()
                else {
                    return self.fail("Active subscription not found.");
                };
                let parsed = match parse_recipient(&mandate.recipient) {
                    Ok(r) => r,
                    Err(e) => return self.fail(format!("Invalid recipient in schedule: {e}")),
                };
                let memo = format!("Subscription: {}", mandate.label);
                let ok_sent = self.send_xcr(&parsed.recipient, mandate.amount, &memo);
                if ok_sent {
                    book.mark_cycle_paid(id, now_secs());
                    if let Err(e) = book.save(&path, &master_seed) {
                        return self.fail(format!("Paid cycle, but couldn't update schedule: {e}"));
                    }
                    let mandates = book.mandates().to_vec();
                    mutate(&self.state, |st| {
                        st.subscriptions.loaded = true;
                        st.subscriptions.mandates = mandates;
                    });
                }
            }
            SubscriptionsCommand::CreateNetworkMandate {
                payee,
                max_amount,
                period_days,
                undo_hours,
            } => {
                let ep = self.endpoint();
                let pin_wallet = self.handle_pin_wallet_path();
                let payee_addr = match xcr_wallet::cli_resolve_account_address_for_wallet(
                    Some(&pin_wallet),
                    payee.trim(),
                    ep,
                ) {
                    Ok(a) => a,
                    Err(e) => return self.fail(format!("Invalid payee account: {e}")),
                };
                let snap = read(&self.state);
                let (payer, mut kp, _) =
                    xcr_wallet::key_change::active_account_for_wallet_on_network(
                        Some(&pin_wallet),
                        &net_seed,
                        snap.network.profile(),
                    );
                if payer == payee_addr {
                    return self.fail("Payee must be a different account.");
                }
                let salt = xcr_sdk::random_salt16("xcr-mobile-mandate");
                let fee_amt = Amount::from_bits(MIN_BASE_FEE_BITS.saturating_mul(12));
                let terms = RecurringMandateTerms {
                    payer,
                    payer_pubkey: kp.public_key(),
                    payee: payee_addr,
                    max_amount_per_period: max_amount,
                    period_secs: period_days.clamp(1, 365).saturating_mul(86_400),
                    expires_unix: now_secs().saturating_add(365 * 86_400),
                    undo_window_secs: undo_hours.clamp(1, 168).saturating_mul(3_600),
                    deposit_bond: Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS),
                    fee: fee_amt,
                    salt,
                };
                let chain = self.chain();
                let mandate_id = create_mandate_digest(&chain, &terms);
                let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, mandate_id.as_bytes());
                let req = NodeRpcRequest::CreateRecurringMandate {
                    mandate_id,
                    payer: terms.payer,
                    payer_pubkey: terms.payer_pubkey,
                    payee: terms.payee,
                    max_amount_per_period: terms.max_amount_per_period,
                    period_secs: terms.period_secs,
                    expires_unix: terms.expires_unix,
                    undo_window_secs: terms.undo_window_secs,
                    fee: terms.fee,
                    salt: terms.salt,
                    signature_bytes,
                };
                match receipt(rpc_call(ep, &req, RPC_TIMEOUT)) {
                    Ok(_) => {
                        let id_hex = mandate_id.to_hex();
                        mutate(&self.state, |st| {
                            st.subscriptions.last_mandate_id = Some(id_hex);
                        });
                        self.ok("Recurring mandate created (0.10 XCR refundable bond locked).");
                    }
                    Err(e) => self.fail(format!("Couldn't create mandate: {e}")),
                }
            }
            SubscriptionsCommand::CancelNetworkMandate {
                mandate_id_hex,
                is_cancel,
            } => {
                let Some(id_bytes) = hex_decode_array::<32>(mandate_id_hex.trim()) else {
                    return self.fail("Mandate ID must be 64 hex characters.");
                };
                let mandate_id = Hash32::from_bytes(id_bytes);
                let ep = self.endpoint();
                let snap = read(&self.state);
                let pin_wallet = self.handle_pin_wallet_path();
                let (payer, mut kp, _) =
                    xcr_wallet::key_change::active_account_for_wallet_on_network(
                        Some(&pin_wallet),
                        &net_seed,
                        snap.network.profile(),
                    );
                let salt = xcr_sdk::random_salt16("xcr-mobile-mandate");
                let fee_amt = if is_cancel {
                    Amount::from_bits(MIN_BASE_FEE_BITS)
                } else {
                    Amount::from_bits(MIN_BASE_FEE_BITS.saturating_mul(12))
                };
                let tx_id = undo_or_cancel_mandate_digest(
                    &self.chain(),
                    &mandate_id,
                    is_cancel,
                    &payer,
                    fee_amt,
                    &salt,
                );
                let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
                let req = NodeRpcRequest::UndoOrCancelRecurringMandate {
                    tx_id,
                    mandate_id,
                    is_cancel,
                    payer,
                    payer_pubkey: kp.public_key(),
                    fee: fee_amt,
                    salt,
                    signature_bytes,
                };
                match receipt(rpc_call(ep, &req, RPC_TIMEOUT)) {
                    Ok(_) => {
                        let msg = if is_cancel {
                            "Recurring mandate cancelled and refundable bond returned."
                        } else {
                            "Latest pull reversed inside the undo window."
                        };
                        self.ok(msg);
                    }
                    Err(e) => self.fail(network_error(&std::io::Error::other(e))),
                }
            }
        }
    }
}
