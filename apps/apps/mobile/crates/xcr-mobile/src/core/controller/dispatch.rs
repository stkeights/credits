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

//! The command thread's dispatcher: the busy label shown while a command runs, and the
//! handler each [`Command`] goes to. Both are tables; the handlers are in the modules beside
//! this one, by topic.

use xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS;

use super::Worker;
use super::command::Command;
use super::shared::{mutate, toast};

impl Worker {
    pub(super) fn run(&self, cmd: Command) {
        let label = match &cmd {
            Command::CreateWallet { .. } => Some("Securing your wallet…"),
            Command::Unlock { .. } | Command::UnlockWithBiometric => Some("Unlocking…"),
            Command::EnableBiometric { .. } => Some("Turning on…"),
            Command::Send { .. } | Command::SendAsset { .. } => Some("Sending…"),
            Command::PayConverting { .. } => Some("Paying…"),
            Command::RunBundle { .. } => Some("Running your bundle…"),
            Command::Swap { .. } => Some("Swapping…"),
            Command::PlaceOrder { .. } | Command::CancelOrder { .. } => Some("Updating orders…"),
            Command::AddLiquidity { .. } | Command::RemoveLiquidity { .. } => {
                Some("Updating liquidity…")
            }
            Command::VaultDeposit(_) => Some("Moving into Safety Vault…"),
            Command::VaultWithdraw(_) => Some("Queueing withdrawal…"),
            Command::VaultUndo(_) => Some("Cancelling withdrawal…"),
            Command::ClaimHandle(_) => Some("Registering handle…"),
            Command::PostSwapOffer { .. } | Command::PostFiatOffer { .. } => {
                Some("Posting your offer…")
            }
            Command::AcceptSwapOffer(_) => Some("Accepting offer…"),
            Command::CancelSwapOffer(_) => Some("Cancelling offer…"),
            Command::LockHtlc { .. } | Command::LockFiatEscrow { .. } => Some("Locking funds…"),
            Command::RefundHtlc(_) => Some("Refunding…"),
            Command::FiatRelease { .. } => Some("Releasing…"),
            Command::PrepareWalletMove { .. } => Some("Making your new wallet…"),
            Command::ConfirmWalletMove => Some("Moving your money…"),
            Command::Payments(a) => a.busy_label(),
            Command::Merchant(a) => a.busy_label(),
            Command::Tills(c) => c.busy_label(),
            Command::Warranty(c) => c.busy_label(),
            Command::Together(c) => c.busy_label(),
            Command::GroupTabs(c) => c.busy_label(),
            Command::Milestones(c) => c.busy_label(),
            Command::Offline(a) => a.busy_label(),
            Command::Outbox(c) => c.busy_label(),
            Command::HomeNode(c) => c.busy_label(),
            Command::Lightning(c) => c.busy_label(),
            Command::Family(a) => a.busy_label(),
            Command::Guardian(a) => a.busy_label(),
            Command::Safety(c) => c.busy_label(),
            Command::Cancellable(c) => c.busy_label(),
            Command::CashLinks(c) => c.busy_label(),
            Command::Metered(c) => c.busy_label(),
            Command::PresignedLater(c) => c.busy_label(),
            Command::TradeKeys(c) => c.busy_label(),
            Command::PrivatePool(c) => c.busy_label(),
            Command::KeyUpgrade(c) => c.busy_label(),
            Command::Subscriptions(c) => c.busy_label(),
            Command::Multisig(c) => c.busy_label(),
            Command::ColdSign(c) => c.busy_label(),
            _ => None,
        };
        if let Some(l) = label {
            mutate(&self.state, |st| st.busy = Some(l.to_owned()));
            self.repaint();
        }
        self.handle(cmd);
        if label.is_some() {
            mutate(&self.state, |st| st.busy = None);
        }
    }

    /// Routes `cmd` to its handler.
    pub(super) fn handle(&self, cmd: Command) {
        match cmd {
            // Opening and locking the wallet (`session.rs`, `wallet_move.rs`).
            Command::CreateWallet {
                passcode,
                recovery_words,
            } => self.create_wallet(&passcode, recovery_words.as_deref()),
            Command::Unlock { passcode } => self.unlock(&passcode),
            Command::UnlockWithBiometric => self.unlock_with_biometric(),
            Command::EnableBiometric { passcode } => self.enable_biometric(&passcode),
            Command::DisableBiometric => self.disable_biometric(),
            Command::Lock => self.lock(),
            Command::PrepareWalletMove { passcode } => self.prepare_wallet_move(&passcode),
            Command::ConfirmWalletMove => self.confirm_wallet_move(),
            Command::DismissWalletMove => self.dismiss_wallet_move(),
            Command::GetPracticeCoins => self.get_practice_coins(),

            // Settings (`settings.rs`).
            Command::ConfirmBackup => self.confirm_backup(),
            Command::SetAppearance(v) => self.set_appearance(v),
            Command::SetHideFigures(v) => self.set_hide_figures(v),
            Command::SetNetwork(n) => self.set_network(n),
            Command::AddNode { address } => self.add_node(&address),
            Command::HomeNode(c) => self.handle_home_node(c),
            Command::Lightning(c) => self.handle_lightning(c),
            Command::ClaimHandle(h) => self.claim_handle(&h),
            Command::Refresh => self.refresh(),
            Command::DismissToast => self.dismiss_toast(),
            Command::Notify { text, ok } => mutate(&self.state, |st| toast(st, text, ok)),

            // Sending (`send.rs`).
            Command::Send { to, amount, memo } => {
                self.send_xcr(&to, amount, &memo);
            }
            Command::SendAsset {
                asset_id,
                ticker,
                to,
                units,
                fee_in_asset,
            } => self.send_asset(asset_id, &ticker, &to, units, fee_in_asset),

            // Converting payments and bundles (`trade_plans.rs`).
            Command::PayConverting {
                to,
                in_asset_id,
                in_ticker,
                max_in_units,
                out_asset_id,
                min_out,
            } => self.pay_converting(
                &to,
                in_asset_id,
                &in_ticker,
                max_in_units,
                out_asset_id,
                min_out,
            ),
            Command::RunBundle {
                steps,
                max_xcr_debit,
            } => self.run_bundle(&steps, max_xcr_debit),

            // The token market (`trade.rs`).
            Command::Swap {
                asset_id,
                ticker,
                buy_asset,
                amount_in,
                min_out,
            } => self.swap(asset_id, &ticker, buy_asset, amount_in, min_out),
            Command::PlaceOrder {
                asset_id,
                ticker,
                sell_asset,
                units,
                price_bits,
                immediate_or_cancel,
            } => self.place_order(
                asset_id,
                &ticker,
                sell_asset,
                units,
                price_bits,
                immediate_or_cancel,
            ),
            Command::CancelOrder { order_id } => self.cancel_order(order_id),
            Command::AddLiquidity {
                asset_id,
                ticker,
                xcr,
                units,
            } => self.add_liquidity(asset_id, &ticker, xcr, units),
            Command::RemoveLiquidity {
                asset_id,
                ticker,
                lp_shares,
            } => self.remove_liquidity(asset_id, &ticker, lp_shares),

            // The Safety Vault from the Wallet screen (`safety/vault.rs`).
            Command::VaultDeposit(amt) => self.vault_deposit(amt, DEFAULT_SAFETY_VAULT_TIMELOCK_MS),
            Command::VaultWithdraw(amt) => self.vault_queue_withdrawal(amt, ""),
            Command::VaultUndo(id) => self.vault_emergency_cancel(id),

            // Cross-chain swaps and P2P fiat (`swaps.rs`).
            Command::PostSwapOffer {
                counter_asset,
                counter_amount,
                xcr,
                timelock_secs,
            } => self.post_swap_offer(&counter_asset, &counter_amount, xcr, timelock_secs),
            Command::AcceptSwapOffer(id) => self.accept_swap_offer(id),
            Command::CancelSwapOffer(id) => self.cancel_swap_offer(id),
            Command::LockHtlc {
                recipient,
                xcr,
                hashlock,
                timelock_secs,
            } => self.lock_htlc(&recipient, xcr, hashlock, timelock_secs),
            Command::RefundHtlc(id) => self.refund_htlc(id),
            Command::PostFiatOffer {
                rail,
                fiat_amount,
                xcr,
            } => self.post_fiat_offer(&rail, &fiat_amount, xcr),
            Command::LockFiatEscrow {
                buyer_key_hex,
                mediator_key_hex,
                trade,
                bond_pct,
                label,
            } => self.lock_fiat_escrow(&buyer_key_hex, &mediator_key_hex, trade, bond_pct, &label),
            Command::ImportFiatTicket(ticket) => self.import_fiat_ticket(&ticket),
            Command::FiatPaid(vault_id) => self.fiat_paid(vault_id),
            Command::FiatRelease {
                vault_id,
                buyer_cosig_hex,
            } => self.fiat_release(vault_id, &buyer_cosig_hex),

            // Screens with their own command or action type.
            Command::Ownership(c) => self.handle_ownership(c),
            Command::Payments(action) => self.payments(action),
            Command::Merchant(action) => self.merchant(action),
            Command::Tills(c) => self.handle_tills(c),
            Command::Warranty(c) => self.handle_warranty(c),
            Command::Together(c) => self.handle_together(c),
            Command::GroupTabs(c) => self.handle_group_tabs(c),
            Command::Milestones(c) => self.handle_milestones(c),
            Command::Offline(a) => self.offline(a),
            Command::Outbox(c) => self.handle_outbox(c),
            Command::Family(a) => self.family(a),
            Command::Guardian(a) => self.guardian(a),
            Command::Safety(c) => self.handle_safety(c),
            Command::Cancellable(c) => self.handle_cancellable(c),
            Command::CashLinks(c) => self.handle_cash_links(c),
            Command::Metered(c) => self.handle_metered(c),
            Command::PresignedLater(c) => self.handle_presigned_later(c),
            Command::TradeKeys(c) => self.handle_trade_keys(c),
            Command::Tax(c) => self.handle_tax(c),
            Command::PrivatePool(c) => self.handle_private_pool(c),
            Command::KeyUpgrade(c) => self.handle_key_upgrade(c),
            Command::Subscriptions(c) => self.handle_subscriptions(c),
            Command::Multisig(c) => self.handle_multisig(c),
            Command::ColdSign(c) => self.handle_cold_sign(c),
        }
    }
}
