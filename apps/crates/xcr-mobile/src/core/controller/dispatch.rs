// SPDX-License-Identifier: Apache-2.0

//! The command thread's dispatcher: the busy label shown while a command runs, and the
//! handler each [`Command`] goes to.

use xcr_cli::{
    cli_best_price_swap_with_seed, cli_cancel_order_with_seed, cli_place_order_with_seed,
    cli_pool_liquidity_with_seed, cli_register_handle_with_seed, cli_send_token_with_seed,
    cli_token_fee_transfer_with_seed,
};
use xcr_net::NodeRpcResponse;
use xcr_sdk::{UnlockedSeed, ZeroizingSeed, random_salt16};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use super::command::Command;
use super::shared::{fee, mutate, network_error, read, receipt, toast};
use super::wallet_move::PENDING_MOVE;
use super::{Worker, safety};
use crate::core::net::Network;
use crate::core::secure::{BIOMETRIC_SEED, Protection, SecureError};
use crate::core::state::WalletMove;
use crate::core::storage::save_network_handle;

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
            Command::LockHtlc { .. } | Command::LockFiatEscrow { .. } => Some("Locking funds…"),
            Command::RefundHtlc(_) => Some("Refunding…"),
            Command::FiatRelease { .. } => Some("Releasing…"),
            Command::PrepareWalletMove { .. } => Some("Making your new wallet…"),
            Command::ConfirmWalletMove => Some("Moving your money…"),
            Command::Payments(a) => a.busy_label(),
            Command::Merchant(a) => a.busy_label(),
            Command::Together(c) => c.busy_label(),
            Command::Offline(a) => a.busy_label(),
            Command::Family(a) => a.busy_label(),
            Command::Guardian(a) => a.busy_label(),
            Command::Safety(c) => c.busy_label(),
            Command::Cancellable(c) => c.busy_label(),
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

    pub(super) fn handle(&self, cmd: Command) {
        match cmd {
            Command::CreateWallet {
                passcode,
                recovery_words,
            } => self.create_wallet(&passcode, recovery_words.as_deref()),

            Command::Unlock { passcode } => match self.open_with_role(&passcode) {
                Ok(o) => self.unlocked_as(o.seed, o.role),
                Err(e) => self.fail(e),
            },

            Command::UnlockWithBiometric => {
                let Some(store) = self.store() else { return };
                match store.get(BIOMETRIC_SEED, "Unlock your Credits wallet") {
                    Ok(Some(b)) if b.len() == 32 => {
                        let mut s = [0u8; 32];
                        s.copy_from_slice(&b);
                        self.unlocked(ZeroizingSeed::new(s));
                    }
                    Ok(_) => {
                        // The OS drops the item when enrolled biometrics change.
                        self.set_biometric_unlock(false);
                        let kind = read(&self.state)
                            .biometric
                            .map_or("Biometrics", |b| b.label());
                        self.fail(format!(
                            "{kind} changed on this phone. Unlock with your passcode, then turn it back on in Settings."
                        ));
                    }
                    Err(SecureError::Cancelled) => {}
                    Err(e) => self.fail(format!("Couldn't unlock: {e}")),
                }
            }

            Command::EnableBiometric { passcode } => {
                let Some(store) = self.store() else { return };
                let seed = match self.open_with_passcode(&passcode) {
                    Ok(s) => s,
                    Err(e) => return self.fail(e),
                };
                // Inside the decoy, leave the stored biometric copy (the real wallet's) alone.
                let put = if self.decoy_open() {
                    Ok(())
                } else {
                    store.put(BIOMETRIC_SEED, seed.as_bytes(), Protection::Biometric)
                };
                match put {
                    Ok(()) => {
                        self.set_biometric_unlock(true);
                        let kind = read(&self.state)
                            .biometric
                            .map_or("Biometric", |b| b.label());
                        mutate(&self.state, |st| {
                            toast(st, format!("{kind} unlock is on"), true)
                        });
                    }
                    Err(e) => self.fail(format!("Couldn't turn it on: {e}")),
                }
            }

            Command::DisableBiometric => {
                if let Some(store) = self.store() {
                    store.remove(BIOMETRIC_SEED);
                }
                self.set_biometric_unlock(false);
            }

            Command::Lock => {
                *self.seed.lock().unwrap() = None;
                *PENDING_MOVE.lock().unwrap() = None;
                self.end_session();
                mutate(&self.state, |st| {
                    st.locked = true;
                    st.busy = None;
                    st.wallet_move = WalletMove::Idle;
                    st.shamir = Default::default();
                });
            }

            Command::PrepareWalletMove { passcode } => self.prepare_wallet_move(&passcode),
            Command::ConfirmWalletMove => self.confirm_wallet_move(),
            Command::DismissWalletMove => {
                mutate(&self.state, |st| st.wallet_move = WalletMove::Idle);
            }
            Command::Ownership(c) => self.handle_ownership(c),

            Command::ConfirmBackup => {
                mutate(&self.state, |st| st.backup_confirmed = true);
                self.save_settings();
            }
            Command::SetAppearance(v) => {
                mutate(&self.state, |st| st.appearance = v);
                self.save_settings();
            }
            Command::SetHideFigures(v) => {
                mutate(&self.state, |st| st.hide_figures = v);
                self.save_settings();
            }
            Command::SetNetwork(n) => {
                if n == Network::Mainnet && read(&self.state).seed_outdated {
                    return self.fail(
                        "Move to a new wallet before using mainnet: this wallet's key can be guessed.",
                    );
                }
                // Each network has its own keys and address; the seed's lock is released before
                // the state's is taken.
                let switched = self.seed.lock().unwrap().as_mut().map(|s| {
                    s.set_network(n.profile());
                    UnlockedSeed::new(ZeroizingSeed::new(*s.master()), n.profile())
                });
                mutate(&self.state, |st| {
                    safety::reset_network_scoped_state(&self.paths, st, n, switched.as_ref());
                });
                if let Some(s) = switched {
                    self.publish_stealth_address(*s.as_bytes());
                }
                self.save_settings();
                let _ = self.poke.send(());
            }
            Command::AddNode { address } => self.add_node(&address),
            Command::Refresh => {
                let _ = self.poke.send(());
            }
            Command::DismissToast => mutate(&self.state, |st| st.toast = None),

            Command::Send { to, amount, memo } => self.send_xcr(&to, amount, &memo),

            Command::SendAsset {
                asset_id,
                ticker,
                to,
                units,
                fee_in_asset,
            } => {
                let Some(seed) = self.seed() else { return };
                if !fee_in_asset && !self.spendable_check(fee()) {
                    return;
                }
                let ep = self.endpoint();
                let salt = random_salt16("XCR.MOBILE.TOKEN_SEND.V1");
                let res = if fee_in_asset {
                    cli_token_fee_transfer_with_seed(
                        &seed,
                        &asset_id.to_hex(),
                        to.trim(),
                        units,
                        1,
                        salt,
                        ep,
                    )
                } else {
                    cli_send_token_with_seed(&seed, &asset_id.to_hex(), to.trim(), units, salt, ep)
                };
                match receipt(res) {
                    Ok(_) => self.ok(format!("Sent {units} {ticker}")),
                    Err(e) => self.fail(format!("{ticker} transfer failed: {e}")),
                }
            }

            cmd @ Command::PayConverting { .. } => self.pay_converting(cmd),
            cmd @ Command::RunBundle { .. } => self.run_bundle(cmd),

            Command::Swap {
                asset_id,
                ticker,
                buy_asset,
                amount_in,
                min_out,
            } => {
                let Some(seed) = self.seed() else { return };
                if buy_asset
                    && !self.spendable_check(Amount::from_bits(
                        amount_in.saturating_add(MIN_BASE_FEE_BITS),
                    ))
                {
                    return;
                }
                let res = cli_best_price_swap_with_seed(
                    &seed,
                    &asset_id.to_hex(),
                    buy_asset,
                    amount_in,
                    min_out,
                    random_salt16("XCR.MOBILE.SWAP.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("Swap filled: {m}")),
                    Err(e) => self.fail(format!("{ticker} swap failed: {e}")),
                }
            }

            Command::PlaceOrder {
                asset_id,
                ticker,
                sell_asset,
                units,
                price_bits,
                immediate_or_cancel,
            } => {
                let Some(seed) = self.seed() else { return };
                if !sell_asset
                    && !self.spendable_check(Amount::from_bits(
                        units
                            .saturating_mul(price_bits)
                            .saturating_add(MIN_BASE_FEE_BITS),
                    ))
                {
                    return;
                }
                let res = cli_place_order_with_seed(
                    &seed,
                    &asset_id.to_hex(),
                    sell_asset,
                    units,
                    price_bits,
                    immediate_or_cancel,
                    random_salt16("XCR.MOBILE.ORDER.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("{ticker} order placed: {m}")),
                    Err(e) => self.fail(format!("{ticker} order failed: {e}")),
                }
            }

            Command::CancelOrder { order_id } => {
                let Some(seed) = self.seed() else { return };
                match receipt(cli_cancel_order_with_seed(
                    &seed,
                    &order_id.to_hex(),
                    self.endpoint(),
                )) {
                    Ok(_) => self.ok("Order cancelled"),
                    Err(e) => self.fail(format!("Cancel failed: {e}")),
                }
            }

            Command::AddLiquidity {
                asset_id,
                ticker,
                xcr,
                units,
            } => {
                let Some(seed) = self.seed() else { return };
                if !self.spendable_check(xcr.saturating_add(fee())) {
                    return;
                }
                let res = cli_pool_liquidity_with_seed(
                    &seed,
                    false,
                    &asset_id.to_hex(),
                    xcr,
                    units,
                    random_salt16("XCR.MOBILE.POOL_LP.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("Added liquidity to XCR/{ticker}: {m}")),
                    Err(e) => self.fail(format!("Couldn't add liquidity: {e}")),
                }
            }

            Command::RemoveLiquidity {
                asset_id,
                ticker,
                lp_shares,
            } => {
                let Some(seed) = self.seed() else { return };
                let res = cli_pool_liquidity_with_seed(
                    &seed,
                    true,
                    &asset_id.to_hex(),
                    Amount::ZERO,
                    lp_shares,
                    random_salt16("XCR.MOBILE.POOL_LP.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("Withdrew from XCR/{ticker}: {m}")),
                    Err(e) => self.fail(format!("Couldn't withdraw liquidity: {e}")),
                }
            }

            Command::VaultDeposit(amt) => {
                self.vault_deposit(amt, xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS)
            }

            Command::VaultWithdraw(amt) => self.vault_queue_withdrawal(amt, ""),

            Command::VaultUndo(id) => self.vault_emergency_cancel(id),

            Command::ClaimHandle(h) => {
                let Some(seed) = self.seed() else { return };
                match cli_register_handle_with_seed(&seed, &h, self.endpoint()) {
                    Ok((shown, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                        let net = mutate(&self.state, |st| {
                            st.handle = shown.clone();
                            st.network
                        });
                        save_network_handle(&self.paths, net, &shown);
                        self.save_settings();
                        self.ok(format!("{shown} is yours"));
                    }
                    Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => self.fail(message),
                    Ok(_) => self.fail("Unexpected reply from node."),
                    Err(e) => self.fail(network_error(&e)),
                }
            }

            Command::GetPracticeCoins => {
                let Some(seed) = self.seed() else { return };
                if read(&self.state).network == Network::Testnet {
                    self.request_practice_coins(&seed, true);
                }
            }

            Command::Payments(action) => self.payments(action),
            Command::Merchant(action) => self.merchant(action),
            Command::Together(c) => self.handle_together(c),
            Command::Offline(a) => self.offline(a),
            Command::Family(a) => self.family(a),
            Command::Guardian(a) => self.guardian(a),
            Command::Safety(c) => self.handle_safety(c),
            Command::Cancellable(c) => self.handle_cancellable(c),

            other => self.handle_swap(other),
        }
    }
}
