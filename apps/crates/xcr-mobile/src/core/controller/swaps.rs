// SPDX-License-Identifier: Apache-2.0

//! Cross-chain swaps and P2P fiat. The logic is in `xcr_cli::swaps`, shared with the
//! desktop; this only checks balances, keeps the snapshot current and saves to disk.

use xcr_cli::swaps::{
    LocalFiatEscrow, buyer_sign_fiat_sent, decode_fiat_escrow_ticket, decode_pubkey_hex66,
    fiat_lock_total, lock_fiat_escrow, lock_htlc, post_cross_chain_offer, post_fiat_offer,
    refund_htlc, save_fiat_escrows, seller_bond, seller_release_fiat_escrow,
};
use xcr_net::NodeRpcResponse;
use xcr_types::{Amount, Hash32};

use super::Worker;
use super::command::Command;
use super::shared::{fee, mutate, network_error, read, receipt, toast};

impl Worker {
    /// Cross-chain swaps and P2P fiat. The logic is in `xcr_cli::swaps`, shared with the
    /// desktop; this only checks balances, keeps the snapshot current and saves to disk.
    pub(super) fn handle_swap(&self, cmd: Command) {
        let dir = &self.paths.data();
        match cmd {
            Command::PostSwapOffer {
                counter_asset,
                counter_amount,
                xcr,
                timelock_secs,
            } => {
                let Some(seed) = self.seed() else { return };
                let (secret, res) = post_cross_chain_offer(
                    dir,
                    &seed,
                    xcr,
                    &counter_asset,
                    &counter_amount,
                    timelock_secs,
                    self.endpoint(),
                );
                // Saved to disk before posting; keep it whatever the outcome.
                mutate(&self.state, |st| st.swaps.local_secrets.push(secret));
                match receipt(res) {
                    Ok(_) => self.ok(format!(
                        "Offer posted: {} for {counter_amount} {counter_asset}",
                        read(&self.state).show(xcr)
                    )),
                    Err(e) => self.fail(format!("Couldn't post the offer: {e}")),
                }
            }

            Command::LockHtlc {
                recipient,
                xcr,
                hashlock,
                timelock_secs,
            } => {
                let Some(seed) = self.seed() else { return };
                if !self.spendable_check(xcr.saturating_add(fee())) {
                    return;
                }
                let res = lock_htlc(
                    &seed,
                    &recipient,
                    xcr,
                    hashlock,
                    timelock_secs,
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(_) => self.ok(format!(
                        "Locked {}. Send your side now; you can take it back if they don't.",
                        read(&self.state).show(xcr)
                    )),
                    Err(e) => self.fail(format!("Couldn't lock the swap: {e}")),
                }
            }

            Command::RefundHtlc(id) => match receipt(refund_htlc(id, self.endpoint())) {
                Ok(_) => self.ok("Refunded. The XCR is back in your wallet."),
                Err(e) => self.fail(format!("Couldn't refund: {e}")),
            },

            Command::PostFiatOffer {
                rail,
                fiat_amount,
                xcr,
            } => {
                let Some(seed) = self.seed() else { return };
                let cap = read(&self.state).fiat.max_trade_limit_xcr();
                if xcr > Amount::from_credits(cap).unwrap_or(Amount::ZERO) {
                    return self.fail(format!(
                        "New traders can sell up to {} XCR at a time. Finish a smaller trade first.",
                        xcr_types::group_thousands(cap)
                    ));
                }
                match receipt(post_fiat_offer(
                    &seed,
                    xcr,
                    &rail,
                    &fiat_amount,
                    self.endpoint(),
                )) {
                    Ok(_) => self.ok(format!(
                        "Offer posted: {} for {fiat_amount}",
                        read(&self.state).show(xcr)
                    )),
                    Err(e) => self.fail(format!("Couldn't post the offer: {e}")),
                }
            }

            Command::LockFiatEscrow {
                buyer_key_hex,
                trade,
                bond_pct,
                label,
            } => {
                let Some(seed) = self.seed() else { return };
                let Some(buyer) = decode_pubkey_hex66(&buyer_key_hex) else {
                    return self.fail("That buyer key isn't valid. Ask them to copy it again.");
                };
                let bond = seller_bond(trade, bond_pct);
                if !self.spendable_check(fiat_lock_total(trade, bond)) {
                    return;
                }
                match lock_fiat_escrow(&seed, buyer, trade, bond, &label, self.endpoint()) {
                    Ok((esc, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                        self.update_escrows(|v| v.push(esc));
                        self.ok("Locked. Send the buyer the trade ticket.");
                    }
                    Ok((_, other)) => self.fail(format!(
                        "Couldn't lock the trade: {}",
                        receipt(Ok(other)).err().unwrap_or_default()
                    )),
                    Err(e) => self.fail(network_error(&e)),
                }
            }

            Command::ImportFiatTicket(ticket) => {
                let Some(esc) = decode_fiat_escrow_ticket(&ticket) else {
                    return self.fail("That isn't a valid trade ticket.");
                };
                let me = read(&self.state).address;
                if esc.buyer_address != me && esc.seller_address != me {
                    return self.fail("That ticket is for a different wallet.");
                }
                let mut added = false;
                self.update_escrows(|v| {
                    if !v.iter().any(|e| e.vault_id == esc.vault_id) {
                        v.push(esc);
                        added = true;
                    }
                });
                if added {
                    self.ok("Trade added. Pay the seller, then tap I've paid.");
                } else {
                    self.fail("You already have this trade.");
                }
            }

            Command::FiatPaid(vault_id) => {
                let Some(seed) = self.seed() else { return };
                let Some(esc) = self.escrow(vault_id) else {
                    return;
                };
                match buyer_sign_fiat_sent(&seed, &esc) {
                    Ok(sig) => {
                        self.update_escrows(|v| {
                            if let Some(e) = v.iter_mut().find(|e| e.vault_id == vault_id) {
                                e.buyer_cosig_hex = sig;
                            }
                        });
                        mutate(&self.state, |st| {
                            toast(
                                st,
                                "Confirmed. Copy your release code and send it to the seller.",
                                true,
                            );
                        });
                    }
                    Err(e) => self.fail(e),
                }
            }

            Command::FiatRelease {
                vault_id,
                buyer_cosig_hex,
            } => {
                let Some(seed) = self.seed() else { return };
                let Some(esc) = self.escrow(vault_id) else {
                    return;
                };
                match receipt(seller_release_fiat_escrow(
                    &seed,
                    &esc,
                    &buyer_cosig_hex,
                    self.endpoint(),
                )) {
                    Ok(_) => {
                        self.update_escrows(|v| {
                            if let Some(e) = v.iter_mut().find(|e| e.vault_id == vault_id) {
                                e.buyer_cosig_hex = buyer_cosig_hex.trim().to_owned();
                                e.settled = true;
                            }
                        });
                        self.ok(format!(
                            "Released {} to the buyer and your bond to you.",
                            read(&self.state).show(esc.trade_xcr)
                        ));
                    }
                    Err(e) => self.fail(format!("Couldn't release: {e}")),
                }
            }

            _ => unreachable!("handled in Worker::handle"),
        }
    }

    pub(super) fn escrow(&self, vault_id: Hash32) -> Option<LocalFiatEscrow> {
        let found = read(&self.state)
            .fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned();
        if found.is_none() {
            self.fail("That trade isn't on this device any more.");
        }
        found
    }

    /// Changes the escrow list and saves it.
    fn update_escrows(&self, f: impl FnOnce(&mut Vec<LocalFiatEscrow>)) {
        let all = mutate(&self.state, |st| {
            f(&mut st.fiat.escrows);
            st.fiat.escrows.clone()
        });
        save_fiat_escrows(&self.paths.data(), &all);
    }
}
