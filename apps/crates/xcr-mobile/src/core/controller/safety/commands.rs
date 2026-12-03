// SPDX-License-Identifier: Apache-2.0

//! The command thread's handler for [`SafetyCommand`].

use xcr_cli::duress_pin::remove_duress_pin;
use xcr_cli::payments::PaymentsCtx;
use xcr_cli::vault_and_legacy_cli::{
    build_legacy_policy_from_specs, cancel_legacy_claim_with_seed, export_executor_card,
    heartbeat_ping_with_seed, parse_legacy_recipient_specs,
    scan_and_optionally_claim_finalized_legacies_with_seed, set_legacy_policy_with_seed,
};
use xcr_cli::wallet_safety;
use xcr_crypto::os_random_32;
use xcr_sdk::{encode_mnemonic_24, split_secret_shamir};
use xcr_types::Amount;

use super::view::alert;
use super::{
    EPOCHS_PER_DAY, LEGACY_GRACE_DAYS_RANGE, LEGACY_INACTIVITY_DAYS_RANGE, SafetyCommand,
    parse_and_combine_shamir_uris,
};
use crate::core::controller::{Worker, fee, mutate, network_error, now_secs, read, receipt};
use crate::core::net::Network;
use crate::core::state::{ShamirCombineOutcome, ShamirView};

impl Worker {
    pub(crate) fn handle_safety(&self, cmd: SafetyCommand) {
        match cmd {
            SafetyCommand::Notebook(action) => {
                let Some(seed) = self.seed() else { return };
                let mut view = read(&self.state).safety.clone();
                let res = wallet_safety::apply(action, &mut view);
                mutate(&self.state, |st| st.safety = view);
                match res {
                    Ok(true) => self.save_notebook(&seed),
                    Ok(false) => {}
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::SetDuressPin {
                passcode,
                pin,
                decoy_words,
            } => {
                if self.seed().is_none() {
                    return;
                }
                let words = Some(decoy_words.as_str()).filter(|w| !w.trim().is_empty());
                let res = self.set_pin(&passcode, &pin, words);
                match res {
                    Ok(decoy) => {
                        mutate(&self.state, |st| {
                            st.safety.duress_on = true;
                            st.safety.show_new_decoy(&decoy, st.network.profile());
                        });
                        self.ok("Duress PIN is on.");
                    }
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::RemoveDuressPin { passcode } => {
                if self.seed().is_none() {
                    return;
                }
                let res = if self.paths.decoy_open() {
                    self.check_passcode(&passcode)
                } else {
                    self.sealing_pass(&passcode)
                        .and_then(|p| remove_duress_pin(&self.paths.wallet(), &p))
                };
                match res {
                    Ok(()) => {
                        mutate(&self.state, |st| {
                            st.safety.duress_on = false;
                            st.safety.new_decoy = None;
                        });
                        self.ok("Duress PIN is off.");
                    }
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::RefreshVaultAndLegacy => {
                let Some(seed) = self.seed() else { return };
                self.sync_vault_and_legacy(&seed, self.endpoint());
            }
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
            SafetyCommand::SaveLegacyPolicy {
                recipients_spec,
                inactivity_days,
                grace_days,
            } => {
                let Some(seed) = self.seed() else { return };
                let specs = match parse_legacy_recipient_specs(&recipients_spec) {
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
            SafetyCommand::ClearLegacyPolicy => {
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
            SafetyCommand::HeartbeatPing => {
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
            SafetyCommand::CancelLegacyClaim => {
                let Some(seed) = self.seed() else { return };
                let snap = read(&self.state);
                let data_dir = self.paths.data();
                let ep = self.endpoint();
                let net_tag = match snap.network {
                    Network::Testnet => "practice",
                    Network::Mainnet => "mainnet",
                };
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
            SafetyCommand::ExportExecutorCard => {
                let Some(seed) = self.seed() else { return };
                let (owner, card_uri) = export_executor_card(&seed);
                mutate(&self.state, |st| {
                    st.legacy.executor_card = Some((owner, card_uri));
                });
            }
            SafetyCommand::DismissExecutorCard => {
                mutate(&self.state, |st| st.legacy.executor_card = None);
            }
            SafetyCommand::CheckFinalizedLegacyGifts => {
                let Some(seed) = self.seed() else { return };
                let ep = self.endpoint();
                match scan_and_optionally_claim_finalized_legacies_with_seed(&seed, None, true, ep)
                {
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
            SafetyCommand::SplitShamirShares {
                threshold,
                total_shares,
            } => {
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
            SafetyCommand::CombineShamirShares { raw_shares } => {
                let Some(master) = self.master_seed() else {
                    return;
                };
                match parse_and_combine_shamir_uris(&raw_shares) {
                    Ok((recovered, _)) => {
                        let matches_current_wallet = *recovered.as_bytes() == master;
                        let net = read(&self.state).network.profile();
                        let recovered_short_address = xcr_sdk::pocket_keypair(
                            &xcr_sdk::network_seed(recovered.as_bytes(), net),
                        )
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
            SafetyCommand::ClearShamir => {
                mutate(&self.state, |st| st.shamir = ShamirView::default());
            }
        }
    }
}
