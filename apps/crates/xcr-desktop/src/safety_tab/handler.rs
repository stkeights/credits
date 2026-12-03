// SPDX-License-Identifier: Apache-2.0

//! Runs each [`SafetyCommand`] on the backend thread.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use xcr_cli::duress_pin::{remove_duress_pin, set_duress_pin};
use xcr_cli::vault_and_legacy_cli::{
    build_legacy_policy_from_specs, cancel_legacy_claim_with_seed, export_executor_card,
    heartbeat_ping_with_seed, scan_and_optionally_claim_finalized_legacies_with_seed,
    set_legacy_policy_with_seed,
};
use xcr_cli::wallet_safety;
use xcr_crypto::os_random_32;
use xcr_net::NodeRpcResponse;
use xcr_sdk::{MIN_DURESS_PIN_LEN, decode_mnemonic_24, open_paired_wallet, split_secret_shamir};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use crate::backend::{
    SharedUiState, mutate_state, probe_device_wots_guardian, read_state, record_in_book,
    refresh_vault_and_legacy_from_node, set_toast, submit_vault_queue_withdraw,
};
use crate::state::{compile_legacy_recipient_specs, days_to_epochs};

use super::command::SafetyCommand;
use super::session::{
    after_balance_change, data_dir, decoy_open, reconstruct_from_share_lines, save_notebook,
};

/// Runs a Safeguards command on the backend thread.
pub(crate) fn handle(
    cmd: SafetyCommand,
    app_dir: &Path,
    wallet_file: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<crate::backend::UnlockedSeed>>>,
    primary: SocketAddr,
    fallback: SocketAddr,
) {
    match cmd {
        SafetyCommand::ClearShamirShares => {
            mutate_state(state, |st| {
                st.shamir.generated_shares.clear();
                st.shamir.reconstructed = None;
            });
            return;
        }
        SafetyCommand::DismissExecutorCard => {
            mutate_state(state, |st| {
                st.legacy.executor_card = None;
            });
            return;
        }
        SafetyCommand::CombineShamirShares { raw_shares } => {
            let mode = read_state(state).active_mode;
            match reconstruct_from_share_lines(&raw_shares, mode) {
                Ok((short_addr, words)) => {
                    mutate_state(state, |st| {
                        st.shamir.reconstructed = Some((short_addr.clone(), words));
                        set_toast(
                            st,
                            format!(
                                "Reconstructed 24-word recovery phrase for wallet {short_addr}."
                            ),
                            true,
                        );
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        st.shamir.reconstructed = None;
                        set_toast(st, format!("Shamir reconstruction failed: {e}"), false);
                    });
                }
            }
            return;
        }
        _ => {}
    }

    let Some((seed, master_seed)) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| (*z.as_bytes(), *z.master()))
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };

    let scoped_dir_buf = data_dir(app_dir);
    let scoped_dir = scoped_dir_buf.as_path();

    match cmd {
        SafetyCommand::Notebook(action) => {
            let mut view = read_state(state).safety.clone();
            let res = wallet_safety::apply(action, &mut view);
            mutate_state(state, |st| {
                st.safety = view;
                match res {
                    Ok(true) => save_notebook(app_dir, st, &seed),
                    Ok(false) => {}
                    Err(e) => set_toast(st, e, false),
                }
            });
        }
        SafetyCommand::SetDuressPin {
            password,
            pin,
            decoy_words,
        } => {
            let words = Some(decoy_words.as_str()).filter(|w| !w.trim().is_empty());
            let res = if decoy_open() {
                // The decoy can't hold a second decoy: it looks the same, but lasts only until
                // it locks (see docs/GETTING_STARTED.md, "Duress PIN").
                pretend_duress(wallet_file, &password, &pin, words)
            } else {
                set_duress_pin(wallet_file, &password, &pin, words)
            };
            mutate_state(state, |st| match res {
                Ok(decoy) => {
                    st.safety.duress_on = true;
                    st.safety.show_new_decoy(&decoy, st.active_mode.network());
                    set_toast(st, "Duress PIN is on.", true);
                }
                Err(e) => set_toast(st, e, false),
            });
        }
        SafetyCommand::RemoveDuressPin { password } => {
            let res = if decoy_open() {
                check_password(wallet_file, &password)
            } else {
                remove_duress_pin(wallet_file, &password)
            };
            mutate_state(state, |st| match res {
                Ok(()) => {
                    st.safety.duress_on = false;
                    st.safety.new_decoy = None;
                    set_toast(st, "Duress PIN is off.", true);
                }
                Err(e) => set_toast(st, e, false),
            });
        }
        SafetyCommand::RefreshVaultAndLegacy => {
            let snap = read_state(state);
            refresh_vault_and_legacy_from_node(
                scoped_dir,
                snap.active_mode,
                snap.pocket_address,
                primary,
                fallback,
                state,
            );
        }
        SafetyCommand::VaultQueueWithdrawTo {
            destination,
            amount_str,
        } => {
            let dest_opt = Some(destination.as_str()).filter(|s| !s.trim().is_empty());
            submit_vault_queue_withdraw(
                scoped_dir,
                state,
                unlocked_seed,
                dest_opt,
                &amount_str,
                primary,
                fallback,
            );
        }
        SafetyCommand::SaveLegacyPlan {
            rows,
            raw_batch_spec,
            inactivity_days,
            grace_days,
            deeds_recipient_index,
        } => {
            let specs = match compile_legacy_recipient_specs(&rows, &raw_batch_spec) {
                Ok(s) => s,
                Err(e) => {
                    mutate_state(state, |st| set_toast(st, e, false));
                    return;
                }
            };
            let inactivity_epochs = days_to_epochs(inactivity_days.max(1));
            let grace_epochs = days_to_epochs(grace_days.max(1));
            let snap = read_state(state);
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            if fee > snap.available_wallet_balance() {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "Insufficient available XCR to pay the network fee for saving your Legacy plan.",
                        false,
                    );
                });
                return;
            }
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let wallet_opt = (!decoy_open() && wallet_file.exists()).then_some(wallet_file);
            let policy = match build_legacy_policy_from_specs(
                &seed,
                wallet_opt,
                &specs,
                inactivity_epochs,
                grace_epochs,
                deeds_recipient_index,
                primary,
            )
            .or_else(|_| {
                build_legacy_policy_from_specs(
                    &seed,
                    wallet_opt,
                    &specs,
                    inactivity_epochs,
                    grace_epochs,
                    deeds_recipient_index,
                    fallback,
                )
            }) {
                Ok(p) => p,
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Legacy plan error: {e}"), false);
                    });
                    return;
                }
            };
            let count = policy.allocations.len();
            let res = set_legacy_policy_with_seed(&seed, Some(policy.clone()), fee, primary)
                .or_else(|_| set_legacy_policy_with_seed(&seed, Some(policy), fee, fallback));
            match res {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    refresh_vault_and_legacy_from_node(
                        scoped_dir, mode, owner, primary, fallback, state,
                    );
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!(
                                "Saved Heartbeat Legacy Split plan ({count} recipient(s), private until finalized: {message})."
                            ),
                            true,
                        );
                    });
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                | Ok(NodeRpcResponse::Error(message)) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Legacy plan refused: {message}"), false);
                    });
                }
                Ok(other) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Unexpected Legacy reply: {other:?}"), false);
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Couldn't save Legacy plan: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::ClearLegacyPlan => {
            let snap = read_state(state);
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            let res = set_legacy_policy_with_seed(&seed, None, fee, primary)
                .or_else(|_| set_legacy_policy_with_seed(&seed, None, fee, fallback));
            match res {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    refresh_vault_and_legacy_from_node(
                        scoped_dir, mode, owner, primary, fallback, state,
                    );
                    mutate_state(state, |st| {
                        st.legacy.executor_card = None;
                        set_toast(
                            st,
                            format!("Cleared Heartbeat Legacy Split plan ({message})."),
                            true,
                        );
                    });
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                | Ok(NodeRpcResponse::Error(message)) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Clear plan refused: {message}"), false);
                    });
                }
                Ok(other) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Unexpected Legacy reply: {other:?}"), false);
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Couldn't clear Legacy plan: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::HeartbeatPing => {
            let snap = read_state(state);
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let res = heartbeat_ping_with_seed(&seed, primary)
                .or_else(|_| heartbeat_ping_with_seed(&seed, fallback));
            match res {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    refresh_vault_and_legacy_from_node(
                        scoped_dir, mode, owner, primary, fallback, state,
                    );
                    mutate_state(state, |st| {
                        set_toast(st, format!("Check-in complete ({message})."), true);
                    });
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                | Ok(NodeRpcResponse::Error(message)) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Heartbeat check-in: {message}"), false);
                    });
                }
                Ok(other) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Unexpected Heartbeat reply: {other:?}"), false);
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Heartbeat check-in failed: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::CancelLegacyClaim => {
            let snap = read_state(state);
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let (g_ctx, wots_ready) =
                probe_device_wots_guardian(scoped_dir, mode, seed, primary, state);
            let mut used_wots = false;
            let res = if wots_ready {
                match cancel_legacy_claim_with_seed(&seed, Some(&g_ctx), primary) {
                    Ok(resp @ NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                        used_wots = true;
                        Ok(resp)
                    }
                    _ => cancel_legacy_claim_with_seed(&seed, None, primary)
                        .or_else(|_| cancel_legacy_claim_with_seed(&seed, None, fallback)),
                }
            } else {
                cancel_legacy_claim_with_seed(&seed, None, primary)
                    .or_else(|_| cancel_legacy_claim_with_seed(&seed, None, fallback))
            };
            if used_wots {
                let _ = probe_device_wots_guardian(scoped_dir, mode, seed, primary, state);
            }
            match res {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    refresh_vault_and_legacy_from_node(
                        scoped_dir, mode, owner, primary, fallback, state,
                    );
                    mutate_state(state, |st| {
                        if let Some(os) = st.legacy.owner_status.as_mut() {
                            os.claim_started_epoch = None;
                        }
                        set_toast(
                            st,
                            format!("Legacy claim cancelled immediately ({message})."),
                            true,
                        );
                    });
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                | Ok(NodeRpcResponse::Error(message)) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Cancel Legacy claim: {message}"), false);
                    });
                }
                Ok(other) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Unexpected veto reply: {other:?}"), false);
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Cancel Legacy claim failed: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::ExportExecutorCard => {
            let (owner_addr, card_uri) = export_executor_card(&seed);
            mutate_state(state, |st| {
                st.legacy.executor_card = Some((owner_addr, card_uri));
                set_toast(
                    st,
                    "Exported Shielded Pool Executor Card (sweeps private pool notes into your Legacy Split without spend authority).",
                    true,
                );
            });
        }
        SafetyCommand::ScanFinalizedLegacies => {
            // Strict "Never Inform While Alive" invariant: queries ONLY finalized distributions
            // (`finalized_epoch.is_some()`) via `owner: None`.
            let snap = read_state(state);
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let res =
                scan_and_optionally_claim_finalized_legacies_with_seed(&seed, None, true, primary)
                    .or_else(|_| {
                        scan_and_optionally_claim_finalized_legacies_with_seed(
                            &seed, None, true, fallback,
                        )
                    });
            match res {
                Ok(found) => {
                    let mut total_claimed = Amount::ZERO;
                    for item in found
                        .iter()
                        .filter(|g| g.claimed && !g.claimed_amount.is_zero())
                    {
                        total_claimed = total_claimed.saturating_add(item.claimed_amount);
                        let memo = if item.personal_note.is_empty() {
                            format!(
                                "Finalized Legacy gift ({}.{:02}%)",
                                item.share_bps / 100,
                                item.share_bps % 100
                            )
                        } else {
                            format!(
                                "Finalized Legacy gift ({}.{:02}%): {}",
                                item.share_bps / 100,
                                item.share_bps % 100,
                                item.personal_note
                            )
                        };
                        record_in_book(
                            scoped_dir,
                            state,
                            &seed,
                            "received",
                            item.claimed_amount,
                            &item.one_time_address.short_hex(),
                            &memo,
                        );
                        after_balance_change(state, "received", item.claimed_amount);
                    }
                    let count = found.len();
                    mutate_state(state, |st| {
                        if st.active_mode == mode && st.pocket_address == owner {
                            st.legacy.finalized_gifts = found;
                            st.legacy.last_gift_scan_count = Some(count);
                        }
                        if count == 0 {
                            set_toast(
                                st,
                                "Checked finalized estates: no finalized Legacy gifts found for this wallet.",
                                true,
                            );
                        } else if !total_claimed.is_zero() {
                            set_toast(
                                st,
                                format!(
                                    "Claimed {} from {count} finalized Legacy gift(s).",
                                    total_claimed.format_display()
                                ),
                                true,
                            );
                        } else {
                            set_toast(
                                st,
                                format!(
                                    "Found {count} finalized Legacy gift(s) addressed to this wallet."
                                ),
                                true,
                            );
                        }
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!("Couldn't check finalized Legacy gifts: {e}"),
                            false,
                        );
                    });
                }
            }
        }
        SafetyCommand::SplitShamirShares {
            threshold,
            total_shares,
        } => {
            let entropy = os_random_32();
            match split_secret_shamir(&master_seed, threshold, total_shares, &entropy) {
                Ok(shares) => {
                    let cards: Vec<(u8, String, String)> = shares
                        .iter()
                        .map(|sh| (sh.index, sh.to_uri(), sh.format_guardian_card()))
                        .collect();
                    mutate_state(state, |st| {
                        st.shamir.threshold = threshold;
                        st.shamir.total_shares = total_shares;
                        st.shamir.generated_shares = cards;
                        set_toast(
                            st,
                            format!(
                                "Generated {total_shares} Guardian Share cards (any {threshold} reconstruct your wallet)."
                            ),
                            true,
                        );
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Shamir split error: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::ClearShamirShares
        | SafetyCommand::DismissExecutorCard
        | SafetyCommand::CombineShamirShares { .. } => unreachable!("handled above"),
    }
}

fn check_password(wallet_file: &Path, password: &str) -> Result<(), String> {
    let raw = std::fs::read(wallet_file).map_err(|_| "No wallet on this device.".to_owned())?;
    open_paired_wallet(&raw, password)
        .map(|_| ())
        .map_err(|_| xcr_sdk::DuressError::WrongPassword.to_string())
}

/// What setting a duress PIN does inside the decoy: the same checks and the same result on
/// screen, but nothing is written, so the real wallet's slot is never touched.
fn pretend_duress(
    wallet_file: &Path,
    password: &str,
    pin: &str,
    words: Option<&str>,
) -> Result<[u8; 32], String> {
    check_password(wallet_file, password)?;
    if pin.chars().count() < MIN_DURESS_PIN_LEN {
        return Err(xcr_sdk::DuressError::PinTooShort.to_string());
    }
    if pin == password {
        return Err(xcr_sdk::DuressError::PinIsPassword.to_string());
    }
    match words {
        Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}")),
        None => Ok(xcr_sdk::new_master_seed()),
    }
}

// ---------------------------------------------------------------------------------------------
// Send screen and review
// ---------------------------------------------------------------------------------------------
