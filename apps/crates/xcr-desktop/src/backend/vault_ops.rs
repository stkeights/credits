// SPDX-License-Identifier: Apache-2.0

//! The Safety Vault: deposits, queued withdrawals and the emergency undo.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use xcr_net::NodeRpcResponse;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::display::now_unix_secs;
use super::history::record_in_book;
use super::persist::{format_vault_state_body, write_vault_state_for_mode};
use super::snapshot::{
    ActiveNetworkMode, SharedUiState, mode_net_tag, mutate_state, read_state, set_toast,
};
use super::{UnlockedSeed, fallback_rpc_endpoint};

/// Syncs live on-chain `VaultState` and metadata-only owner `LegacyOwnerStatusWire` for `(owner, mode)`,
/// guarding against stale cross-network poll replies.
pub(crate) fn refresh_vault_and_legacy_from_node(
    app_dir: &Path,
    mode: ActiveNetworkMode,
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
    state: &SharedUiState,
) {
    if let Ok(info) = xcr_cli::vault_and_legacy_cli::fetch_vault_state(primary, &owner)
        .or_else(|_| xcr_cli::vault_and_legacy_cli::fetch_vault_state(fallback, &owner))
    {
        let synced_vault = crate::state::vault_state_from_wire(&info);
        let body = format_vault_state_body(&synced_vault);
        let accepted = mutate_state(state, |st| {
            if st.active_mode == mode && st.pocket_address == owner {
                st.vault = synced_vault;
                st.vault_onchain = true;
                true
            } else {
                false
            }
        });
        if accepted {
            write_vault_state_for_mode(app_dir, mode, &body);
        }
    }

    if let Ok(leg_st) = xcr_cli::vault_and_legacy_cli::fetch_legacy_owner_status(&owner, primary)
        .or_else(|_| xcr_cli::vault_and_legacy_cli::fetch_legacy_owner_status(&owner, fallback))
    {
        mutate_state(state, |st| {
            if st.active_mode == mode && st.pocket_address == owner {
                st.legacy.owner_status = Some(leg_st);
            }
        });
    }
}

/// Checks whether this device holds an active WOTS+ Guardian key for `seed` on `mode`, updating
/// `st.guardian` in place and returning `(PaymentsCtx, has_ready_wots_guardian)`.
pub(crate) fn probe_device_wots_guardian<'a>(
    app_dir: &'a Path,
    mode: ActiveNetworkMode,
    seed: [u8; 32],
    node: SocketAddr,
    state: &SharedUiState,
) -> (xcr_cli::payments::PaymentsCtx<'a>, bool) {
    let ctx = xcr_cli::payments::PaymentsCtx {
        seed: Some(seed),
        node,
        dir: app_dir,
        network: mode_net_tag(mode),
        now_unix: now_unix_secs(),
    };
    let mut g_view = read_state(state).guardian.clone();
    let _ = xcr_cli::guardian::run(
        xcr_cli::guardian::GuardianAction::Refresh,
        &ctx,
        &mut g_view,
    );
    let ready = matches!(
        g_view.status,
        xcr_cli::guardian::GuardianStatus::Ready { .. }
    );
    mutate_state(state, |st| {
        if st.active_mode == mode {
            st.guardian = g_view;
        }
    });
    (ctx, ready)
}

pub(super) fn handle_vault_deposit(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::VaultDeposit { amount_str } = cmd else {
        unreachable!("dispatched by command")
    };
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let Some(amt) = parse_decimal_xcr(&amount_str).filter(|a| !a.is_zero()) else {
        mutate_state(state, |st| {
            set_toast(st, "Enter a valid amount (e.g. 10.00).", false);
        });
        return;
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let snap = read_state(state);
    if amt.saturating_add(fee) > snap.available_wallet_balance() {
        mutate_state(state, |st| {
            set_toast(
                st,
                "Enter an amount up to your Available Wallet Balance (plus network fee).",
                false,
            );
        });
        return;
    }
    let mode = snap.active_mode;
    let owner = snap.pocket_address;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);
    let res = xcr_cli::vault_and_legacy_cli::vault_deposit_with_seed(
        &seed,
        amt,
        xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        primary,
    )
    .or_else(|_| {
        xcr_cli::vault_and_legacy_cli::vault_deposit_with_seed(
            &seed,
            amt,
            xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            fee,
            fallback,
        )
    });
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        }) => {
            record_in_book(
                app_dir,
                state,
                &seed,
                xcr_sdk::KIND_MOVED_OUT,
                amt,
                &contract_id.to_hex(),
                "Safety Vault deposit",
            );
            refresh_vault_and_legacy_from_node(app_dir, mode, owner, primary, fallback, state);
            mutate_state(state, |st| {
                if st.active_mode == mode && st.vault_onchain {
                    st.balance = st
                        .balance
                        .checked_sub(amt.saturating_add(fee))
                        .unwrap_or(st.balance);
                }
                set_toast(
                    st,
                    format!(
                        "Moved {} into your 24-Hour Safety Vault ({message}).",
                        amt.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault deposit: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!("Unexpected Safety Vault reply: {other:?}"),
                    false,
                );
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault deposit failed: {e}"), false);
            });
        }
    }
}

pub(crate) fn submit_vault_queue_withdraw(
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    destination_opt: Option<&str>,
    amount_str: &str,
    primary: SocketAddr,
    fallback: SocketAddr,
) {
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let Some(amt) = parse_decimal_xcr(amount_str).filter(|a| !a.is_zero()) else {
        mutate_state(state, |st| {
            set_toast(st, "Enter a valid withdrawal amount.", false);
        });
        return;
    };
    let snap = read_state(state);
    if amt > snap.vault.balance {
        mutate_state(state, |st| {
            set_toast(st, "Amount exceeds parked Safety Vault balance.", false);
        });
        return;
    }
    let mode = snap.active_mode;
    let owner = snap.pocket_address;
    let dest = match destination_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_dest) => match xcr_cli::cli_resolve_pocket_address(raw_dest, primary)
            .or_else(|_| xcr_cli::cli_resolve_pocket_address(raw_dest, fallback))
        {
            Ok(a) => a,
            Err(e) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Invalid withdrawal destination: {e}"), false);
                });
                return;
            }
        },
        None => owner,
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let res = xcr_cli::vault_and_legacy_cli::vault_queue_withdrawal_with_seed(
        &seed, dest, amt, fee, primary,
    )
    .or_else(|_| {
        xcr_cli::vault_and_legacy_cli::vault_queue_withdrawal_with_seed(
            &seed, dest, amt, fee, fallback,
        )
    });
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => {
            refresh_vault_and_legacy_from_node(app_dir, mode, owner, primary, fallback, state);
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "Queued Safety Vault withdrawal of {} ({message}).",
                        amt.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault withdrawal: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!("Unexpected Safety Vault reply: {other:?}"),
                    false,
                );
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault withdrawal failed: {e}"), false);
            });
        }
    }
}

pub(super) fn handle_vault_queue_withdraw(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::VaultQueueWithdraw { amount_str } = cmd else {
        unreachable!("dispatched by command")
    };
    let mode = read_state(state).active_mode;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);
    submit_vault_queue_withdraw(
        app_dir,
        state,
        unlocked_seed,
        None,
        &amount_str,
        primary,
        fallback,
    );
}

pub(super) fn handle_vault_emergency_undo(id: u64, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let snap = read_state(state);
    let mode = snap.active_mode;
    let owner = snap.pocket_address;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);

    let (g_ctx, wots_ready) = probe_device_wots_guardian(app_dir, mode, seed, primary, state);
    let mut used_wots = false;
    let res = if wots_ready {
        match xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(
            &seed,
            id,
            Some(&g_ctx),
            primary,
        ) {
            Ok(resp @ NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                used_wots = true;
                Ok(resp)
            }
            _ => xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(
                &seed, id, None, primary,
            )
            .or_else(|_| {
                xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(
                    &seed, id, None, fallback,
                )
            }),
        }
    } else {
        xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(&seed, id, None, primary)
            .or_else(|_| {
                xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(
                    &seed, id, None, fallback,
                )
            })
    };

    if used_wots {
        let _ = probe_device_wots_guardian(app_dir, mode, seed, primary, state);
    }

    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            amount,
            message,
            ..
        }) => {
            refresh_vault_and_legacy_from_node(app_dir, mode, owner, primary, fallback, state);
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "Emergency cancel complete: restored {} to Safety Vault ({message}).",
                        amount.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Cancel error: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Unexpected cancel reply: {other:?}"), false);
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Emergency cancel failed: {e}"), false);
            });
        }
    }
}
