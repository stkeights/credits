// SPDX-License-Identifier: Apache-2.0

//! The command worker: [`CommandCtx`] and the dispatch from each [`UserCommand`] to its handler.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

use xcr_cli::cli_htlc_claim;
use xcr_cli::swaps::refund_htlc;
use xcr_net::NodeRpcResponse;
use xcr_node::{set_gpu_zk_boost_enabled, set_ponc_miner_threads};
use xcr_sdk::ZeroizingSeed;

use crate::atomic_swap::probe_bitcoin_p2wsh_utxo;
use crate::updater::{
    AutoUpdateStatus, apply_staged_update_and_relaunch, download_and_verify_staged_binary,
};

use super::command::UserCommand;
use super::dex_ops::{
    handle_cancel_limit_order, handle_execute_best_price_swap,
    handle_launch_asset_and_optional_pool, handle_modify_pool_liquidity, handle_place_limit_order,
    refresh_exchange_snapshot,
};
use super::fiat_ops::{
    handle_buyer_sign_fiat_sent, handle_import_p2p_fiat_ticket, handle_lock_p2p_fiat_escrow,
    handle_post_p2p_fiat_offer, handle_seller_release_fiat_escrow,
};
use super::history::handle_export_tax_records;
use super::keystore_ops::{
    handle_complete_onboarding, handle_create_or_setup_wallet, handle_set_earning_enabled,
    handle_unlock_wallet,
};
use super::node_supervisor::{ensure_node_running, stop_node_if_running};
use super::pay_ops::{
    handle_claim_handle, handle_create_drop, handle_redeem_gift_or_held_payment,
    handle_send_native_currency, handle_send_simple_payment,
};
use super::persist::{format_settings_body, write_settings_body};
use super::session::{restore_real_wallet_view, switch_network};
use super::snapshot::{
    ActiveNetworkMode, SharedUiState, WalletMove, mutate_state, read_state, set_toast,
};
use super::spread_bot::handle_configure_spread_bot;
use super::swap_ops::{
    handle_lock_cross_chain_htlc, handle_post_cross_chain_offer, refresh_swaps_and_fiat_snapshot,
};
use super::updates::run_background_update_cycle;
use super::vault_ops::{
    handle_vault_deposit, handle_vault_emergency_undo, handle_vault_queue_withdraw,
};
use super::wallet_move_ops::{handle_confirm_wallet_move, handle_prepare_wallet_move};
use super::{
    UnlockedSeed, cancellable, fallback_rpc_endpoint, ownership, together, trade_plans,
    wallet_route, wallet_rpc_endpoint,
};

/// What every command handler may use.
#[derive(Clone, Copy)]
pub(super) struct CommandCtx<'a> {
    pub(super) app_dir: &'a Path,
    pub(super) state: &'a SharedUiState,
    pub(super) unlocked_seed: &'a Arc<Mutex<Option<UnlockedSeed>>>,
    pub(super) bot_proxy_seed: &'a Arc<Mutex<Option<ZeroizingSeed>>>,
    pub(super) t_port: &'a Arc<Mutex<Option<u16>>>,
    pub(super) m_port: &'a Arc<Mutex<Option<u16>>>,
    pub(super) wallet_file: &'a Path,
    pub(super) pubkey_cache_file: &'a Path,
}

impl CommandCtx<'_> {
    /// Where this command's wallet requests go ([`wallet_route`]).
    pub(super) fn wallet_rpc_endpoint(&self, mode: ActiveNetworkMode) -> SocketAddr {
        wallet_rpc_endpoint(mode, self.t_port, self.m_port)
    }
}

pub(super) fn handle_command(
    cmd: UserCommand,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
    t_port: &Arc<Mutex<Option<u16>>>,
    m_port: &Arc<Mutex<Option<u16>>>,
) -> bool {
    let wallet_file = app_dir.join("wallet.dat");
    let pubkey_cache_file = app_dir.join("public_identity.hex");
    // While the duress PIN's decoy is open, wallet data goes to its throwaway folder.
    let real_app_dir = app_dir;
    let data_dir = crate::safety_tab::data_dir(app_dir);
    let app_dir = data_dir.as_path();

    let ctx = CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        bot_proxy_seed,
        t_port,
        m_port,
        wallet_file: &wallet_file,
        pubkey_cache_file: &pubkey_cache_file,
    };
    match cmd {
        cmd @ UserCommand::CreateOrSetupWallet { .. } => {
            if !handle_create_or_setup_wallet(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::UnlockWallet { .. } => {
            if !handle_unlock_wallet(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::LockWallet => {
            *unlocked_seed.lock().unwrap() = None;
            *bot_proxy_seed.lock().unwrap() = None;
            mutate_state(state, |st| {
                st.shamir = Default::default();
                st.legacy.executor_card = None;
                st.exchange.spread_bot.enabled = false;
                if crate::safety_tab::end_session(st) {
                    // The decoy closed: show the real wallet's locked screen and data again.
                    restore_real_wallet_view(real_app_dir, &pubkey_cache_file, st);
                }
                st.locked = true;
                set_toast(
                    st,
                    "Wallet locked (background earning continues safely!).",
                    true,
                );
            });
        }

        cmd @ UserCommand::CompleteOnboarding { .. } => {
            if !handle_complete_onboarding(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::SetEarningEnabled(..) => {
            if !handle_set_earning_enabled(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::SetDarkMode(dark) => {
            let settings_body = mutate_state(state, |st| {
                st.dark_mode = dark;
                format_settings_body(st)
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::SetHideFigures(hide) => {
            let settings_body = mutate_state(state, |st| {
                st.hide_figures = hide;
                format_settings_body(st)
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::SetCpuPowerMode(mode) => {
            let threads = mode.thread_count();
            set_ponc_miner_threads(threads);
            let settings_body = mutate_state(state, |st| {
                st.cpu_power_mode = mode;
                st.active_threads = threads;
                let body = format_settings_body(st);
                set_toast(
                    st,
                    format!(
                        "⚡ CPU Power set to {threads} thread(s) — rewards scale with compute!"
                    ),
                    true,
                );
                body
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::SetGpuBoostEnabled(enabled) => {
            set_gpu_zk_boost_enabled(enabled);
            let settings_body = mutate_state(state, |st| {
                st.gpu_boost_enabled = enabled;
                let body = format_settings_body(st);
                let msg = if enabled {
                    "🎮 GPU ZK Boost ON (0W idle until transactions flow)."
                } else {
                    "⏸ GPU ZK Boost paused (CPU-only earning active)."
                };
                set_toast(st, msg, true);
                body
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::SetAutoUpdateEnabled(enabled) => {
            let settings_body = mutate_state(state, |st| {
                st.auto_update_enabled = enabled;
                let body = format_settings_body(st);
                set_toast(
                    st,
                    if enabled {
                        "🔄 Automatic signed updates enabled."
                    } else {
                        "Manual update mode set."
                    },
                    true,
                );
                body
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::CheckForUpdatesNow => {
            let dir_c = real_app_dir.to_path_buf();
            let state_c = Arc::clone(state);
            thread::spawn(move || {
                run_background_update_cycle(&dir_c, &state_c, true);
            });
        }

        UserCommand::ApplyUpdateAndRestart => {
            let maybe_manifest = match &read_state(state).update_status {
                AutoUpdateStatus::StagedReady { manifest } => Some(manifest.clone()),
                AutoUpdateStatus::Available { manifest } => Some(manifest.clone()),
                _ => None,
            };
            if let Some(manifest) = maybe_manifest {
                let app_dir = real_app_dir;
                let staged_file = app_dir.join("staged-xcr-desktop.exe");
                if !staged_file.exists()
                    && let Err(e) = download_and_verify_staged_binary(app_dir, &manifest)
                {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Update error: {e}"), false)
                    });
                    return true;
                }
                stop_node_if_running(t_port);
                stop_node_if_running(m_port);
                if let Err(e) = apply_staged_update_and_relaunch(app_dir, &manifest) {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Update error: {e}"), false)
                    });
                }
            }
        }

        UserCommand::AddNode(text) => {
            let mode = read_state(state).active_mode;
            let port = match mode {
                ActiveNetworkMode::PracticeTestnet => 9501,
                ActiveNetworkMode::MainnetLiveOrStandby => 9500,
            };
            let text = text.trim();
            let parsed = text.parse::<SocketAddr>().ok().or_else(|| {
                text.parse::<std::net::IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, port))
            });
            mutate_state(state, |st| match parsed {
                Some(addr) => {
                    wallet_route::add_node_by_hand(mode, addr);
                    set_toast(st, format!("Added {addr} to your nodes."), true);
                }
                None => set_toast(
                    st,
                    "That isn't a node address. Use an IP address, with :port if it isn't the usual one.",
                    false,
                ),
            });
        }

        UserCommand::SetActiveNetwork(mode) => {
            if mode == ActiveNetworkMode::MainnetLiveOrStandby && read_state(state).seed_outdated {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "Move to a new wallet before using mainnet: this wallet's key can be guessed.",
                        false,
                    );
                });
                return true;
            }
            switch_network(real_app_dir, state, unlocked_seed, bot_proxy_seed, mode);
            let snap = read_state(state);
            if mode == ActiveNetworkMode::MainnetLiveOrStandby
                && snap.onboarding_done
                && snap.earning_enabled
                && !snap.seed_outdated
                && let Some(mainnet_pk) = snap.mainnet_pubkey
            {
                ensure_node_running(real_app_dir, true, mainnet_pk, m_port);
            }
        }

        cmd @ UserCommand::SendSimplePayment { .. } => {
            if !handle_send_simple_payment(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ClaimHandle { .. } => {
            if !handle_claim_handle(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::CreateDrop { .. } => {
            if !handle_create_drop(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::RedeemGiftOrHeldPayment { .. } => {
            if !handle_redeem_gift_or_held_payment(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::Together(cmd) => together::handle(cmd, &ctx),

        UserCommand::Cancellable(cmd) => cancellable::handle(cmd, &ctx),

        cmd @ UserCommand::VaultDeposit { .. } => {
            if !handle_vault_deposit(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::VaultQueueWithdraw { .. } => {
            if !handle_vault_queue_withdraw(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::VaultEmergencyUndo { id } => {
            handle_vault_emergency_undo(id, &ctx);
        }

        cmd @ UserCommand::ExportTaxRecords { .. } => {
            if !handle_export_tax_records(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::SelectExchangeAsset(asset_id) => {
            mutate_state(state, |st| st.exchange.selected_asset = Some(asset_id));
        }

        UserCommand::RefreshExchangeNow => {
            let snap = read_state(state);
            let primary = ctx.wallet_rpc_endpoint(snap.active_mode);
            let fallback = fallback_rpc_endpoint(snap.active_mode);
            refresh_exchange_snapshot(snap.pocket_address, primary, fallback, state, None);
        }

        cmd @ UserCommand::ExecuteBestPriceSwap { .. } => {
            if !handle_execute_best_price_swap(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::PayConverting { .. } => trade_plans::handle_pay_converting(cmd, &ctx),
        cmd @ UserCommand::RunBundle { .. } => trade_plans::handle_run_bundle(cmd, &ctx),

        cmd @ UserCommand::PlaceLimitOrder { .. } => {
            if !handle_place_limit_order(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::CancelLimitOrder { .. } => {
            if !handle_cancel_limit_order(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ModifyPoolLiquidity { .. } => {
            if !handle_modify_pool_liquidity(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ConfigureSpreadBot { .. } => {
            if !handle_configure_spread_bot(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::LaunchAssetAndOptionalPool { .. } => {
            if !handle_launch_asset_and_optional_pool(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::PostCrossChainOffer { .. } => {
            if !handle_post_cross_chain_offer(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::LockCrossChainHtlc { .. } => {
            if !handle_lock_cross_chain_htlc(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::ClaimCrossChainHtlc {
            escrow_hex,
            preimage_hex,
        } => {
            let snap = read_state(state);
            let addr = snap.pocket_address;
            let mode = snap.active_mode;
            let ep = ctx.wallet_rpc_endpoint(mode);
            match cli_htlc_claim(escrow_hex.trim(), preimage_hex.trim(), ep) {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    mutate_state(state, |st| set_toast(st, format!("🔓 {message}"), true));
                    refresh_swaps_and_fiat_snapshot(
                        addr,
                        ep,
                        fallback_rpc_endpoint(mode),
                        state,
                        None,
                    );
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                    mutate_state(state, |st| set_toast(st, message, false));
                }
                Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
                _ => {}
            }
        }

        UserCommand::RefundCrossChainHtlc { escrow_id } => {
            let snap = read_state(state);
            let addr = snap.pocket_address;
            let mode = snap.active_mode;
            let ep = ctx.wallet_rpc_endpoint(mode);
            match refund_htlc(escrow_id, ep) {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    mutate_state(state, |st| set_toast(st, format!("↩ {message}"), true));
                    refresh_swaps_and_fiat_snapshot(
                        addr,
                        ep,
                        fallback_rpc_endpoint(mode),
                        state,
                        None,
                    );
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                    mutate_state(state, |st| set_toast(st, message, false));
                }
                Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
                _ => {}
            }
        }

        UserCommand::ProbeBitcoinP2wshAddress { address } => {
            let state_c = Arc::clone(state);
            thread::spawn(move || {
                let msg = match probe_bitcoin_p2wsh_utxo(&address) {
                    Ok(s) => s,
                    Err(e) => e,
                };
                mutate_state(&state_c, |st| {
                    st.atomic_swaps.btc_address_probe_status = msg;
                });
            });
        }

        cmd @ UserCommand::PostP2pFiatOffer { .. } => {
            if !handle_post_p2p_fiat_offer(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::LockP2pFiatEscrow { .. } => {
            if !handle_lock_p2p_fiat_escrow(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ImportP2pFiatTicket { .. } => {
            if !handle_import_p2p_fiat_ticket(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::BuyerSignFiatSent { .. } => {
            if !handle_buyer_sign_fiat_sent(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::SellerReleaseFiatEscrow { .. } => {
            if !handle_seller_release_fiat_escrow(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::SendNativeCurrency { .. } => {
            if !handle_send_native_currency(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::PrepareWalletMove { .. } => {
            if !handle_prepare_wallet_move(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ConfirmWalletMove => {
            if !handle_confirm_wallet_move(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::DismissWalletMove => {
            mutate_state(state, |st| st.wallet_move = WalletMove::Idle);
        }

        UserCommand::Ownership(c) => {
            ownership::handle(c, &ctx);
        }

        UserCommand::ShutdownAll => {
            stop_node_if_running(t_port);
            stop_node_if_running(m_port);
            return false;
        }

        UserCommand::Payments(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::payments_tab::handle(action, app_dir, state, unlocked_seed, node);
        }
        UserCommand::Family(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::family_tab::handle(action, app_dir, state, unlocked_seed, node);
        }
        UserCommand::Guardian(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::family_tab::handle_guardian(action, app_dir, state, unlocked_seed, node);
        }

        UserCommand::Offline(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::offline_tab::handle(action, app_dir, state, unlocked_seed, node);
        }
        UserCommand::Safety(cmd) => {
            let mode = read_state(state).active_mode;
            let primary = ctx.wallet_rpc_endpoint(mode);
            let fallback = fallback_rpc_endpoint(mode);
            crate::safety_tab::handle(
                cmd,
                real_app_dir,
                &wallet_file,
                state,
                unlocked_seed,
                primary,
                fallback,
            );
        }
        UserCommand::Merchant(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::merchant_tab::handle(action, app_dir, state, unlocked_seed, node);
        }
    }
    true
}
