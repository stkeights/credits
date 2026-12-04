// SPDX-License-Identifier: Apache-2.0

//! The background poll of the network and the wallet, and the automatic mainnet rollover.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use xcr_cli::cli_scan_and_claim_stealth_v2_with_seed;
use xcr_consensus::{GenesisStandbyStatus, VerifiableGenesisBeacon};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_node::{
    gpu_zk_device_name, is_gpu_zk_boost_enabled, local_gpu_zk_evals_per_sec,
    local_ponc_epoch_weight, local_ponc_hashrate_hps,
};
use xcr_sdk::ZeroizingSeed;
use xcr_types::{Address, Amount};

use super::dex_ops::refresh_exchange_snapshot;
use super::display::{now_unix_ms, now_unix_secs};
use super::history::with_book;
use super::node_supervisor::{ensure_node_running, stop_node_if_running};
use super::persist::{
    format_settings_body, format_vault_state_body, write_settings_body, write_vault_state_for_mode,
};
use super::rpc_pool::PollerRpcPool;
use super::session::switch_network;
use super::snapshot::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, mutate_state, read_state, set_toast,
};
use super::spread_bot::run_spread_bot_tick;
use super::swap_ops::refresh_swaps_and_fiat_snapshot;
use super::vault_ops::refresh_vault_and_legacy_from_node;
use super::{UnlockedSeed, cancellable, fallback_rpc_endpoint, wallet_route, wallet_rpc_endpoint};
use super::{shield, sos};

/// About every half minute, the scam shield's co-pilot notes and the Silent SOS guardian's
/// watch run (each asks the network nothing for a wallet that has nothing to watch).
const GUARD_EVERY_TICKS: u64 = 20;

/// Checks whether `st.auto_mainnet_armed` should trigger the automatic `2027-01-01T00:00:00Z`
/// rollover (`now_unix >= MAINNET_GENESIS_UNLOCK_UNIX`). Disarms `st.auto_mainnet_armed = false`
/// immediately upon firing so the user can manually switch back to Testnet afterwards if desired.
pub(crate) fn evaluate_auto_mainnet_rollover(
    st: &mut UiSnapshot,
    now_unix: u64,
) -> (bool, Option<String>) {
    if st.auto_mainnet_armed && now_unix >= crate::state::MAINNET_GENESIS_UNLOCK_UNIX {
        st.auto_mainnet_armed = false;
        let should_switch =
            st.active_mode == ActiveNetworkMode::PracticeTestnet && !st.seed_outdated;
        (should_switch, Some(format_settings_body(st)))
    } else {
        (false, None)
    }
}

/// The unlocked wallet's seed, while `data_dir` is still where its data goes. A wallet can lock
/// and another (the decoy, or the real one) open while a tick runs; a session is set before its
/// seed is and ended after it is cleared, so a seed this returns is never paired with another
/// wallet's folder: the decoy's data never lands in the app's folder, nor the real wallet's in
/// a decoy's.
pub(super) fn session_seed(
    real_app_dir: &Path,
    data_dir: &Path,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
) -> Option<[u8; 32]> {
    let seed = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())?;
    (crate::safety_tab::data_dir(real_app_dir) == data_dir).then_some(seed)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn poll_network_and_wallet(
    tick: u64,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
    t_port: &Arc<Mutex<Option<u16>>>,
    m_port: &Arc<Mutex<Option<u16>>>,
    rpc_pool: &mut PollerRpcPool,
    sync_watch: &mut wallet_route::SyncWatch,
    scanned_non_mine: &mut HashSet<Address>,
    last_scan_scope: &mut Option<(Address, ActiveNetworkMode)>,
) {
    let real_app_dir = app_dir;
    // While the duress PIN's decoy is open, its history goes to its throwaway folder.
    let data_dir = crate::safety_tab::data_dir(app_dir);
    let app_dir = data_dir.as_path();
    let seed_here = || session_seed(real_app_dir, &data_dir, unlocked_seed);
    let now_unix = now_unix_secs();
    let secs_to_mainnet =
        match VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None) {
            GenesisStandbyStatus::StandbyCountdown {
                seconds_remaining, ..
            } => seconds_remaining,
            _ => 0,
        };
    let hps = local_ponc_hashrate_hps();
    let weight = local_ponc_epoch_weight();
    let gpu_on = is_gpu_zk_boost_enabled();
    let gpu_eps = local_gpu_zk_evals_per_sec();
    let maybe_gpu_dev = gpu_zk_device_name();
    let now_ms = now_unix_ms();

    let (initialized, go_mainnet, maybe_settings_body, maybe_vault_info, view_dir) = mutate_state(
        state,
        |st| {
            st.seconds_to_mainnet = secs_to_mainnet;
            st.hashrate_hps = hps;
            st.local_epoch_weight = weight;
            st.gpu_boost_enabled = gpu_on;
            st.gpu_evals_per_sec = gpu_eps;
            if let Some(dev_name) = maybe_gpu_dev
                && st.gpu_device_name != dev_name
            {
                st.gpu_device_name = dev_name;
            }
            // Only run local fallback vault timer when not yet synced with on-chain `GetVaultState`:
            let vault_info = if !st.vault_onchain {
                let matured = st.vault.release_matured(now_ms);
                if !matured.is_empty() {
                    let released = matured
                        .iter()
                        .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount));
                    set_toast(
                        st,
                        format!(
                            "✔ 24h Safety Vault withdrawal matured: {} moved to Available Wallet Balance.",
                            released.format_display()
                        ),
                        true,
                    );
                    Some((st.active_mode, format_vault_state_body(&st.vault)))
                } else {
                    None
                }
            } else {
                None
            };
            // Automatically switch to Mainnet whenever `2027-01-01T00:00:00Z` arrives if armed,
            // and immediately disarm so the user can manually switch back to Testnet afterwards!
            let (go_mainnet, settings_body) = evaluate_auto_mainnet_rollover(st, now_unix);
            // The folder of the wallet this view is of, read with it: a session starts and ends
            // with the view, so the decoy's vault and settings never go to the app's folder.
            let view_dir = crate::safety_tab::data_dir(real_app_dir);
            (
                st.initialized,
                go_mainnet,
                settings_body,
                vault_info,
                view_dir,
            )
        },
    );
    if let Some((v_mode, body)) = maybe_vault_info {
        write_vault_state_for_mode(&view_dir, v_mode, &body);
    }
    if let Some(settings_body) = maybe_settings_body {
        write_settings_body(&view_dir, &settings_body);
    }
    if go_mainnet {
        // Stop the practice testnet node so 100% of CPU/GPU PoNC capacity goes to Mainnet.
        stop_node_if_running(t_port);
        // Mainnet's keys and address, not just its view ([`UnlockedSeed`]).
        switch_network(
            real_app_dir,
            state,
            unlocked_seed,
            bot_proxy_seed,
            ActiveNetworkMode::MainnetLiveOrStandby,
        );
        let snap = read_state(state);
        if snap.onboarding_done
            && snap.earning_enabled
            && !snap.seed_outdated
            && let Some(mainnet_pk) = snap.mainnet_pubkey
        {
            ensure_node_running(real_app_dir, true, mainnet_pk, m_port);
        }
    }
    let (active_mode, addr) = {
        let snap = read_state(state);
        (snap.active_mode, snap.pocket_address)
    };
    if !initialized {
        return;
    }

    if *last_scan_scope != Some((addr, active_mode)) {
        scanned_non_mine.clear();
        *last_scan_scope = Some((addr, active_mode));
    }

    // Decide first whether the own node has caught up, so this tick's wallet reads go to the
    // right place ([`wallet_route`]).
    let own_port = wallet_route::own_node_port(active_mode, t_port, m_port);
    let telem = sync_watch.check(active_mode, own_port, rpc_pool);
    let primary = wallet_rpc_endpoint(active_mode, t_port, m_port);
    let fallback = fallback_rpc_endpoint(active_mode);

    if let Some(NodeRpcResponse::NetworkTelemetry {
        epoch,
        circulating_supply,
        total_burned,
        connected_peers,
        active_miners,
        ..
    }) = telem
    {
        mutate_state(state, |st| {
            if epoch.0 != st.epoch {
                st.epoch = epoch.0;
                st.last_epoch_change = Instant::now();
            }
            st.circulating_supply = circulating_supply;
            st.total_burned = total_burned;
            st.connected_peers = connected_peers;
            st.active_miners = active_miners;
            st.node_online = true;
        });
    }

    let pocket_res = rpc_pool.call_prefer_primary(
        primary,
        fallback,
        &NodeRpcRequest::GetPocket { address: addr },
    );

    if let Ok(NodeRpcResponse::PocketInfo { found, balance, .. }) = pocket_res {
        // Keep the tax history in step with the balance (only while unlocked: it's encrypted
        // with the seed). Changes while locked are picked up at the next unlocked reading.
        if let Some(seed) = seed_here() {
            let seen = if found { balance } else { Amount::ZERO };
            if let Some((kind, amount)) =
                with_book(app_dir, addr, active_mode, |b| b.observe(&seed, seen))
            {
                crate::safety_tab::after_balance_change(state, kind, amount);
            }
        }
        mutate_state(state, |st| {
            let new_bal = if found { balance } else { Amount::ZERO };
            let start = *st.session_start_balance.get_or_insert(new_bal);
            if new_bal > st.balance && st.session_start_balance.is_some() && !st.balance.is_zero() {
                let delta = new_bal.checked_sub(st.balance).unwrap_or(Amount::ZERO);
                let ep_num = st.epoch;
                st.recent_events.push_front(format!(
                    "⚡ Earned / Received +{} (Epoch #{ep_num})",
                    delta.format_display(),
                ));
                while st.recent_events.len() > 25 {
                    st.recent_events.pop_back();
                }
            }
            st.balance = new_bal;
            st.session_earned = new_bal.checked_sub(start).unwrap_or(Amount::ZERO);
            let xcr_f64 = new_bal.bits() as f64 / 1_000_000.0;
            if st
                .balance_history
                .last()
                .is_none_or(|&last| (last - xcr_f64).abs() > 1e-7)
                || tick.is_multiple_of(4)
            {
                st.balance_history.push(xcr_f64);
                if st.balance_history.len() > 60 {
                    st.balance_history.remove(0);
                }
            }
        });
    }

    // Background zero-click Stealth incoming sweep every ~9 seconds when unlocked (in-memory + O(1) negative cache):
    if tick.is_multiple_of(6)
        && let Some(seed) = seed_here()
        && let Ok((_, matches)) =
            cli_scan_and_claim_stealth_v2_with_seed(&seed, primary, true, Some(scanned_non_mine))
    {
        // A co-pilot's or a guardian's message rides on a payment of a few bits: kept for the
        // passes that read them, and not shown as money someone sent.
        let stub = shield::notes_stub(app_dir, &addr, active_mode);
        let is_note = |memo: &Option<String>| memo.as_deref().is_some_and(shield::is_protocol_note);
        for m in matches.iter().filter(|m| m.2 && is_note(&m.4)) {
            shield::keep_note(&stub, &seed, m.4.as_deref().unwrap_or(""));
        }
        let matches: Vec<_> = matches.into_iter().filter(|m| !is_note(&m.4)).collect();
        for (_, amount, _, _, memo) in matches.iter().filter(|m| m.2) {
            with_book(app_dir, addr, active_mode, |b| {
                b.record(
                    &seed,
                    xcr_sdk::kind_for_private_payment(memo.as_deref()),
                    *amount,
                    "Private payment",
                    memo.as_deref().unwrap_or(""),
                );
            });
            let kind = xcr_sdk::kind_for_private_payment(memo.as_deref());
            crate::safety_tab::after_balance_change(state, kind, *amount);
        }
        let total_in = matches
            .iter()
            .filter(|(_, _, was_claimed, _, _)| *was_claimed)
            .fold(Amount::ZERO, |s, (_, a, _, _, _)| s.saturating_add(*a));
        if !total_in.is_zero() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "✔ Auto-received private payment +{}",
                        total_in.format_display()
                    ),
                    true,
                );
            });
        }
    }

    // The co-pilot's and the guardian's passes, after the sweep so their notes are on file.
    // Every wallet runs them the same way, the decoy too.
    if tick.is_multiple_of(GUARD_EVERY_TICKS)
        && let Some(seed) = seed_here()
    {
        shield::poll(state, app_dir, &seed, primary);
        sos::poll(state, app_dir, &seed, primary);
    }

    // Refresh tokens, liquidity pools, open orders, and on-chain Safety Vault / Legacy status:
    if tick == 1 || tick.is_multiple_of(2) {
        refresh_exchange_snapshot(addr, primary, fallback, state, Some(rpc_pool));
        let seed = seed_here();
        cancellable::poll(app_dir, state, seed, primary);
        if seed.is_some() && read_state(state).node_online {
            refresh_vault_and_legacy_from_node(
                app_dir,
                active_mode,
                addr,
                primary,
                fallback,
                state,
            );
        }
    }

    // Refresh Cross-Chain Atomic Swaps, auto-claim matching HTLCs, & refresh P2P Fiat Reputation every ~6s:
    if tick == 1 || tick.is_multiple_of(4) {
        refresh_swaps_and_fiat_snapshot(addr, primary, fallback, state, Some(rpc_pool));
    }

    // Run non-withdrawal `TradeOnly` Spread Bot cycle every ~12 seconds if armed:
    if tick.is_multiple_of(8) {
        run_spread_bot_tick(primary, state, bot_proxy_seed);
    }
}
