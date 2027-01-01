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

//! The background poll of the network and the wallet, and the automatic mainnet rollover.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_BTC_GENESIS_CHECKPOINT, VerifiableGenesisBeacon,
};
use xcr_node::{
    gpu_zk_device_name, is_gpu_zk_boost_enabled, local_gpu_zk_evals_per_sec,
    local_ponc_epoch_weight, local_ponc_hashrate_hps,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount};
use xcr_sdk::ZeroizingSeed;
use xcr_wallet::cli_scan_and_claim_stealth_v2_with_seed;

use super::dex_ops::refresh_exchange_snapshot;
use super::display::{now_unix_ms, now_unix_secs, seconds_to_official_mainnet};
use super::history::with_book;
use super::node_supervisor::{ensure_node_running, stop_node_if_running};
use super::persist::{
    format_settings_body, format_vault_state_body, write_settings_body, write_vault_state_for_mode,
};
use super::rpc_pool::PollerRpcPool;
use super::session::switch_network;
use super::snapshot::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, mutate_state, pass_for_view, read_state,
    set_toast,
};
use super::spread_bot::run_spread_bot_tick;
use super::swap_ops::refresh_swaps_and_fiat_snapshot;
use super::tick_wallet::TickWallet;
use super::vault_ops::{
    VAULT_RETURN_WORDS, feed_returned_home, observe_with_vault, refresh_vault_and_legacy_from_node,
};
use super::wallet_route::{PortSlot, fallback_answered};
use super::{UnlockedSeed, cancellable, fallback_rpc_endpoint, wallet_route, wallet_rpc_endpoint};
use super::{shield, sos};

/// About every half minute, the scam shield's co-pilot notes and the Silent SOS guardian's
/// watch run (each asks the network nothing for a wallet that has nothing to watch).
const GUARD_EVERY_TICKS: u64 = 20;

/// Once core says mainnet may be open, a mainnet node is asked whether it is this often (about
/// every half minute), until one says it is.
const MAINNET_CHECK_EVERY_TICKS: u64 = 20;

/// How long a mainnet node gets to answer that question.
const MAINNET_CHECK_TIMEOUT: Duration = Duration::from_millis(900);

/// Whether mainnet could have opened by `now_unix`, by core's own rules: core's genesis time has
/// come and this build of core carries the pinned Bitcoin checkpoint it needs to accept mainnet's
/// opening at all. Both live in core: a launch on the official date, or an earlier one, comes
/// with a core release that sets them, and the app follows with no change of its own. Until
/// this is true nothing asks the network.
pub(crate) fn mainnet_may_be_open(now_unix: u64) -> bool {
    MAINNET_BTC_GENESIS_CHECKPOINT.is_some()
        && !matches!(
            VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None),
            GenesisStandbyStatus::StandbyCountdown { .. }
        )
}

/// Whether a mainnet node's answer says mainnet is open: the node has left genesis standby
/// (sealed beyond Epoch 0, minted supply, or reporting active miners).
pub(crate) fn reply_says_mainnet_open(resp: &NodeRpcResponse) -> bool {
    match resp {
        NodeRpcResponse::NetworkTelemetry {
            epoch,
            circulating_supply,
            active_miners,
            ..
        } => epoch.0 > 0 || !circulating_supply.is_zero() || *active_miners > 0,
        NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            ..
        } => epoch.0 > 0 || !circulating_supply.is_zero(),
        _ => false,
    }
}

/// Asks a mainnet node whether mainnet has opened: Desktop's own mainnet node when it runs (it
/// checks the Bitcoin genesis proof itself), otherwise a node from Desktop's list for mainnet.
fn ask_whether_mainnet_open(m_port: &PortSlot) -> bool {
    let own = *m_port.lock().unwrap();
    let target = match own {
        Some(port) => std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        None => fallback_rpc_endpoint(ActiveNetworkMode::MainnetLiveOrStandby),
    };
    let res = rpc_call(
        target,
        &NodeRpcRequest::GetNetworkTelemetry,
        MAINNET_CHECK_TIMEOUT,
    );
    if own.is_none() {
        fallback_answered(ActiveNetworkMode::MainnetLiveOrStandby, target, res.is_ok());
    }
    res.is_ok_and(|resp| reply_says_mainnet_open(&resp))
}

/// Checks whether `st.auto_mainnet_armed` should move the app to mainnet: it does once a mainnet
/// node has said mainnet is open (`st.mainnet_open`), never at a set time. Disarms
/// `st.auto_mainnet_armed` as it fires, so the user can switch back to the practice network
/// afterwards and stay there.
pub(crate) fn evaluate_auto_mainnet_rollover(st: &mut UiSnapshot) -> (bool, Option<String>) {
    if st.auto_mainnet_armed && st.mainnet_open {
        st.auto_mainnet_armed = false;
        let should_switch =
            st.active_mode == ActiveNetworkMode::PracticeTestnet && !st.seed_outdated;
        (should_switch, Some(format_settings_body(st)))
    } else {
        (false, None)
    }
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
    let now_unix = now_unix_secs();
    let mainnet_opened = tick.is_multiple_of(MAINNET_CHECK_EVERY_TICKS)
        && !read_state(state).mainnet_open
        && mainnet_may_be_open(now_unix)
        && ask_whether_mainnet_open(m_port);
    let secs_to_mainnet = seconds_to_official_mainnet(now_unix);
    let hps = local_ponc_hashrate_hps();
    let weight = local_ponc_epoch_weight();
    let gpu_on = is_gpu_zk_boost_enabled();
    let gpu_eps = local_gpu_zk_evals_per_sec();
    let maybe_gpu_dev = gpu_zk_device_name();
    let now_ms = now_unix_ms();

    let (initialized, go_mainnet, maybe_settings_body, maybe_vault_info, view_dir) = mutate_state(
        state,
        |st| {
            if mainnet_opened {
                st.mainnet_open = true;
            }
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
                            "Your Safety Vault withdrawal of {} has arrived in your available balance.",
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
            // Move to mainnet once it has opened, if armed, and disarm so the user can switch
            // back to the practice network afterwards.
            let (go_mainnet, settings_body) = evaluate_auto_mainnet_rollover(st);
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
    // From here on, one wallet for the whole tick: the one on screen now. If another opens while
    // the tick runs, nothing the tick finds is shown for it, and no file is written for it.
    let wallet = TickWallet::read(real_app_dir, state, unlocked_seed);
    let _view = pass_for_view(wallet.addr, wallet.mode);
    let (active_mode, addr, app_dir) = (wallet.mode, wallet.addr, wallet.dir.as_path());
    let seed_here = || wallet.seed(real_app_dir, unlocked_seed);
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
        finalized_tx_count,
        connected_peers,
        active_miners,
        peers_seen_24h,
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
            st.node_telemetry.peers_seen_24h = peers_seen_24h;
            st.node_telemetry.finalized_tx_count = finalized_tx_count;
            st.node_online = true;
        });
    }

    // Refresh elastic fee rooms and supply-line work-credit telemetry every ~15 seconds.
    if tick == 1 || tick.is_multiple_of(10) {
        if let Ok(NodeRpcResponse::FeeMarketInfo {
            elastic_active,
            fast_pay_min_fee_bits,
            contract_min_fee_bits,
            pool_min_fee_bits,
            ..
        }) = rpc_pool.call_prefer_primary(primary, fallback, &NodeRpcRequest::GetFeeMarket)
        {
            mutate_state(state, |st| {
                st.node_telemetry.fee_market_loaded = true;
                st.node_telemetry.elastic_fee_active = elastic_active;
                st.node_telemetry.fast_pay_min_fee_bits = fast_pay_min_fee_bits;
                st.node_telemetry.contract_min_fee_bits = contract_min_fee_bits;
                st.node_telemetry.pool_min_fee_bits = pool_min_fee_bits;
            });
        }
        if let Ok(NodeRpcResponse::WorkCreditRate {
            last_verified_work,
            last_distributed_bits,
            ..
        }) = rpc_pool.call_prefer_primary(primary, fallback, &NodeRpcRequest::GetWorkCreditRate)
        {
            mutate_state(state, |st| {
                st.node_telemetry.work_rate_loaded = true;
                st.node_telemetry.last_verified_work = last_verified_work;
                st.node_telemetry.last_distributed_bits = last_distributed_bits;
            });
        }
    }

    let account_res = rpc_pool.call_prefer_primary(
        primary,
        fallback,
        &NodeRpcRequest::GetAccount { address: addr },
    );

    if let Ok(NodeRpcResponse::AccountInfo { found, balance, .. }) = account_res {
        // Keep the tax history in step with the balance (only while unlocked: it's encrypted
        // with the seed). Changes while locked are picked up at the next unlocked reading.
        // It counts Account plus Safety Vault, both read now, so moving XCR into the Safety
        // Vault and back home is not taken for income (see `observe_with_vault`).
        let vault = match rpc_pool.call_prefer_primary(
            primary,
            fallback,
            &NodeRpcRequest::GetVaultState { owner: addr },
        ) {
            Ok(NodeRpcResponse::VaultInfo(vault)) => Some(vault),
            _ => None,
        };
        if let Some(seed) = seed_here()
            && let Some(vault) = &vault
        {
            let account = if found { balance } else { Amount::ZERO };
            if let Some((kind, amount)) =
                observe_with_vault(app_dir, addr, active_mode, &seed, account, vault, state)
            {
                crate::safety_tab::after_balance_change(state, kind, amount);
                mutate_state(state, |st| {
                    super::history::load_activity_history_into_snapshot(
                        app_dir,
                        addr,
                        active_mode,
                        &seed,
                        st,
                    );
                });
            }
        }
        // A withdrawal home landing in the Account is the person's own money coming back, not
        // something earned or received: the feed says so, as the history does.
        let from_vault = vault.as_ref().map_or(Amount::ZERO, |v| {
            feed_returned_home(addr, active_mode, v, state)
        });
        mutate_state(state, |st| {
            let new_bal = if found { balance } else { Amount::ZERO };
            let start = *st.session_start_balance.get_or_insert(new_bal);
            if new_bal > st.balance && st.session_start_balance.is_some() && !st.balance.is_zero() {
                let delta = new_bal.checked_sub(st.balance).unwrap_or(Amount::ZERO);
                let home = from_vault.min(delta);
                let rest = delta.checked_sub(home).unwrap_or(Amount::ZERO);
                if !home.is_zero() {
                    st.recent_events
                        .push_front(format!("{VAULT_RETURN_WORDS} +{}", home.format_display(),));
                }
                if !rest.is_zero() {
                    // The balance rose by more than came home from the vault: a payment or a
                    // reward, which a balance reading can't tell apart. Plain words, and no
                    // network epoch number: the feed is for people, not for the node.
                    st.recent_events
                        .push_front(format!("Received or earned +{}", rest.format_display(),));
                }
                while st.recent_events.len() > 25 {
                    st.recent_events.pop_back();
                }
            }
            st.balance = new_bal;
            st.session_earned = new_bal.checked_sub(start).unwrap_or(Amount::ZERO);
            let xcr_f64 = new_bal.bits() as f64 / xcr_primitives::BITS_PER_CREDIT as f64;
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
        // A payment that came with a till's or an order's label gets its own line, so the shop
        // sees where it came in (`crate::tills`); the rest are added up as before.
        let (labelled, total_in) = crate::tills::split_incoming(
            matches
                .iter()
                .filter(|(_, _, was_claimed, _, _)| *was_claimed)
                .map(|m| (m.1, m.4.as_deref())),
        );
        if !labelled.is_empty() || !total_in.is_zero() {
            mutate_state(state, |st| {
                super::history::load_activity_history_into_snapshot(
                    app_dir,
                    addr,
                    active_mode,
                    &seed,
                    st,
                );
                for (amount, label) in &labelled {
                    let shown = st.display_amount(*amount);
                    set_toast(st, format!("Received {shown} for {label}"), true);
                }
                if !total_in.is_zero() {
                    set_toast(
                        st,
                        format!("Received a private payment +{}", total_in.format_display()),
                        true,
                    );
                }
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
        // The tax report's prices: the reference prices just fetched, beside new payments.
        if let Some(seed) = &seed {
            let feeds: Vec<_> = read_state(state)
                .exchange
                .price_feeds
                .iter()
                .map(|f| {
                    (
                        f.feed_id.clone(),
                        f.median_micros,
                        f.reporter_count,
                        f.updated_unix,
                    )
                })
                .collect();
            super::tax::stamp_new_payments(app_dir, addr, active_mode, seed, &feeds);
        }
        cancellable::poll(app_dir, state, seed, primary);
        if let Some(s) = seed
            && read_state(state).node_online
        {
            refresh_vault_and_legacy_from_node(
                app_dir,
                active_mode,
                addr,
                &s,
                primary,
                fallback,
                state,
            );
        }
    }

    // Refresh Cross-Chain Atomic Swaps, auto-claim matching HTLCs, & refresh P2P Fiat Reputation every ~6s:
    if tick == 1 || tick.is_multiple_of(4) {
        refresh_swaps_and_fiat_snapshot(
            addr,
            active_mode,
            primary,
            fallback,
            state,
            Some(rpc_pool),
        );
    }

    // Run non-withdrawal `TradeOnly` Spread Bot cycle every ~12 seconds if armed:
    if tick.is_multiple_of(8) {
        run_spread_bot_tick(primary, state, bot_proxy_seed);
    }
}
