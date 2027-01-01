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

//! The command worker: [`CommandCtx`] and the routing table from each [`UserCommand`] to its
//! handler.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_sdk::ZeroizingSeed;

use super::worker::Worker;

use super::command::UserCommand;
use super::snapshot::{ActiveNetworkMode, SharedUiState};
use super::{
    UnlockedSeed, cancellable, dex_ops, external, fiat_ops, history, keystore_ops, node_supervisor,
    ownership, pay_ops, settings_ops, spread_bot, swap_ops, tab_ops, together, trade_plans,
    updates, vault_ops, wallet_move_ops, wallet_rpc_endpoint,
};

/// What every command handler may use.
#[derive(Clone, Copy)]
///
/// It holds no data folder: where wallet data goes depends on the session (the app's folder,
/// or the duress PIN decoy's throwaway folder while it is open), and the commands that unlock
/// and lock change the session as they run. [`CommandCtx::data_dir`] asks the session each
/// time, so a command never writes to a folder the session has already left.
pub(super) struct CommandCtx<'a> {
    /// The app's own folder even while the decoy is open: the nodes, updates and the wallet
    /// file live here.
    pub(super) real_app_dir: &'a Path,
    pub(super) state: &'a SharedUiState,
    pub(super) unlocked_seed: &'a Arc<Mutex<Option<UnlockedSeed>>>,
    pub(super) bot_proxy_seed: &'a Arc<Mutex<Option<ZeroizingSeed>>>,
    pub(super) t_port: &'a Arc<Mutex<Option<u16>>>,
    pub(super) m_port: &'a Arc<Mutex<Option<u16>>>,
    pub(super) wallet_file: &'a Path,
    pub(super) pubkey_cache_file: &'a Path,
}

impl CommandCtx<'_> {
    /// Where wallet data goes now: the app's folder, or the throwaway folder of the duress
    /// PIN's decoy while it is open.
    pub(super) fn data_dir(&self) -> PathBuf {
        crate::safety_tab::data_dir(self.real_app_dir)
    }

    /// Scoped wallet anchor path for persistent `<wallet>.handlepins` TOFU verification and
    /// rotated-account lookup: points at `wallet.dat` during primary sessions and an isolated
    /// path inside the decoy's throwaway folder during duress sessions.
    pub(super) fn handle_pin_wallet_path(&self) -> PathBuf {
        self.data_dir().join("wallet.dat")
    }

    /// Where this command's wallet requests go ([`wallet_route`](super::wallet_route)).
    pub(super) fn wallet_rpc_endpoint(&self, mode: ActiveNetworkMode) -> SocketAddr {
        wallet_rpc_endpoint(mode, self.t_port, self.m_port)
    }
}

fn with_command_ctx<R>(
    real_app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
    t_port: &Arc<Mutex<Option<u16>>>,
    m_port: &Arc<Mutex<Option<u16>>>,
    f: impl FnOnce(&CommandCtx<'_>) -> R,
) -> R {
    let wallet_file = real_app_dir.join("wallet.dat");
    let pubkey_cache_file = real_app_dir.join("public_identity.hex");
    f(&CommandCtx {
        real_app_dir,
        state,
        unlocked_seed,
        bot_proxy_seed,
        t_port,
        m_port,
        wallet_file: &wallet_file,
        pubkey_cache_file: &pubkey_cache_file,
    })
}

/// Runs one command. Returns `false` once the worker should stop (the app is closing).
pub(super) fn handle_command(
    cmd: UserCommand,
    real_app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
    t_port: &Arc<Mutex<Option<u16>>>,
    m_port: &Arc<Mutex<Option<u16>>>,
) -> bool {
    let closing = matches!(cmd, UserCommand::ShutdownAll);
    with_command_ctx(
        real_app_dir,
        state,
        unlocked_seed,
        bot_proxy_seed,
        t_port,
        m_port,
        |ctx| {
            route(cmd, ctx);
            // Unlocking, locking, switching network and the decoy wallet all change which wallet
            // core's scam shield and Silent SOS watch.
            Worker::new(ctx).sync_guards();
        },
    );
    // Unlocking, locking, switching network and the decoy wallet all change which keys the
    // other-chain engine may hold.
    external::sync(real_app_dir, state, unlocked_seed);
    !closing
}

/// Tells core which network the app is on and which wallet is open, with the files of the
/// active wallet's data folder (a decoy session's own, while one is open). At start; after
/// every command [`handle_command`] does it ([`Worker::sync_guards`]).
pub(super) fn sync_guards(
    real_app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
    t_port: &Arc<Mutex<Option<u16>>>,
    m_port: &Arc<Mutex<Option<u16>>>,
) {
    with_command_ctx(
        real_app_dir,
        state,
        unlocked_seed,
        bot_proxy_seed,
        t_port,
        m_port,
        |ctx| Worker::new(ctx).sync_guards(),
    );
}

/// The routing table: one line per command, grouped as the handler modules are.
fn route(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    use UserCommand as C;
    match cmd {
        // The wallet: creating, unlocking, locking, moving to a new one.
        cmd @ C::CreateOrSetupWallet { .. } => {
            keystore_ops::handle_create_or_setup_wallet(cmd, ctx)
        }
        cmd @ C::UnlockWallet { .. } => keystore_ops::handle_unlock_wallet(cmd, ctx),
        C::LockWallet => keystore_ops::handle_lock_wallet(ctx),
        cmd @ C::CompleteOnboarding { .. } => keystore_ops::handle_complete_onboarding(cmd, ctx),
        cmd @ C::SetEarningEnabled(..) => keystore_ops::handle_set_earning_enabled(cmd, ctx),
        cmd @ C::PrepareWalletMove { .. } => wallet_move_ops::handle_prepare_wallet_move(cmd, ctx),
        cmd @ C::ConfirmWalletMove => wallet_move_ops::handle_confirm_wallet_move(cmd, ctx),
        C::DismissWalletMove => wallet_move_ops::handle_dismiss_wallet_move(ctx),
        C::ConfirmPhraseChecked => super::phrase_check::confirm(ctx),
        C::ConfirmPlateChecked => super::phrase_check::confirm_plate(ctx),
        cmd @ C::ChangeWalletPassword { .. } => {
            super::password_ops::handle_change_password(cmd, ctx)
        }

        // Settings, updates, networks and nodes.
        C::SetDarkMode(dark) => settings_ops::set_dark_mode(dark, ctx),
        C::SetThemePreference(pref) => settings_ops::set_theme_preference(pref, ctx),
        C::SetHighContrast(enabled) => settings_ops::set_high_contrast(enabled, ctx),
        C::SetReduceMotion(enabled) => settings_ops::set_reduce_motion(enabled, ctx),
        C::RefreshActivityHistory => history::handle_refresh_activity_history(ctx),
        C::SetHideFigures(hide) => settings_ops::set_hide_figures(hide, ctx),
        C::External(action) => external::handle_action(action, ctx),
        C::Notify { text, ok } => external::handle_notify(text, ok, ctx),
        C::SetCpuPowerMode(mode) => settings_ops::set_cpu_power_mode(mode, ctx),
        C::SetGpuBoostEnabled(enabled) => settings_ops::set_gpu_boost_enabled(enabled, ctx),
        C::SetAutoUpdateEnabled(enabled) => settings_ops::set_auto_update_enabled(enabled, ctx),
        C::CheckForUpdatesNow => updates::handle_check_for_updates_now(ctx),
        C::ApplyUpdateAndRestart => updates::handle_apply_update_and_restart(ctx),
        C::AddNode(text) => settings_ops::add_node(&text, ctx),
        C::SetActiveNetwork(mode) => settings_ops::set_active_network(mode, ctx),
        C::ShutdownAll => node_supervisor::handle_shutdown_all(ctx),

        // Paying and being paid.
        cmd @ C::SendSimplePayment { .. } => pay_ops::handle_send_simple_payment(cmd, ctx),
        cmd @ C::SendNativeCurrency { .. } => pay_ops::handle_send_native_currency(cmd, ctx),
        cmd @ C::ClaimHandle { .. } => pay_ops::handle_claim_handle(cmd, ctx),
        cmd @ C::CreateDrop { .. } => pay_ops::handle_create_drop(cmd, ctx),
        cmd @ C::RedeemGiftOrHeldPayment { .. } => {
            pay_ops::handle_redeem_gift_or_held_payment(cmd, ctx)
        }
        cmd @ C::ExportTaxRecords { .. } => history::handle_export_tax_records(cmd, ctx),
        C::Together(cmd) => together::handle(cmd, ctx),
        C::GroupTabs(cmd) => Worker::new(ctx).handle_group_tabs(cmd),
        C::Milestones(cmd) => Worker::new(ctx).handle_milestones(cmd),
        C::CashLinks(cmd) => Worker::new(ctx).handle_cash_links(cmd),
        C::Metered(cmd) => Worker::new(ctx).handle_metered(cmd),
        C::Lightning(cmd) => Worker::new(ctx).handle_lightning(cmd),
        C::TradeKeys(cmd) => Worker::new(ctx).handle_trade_keys(cmd),
        C::Tax(cmd) => Worker::new(ctx).handle_tax(cmd),
        C::PresignedLater(cmd) => Worker::new(ctx).handle_presigned_later(cmd),
        C::Tills(cmd) => Worker::new(ctx).handle_tills(cmd),
        C::Warranty(cmd) => Worker::new(ctx).handle_warranty(cmd),
        C::ShieldedPool(cmd) => Worker::new(ctx).handle_shielded_pool(cmd),
        C::KeyRotation(cmd) => Worker::new(ctx).handle_key_rotation(cmd),
        C::Multisig(cmd) => Worker::new(ctx).handle_multisig(cmd),
        C::ColdSign(cmd) => Worker::new(ctx).handle_cold_sign(cmd),
        C::Subscriptions(cmd) => Worker::new(ctx).handle_subscriptions(cmd),
        C::DailyLimit(cmd) => crate::daily_limit_card::handle_backend_command(
            cmd,
            ctx.real_app_dir,
            ctx.state,
            ctx.unlocked_seed,
        ),
        C::Cancellable(cmd) => cancellable::handle(cmd, ctx),
        C::Shield(cmd) => Worker::new(ctx).handle_shield(cmd),
        C::Estate(cmd) => Worker::new(ctx).handle_estate(cmd),
        C::Sos(cmd) => Worker::new(ctx).handle_sos(cmd),
        C::Ownership(cmd) => ownership::handle(cmd, ctx),

        // The Safety Vault.
        cmd @ C::VaultDeposit { .. } => vault_ops::handle_vault_deposit(cmd, ctx),
        cmd @ C::VaultQueueWithdraw { .. } => vault_ops::handle_vault_queue_withdraw(cmd, ctx),
        C::VaultEmergencyUndo { id } => vault_ops::handle_vault_emergency_undo(id, ctx),

        // The exchange.
        C::SelectExchangeAsset(asset_id) => dex_ops::handle_select_exchange_asset(asset_id, ctx),
        C::RefreshExchangeNow => dex_ops::handle_refresh_exchange_now(ctx),
        cmd @ C::ExecuteBestPriceSwap { .. } => dex_ops::handle_execute_best_price_swap(cmd, ctx),
        cmd @ C::PlaceLimitOrder { .. } => dex_ops::handle_place_limit_order(cmd, ctx),
        cmd @ C::CancelLimitOrder { .. } => dex_ops::handle_cancel_limit_order(cmd, ctx),
        cmd @ C::ModifyPoolLiquidity { .. } => dex_ops::handle_modify_pool_liquidity(cmd, ctx),
        cmd @ C::LaunchAssetAndOptionalPool { .. } => {
            dex_ops::handle_launch_asset_and_optional_pool(cmd, ctx)
        }
        cmd @ C::StartSpreadBot { .. } => spread_bot::handle_start_spread_bot(cmd, ctx),
        C::StopSpreadBot => spread_bot::handle_stop_spread_bot(ctx),
        cmd @ C::PayConverting { .. } => trade_plans::handle_pay_converting(cmd, ctx),
        cmd @ C::RunBundle { .. } => trade_plans::handle_run_bundle(cmd, ctx),

        // Cross-chain swaps.
        cmd @ C::PostCrossChainOffer { .. } => swap_ops::handle_post_cross_chain_offer(cmd, ctx),
        C::AcceptSwapOffer { offer_id } => swap_ops::handle_accept_swap_offer(offer_id, ctx),
        C::CancelSwapOffer { offer_id } => swap_ops::handle_cancel_swap_offer(offer_id, ctx),
        cmd @ C::LockCrossChainHtlc { .. } => swap_ops::handle_lock_cross_chain_htlc(cmd, ctx),
        C::ClaimCrossChainHtlc {
            escrow_hex,
            preimage_hex,
        } => swap_ops::handle_claim_cross_chain_htlc(&escrow_hex, &preimage_hex, ctx),
        C::RefundCrossChainHtlc { escrow_id } => {
            swap_ops::handle_refund_cross_chain_htlc(escrow_id, ctx)
        }
        C::ProbeBitcoinP2wshAddress {
            address,
            expected_sats,
        } => swap_ops::handle_probe_bitcoin_p2wsh_address(address, expected_sats, ctx),

        // Peer-to-peer fiat.
        cmd @ C::PostP2pFiatOffer { .. } => fiat_ops::handle_post_p2p_fiat_offer(cmd, ctx),
        cmd @ C::LockP2pFiatEscrow { .. } => fiat_ops::handle_lock_p2p_fiat_escrow(cmd, ctx),
        cmd @ C::ImportP2pFiatTicket { .. } => fiat_ops::handle_import_p2p_fiat_ticket(cmd, ctx),
        cmd @ C::BuyerSignFiatSent { .. } => fiat_ops::handle_buyer_sign_fiat_sent(cmd, ctx),
        cmd @ C::SellerReleaseFiatEscrow { .. } => {
            fiat_ops::handle_seller_release_fiat_escrow(cmd, ctx)
        }

        // Tabs that carry out their own commands.
        C::Payments(action) => tab_ops::payments(action, ctx),
        C::Family(action) => tab_ops::family(action, ctx),
        C::Guardian(action) => tab_ops::guardian(action, ctx),
        C::Offline(action) => tab_ops::offline(action, ctx),
        C::Outbox(cmd) => tab_ops::outbox(cmd, ctx),
        C::HomeNode(cmd) => super::home_node::handle(cmd, ctx),
        C::Safety(cmd) => tab_ops::safety(cmd, ctx),
        C::Merchant(action) => tab_ops::merchant(action, ctx),
    }
}
