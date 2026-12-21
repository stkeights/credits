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

//! [`DesktopController`]: loads the wallet and settings at startup and spawns the worker threads.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use std::{env, fs, thread};

use xcr_node::{register_gpu_zk_prover, set_gpu_zk_boost_enabled, set_ponc_miner_threads};
use xcr_primitives::Address;
use xcr_sdk::{
    ZeroizingSeed, encode_mnemonic_24, format_backup_card_24, is_encrypted_wallet_bytes,
    open_wallet_bytes,
};
use xcr_wallet::fiat_escrow::load_fiat_escrows;

use crate::gpu_wgpu::WgpuZkProver;
use crate::updater::cleanup_old_binary_on_startup;

use super::command::UserCommand;
use super::dispatch::handle_command;
use super::node_supervisor::ensure_node_running;
use super::persist::{apply_settings_text, load_vault_state_for_mode};
use super::poller::poll_network_and_wallet;
use super::rpc_pool::PollerRpcPool;
use super::session::{
    apply_cached_identity, apply_derived_identity, derive_identity_from_seed_for_wallet,
    read_identity_cache,
};
use super::snapshot::{ActiveNetworkMode, SharedUiState, UiSnapshot, mutate_state, read_state};
use super::updates::run_background_update_cycle;
use super::wallet_move_ops::note_seed_check;
use super::{UnlockedSeed, wallet_route};

pub struct DesktopController {
    pub app_dir: PathBuf,
    pub state: SharedUiState,
    pub cmd_tx: mpsc::Sender<UserCommand>,
    unlocked_seed: Arc<Mutex<Option<UnlockedSeed>>>,
}

pub fn default_app_data_dir() -> PathBuf {
    if let Ok(appdata) = env::var("APPDATA")
        && !appdata.is_empty()
    {
        return PathBuf::from(appdata).join("Credits");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Credits");
        }
        #[cfg(not(target_os = "macos"))]
        {
            return PathBuf::from(home).join(".credits-desktop");
        }
    }
    PathBuf::from("./credits-desktop-data")
}

impl DesktopController {
    pub fn start(egui_ctx: eframe::egui::Context) -> Self {
        cleanup_old_binary_on_startup();
        let app_dir = default_app_data_dir();
        let _ = xcr_secrets::ensure_owner_only_dir(&app_dir);
        // After an update, the command line tool beside the app becomes this release's too.
        crate::bundled_cli::refresh_in_background(app_dir.clone());

        let unlocked_seed: Arc<Mutex<Option<UnlockedSeed>>> = Arc::new(Mutex::new(None));
        let (cmd_tx, cmd_rx) = mpsc::channel::<UserCommand>();

        let (state, initial_earning, initial_mainnet) = bootstrap_wallet(&app_dir, &unlocked_seed);
        let controller = Self {
            app_dir,
            state,
            cmd_tx,
            unlocked_seed,
        };
        controller.start_workers(egui_ctx, cmd_rx, initial_earning, initial_mainnet);
        controller
    }

    fn start_workers(
        &self,
        egui_ctx: eframe::egui::Context,
        cmd_rx: mpsc::Receiver<UserCommand>,
        initial_earning: bool,
        initial_mainnet: bool,
    ) {
        let app_dir = &self.app_dir;
        let state = &self.state;
        let unlocked_seed = &self.unlocked_seed;
        let cmd_tx = &self.cmd_tx;
        let testnet_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
        let mainnet_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
        let bot_proxy_seed: Arc<Mutex<Option<ZeroizingSeed>>> = Arc::new(Mutex::new(None));

        // Probe cross-platform `wgpu` (`DX12` / `Metal` / `Vulkan`) hardware adapter asynchronously:
        {
            let state_g = Arc::clone(state);
            let ctx_g = egui_ctx.clone();
            thread::spawn(move || {
                match WgpuZkProver::probe() {
                    Some(prover) => {
                        let name = prover.device_name().to_owned();
                        register_gpu_zk_prover(Arc::new(prover));
                        mutate_state(&state_g, |st| st.gpu_device_name = name);
                    }
                    None => {
                        mutate_state(&state_g, |st| {
                            st.gpu_device_name = String::from(
                                "No graphics card found, so the processor proves alone",
                            );
                        });
                    }
                }
                ctx_g.request_repaint();
            });
        }

        // The wallet's assets on other chains, on a thread of their own.
        {
            let ctx_x = egui_ctx.clone();
            super::external::start(Arc::new(move || ctx_x.request_repaint()));
        }

        // Spawn command processor thread:
        {
            let app_dir_c = app_dir.clone();
            let state_c = Arc::clone(state);
            let seed_c = Arc::clone(unlocked_seed);
            let bot_c = Arc::clone(&bot_proxy_seed);
            let t_port_c = Arc::clone(&testnet_port);
            let m_port_c = Arc::clone(&mainnet_port);
            let ctx_c = egui_ctx.clone();

            thread::spawn(move || {
                super::external::sync(&app_dir_c, &state_c, &seed_c);
                // A wallet opened at start (one without a password) is shown to core as any
                // unlock is.
                super::dispatch::sync_guards(
                    &app_dir_c, &state_c, &seed_c, &bot_c, &t_port_c, &m_port_c,
                );
                if initial_earning {
                    let snap = read_state(&state_c);
                    if let (Some(practice), Some(mainnet)) =
                        (snap.practice_pubkey, snap.mainnet_pubkey)
                    {
                        ensure_node_running(&app_dir_c, false, practice, &t_port_c);
                        if initial_mainnet {
                            ensure_node_running(&app_dir_c, true, mainnet, &m_port_c);
                        }
                    }
                }

                while let Ok(cmd) = cmd_rx.recv() {
                    if let Some(label) = busy_label_for(&cmd) {
                        mutate_state(&state_c, |st| st.busy_label = Some(label.to_owned()));
                        ctx_c.request_repaint();
                    }
                    let keep_going = handle_command(
                        cmd, &app_dir_c, &state_c, &seed_c, &bot_c, &t_port_c, &m_port_c,
                    );
                    mutate_state(&state_c, |st| st.busy_label = None);
                    ctx_c.request_repaint();
                    if !keep_going {
                        break;
                    }
                }
            });
        }

        // Background cryptographically verified auto-update checker (5s after launch + every 30m):
        {
            let app_dir_u = app_dir.clone();
            let state_u = Arc::clone(state);
            let ctx_u = egui_ctx.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(5));
                loop {
                    run_background_update_cycle(&app_dir_u, &state_u, false);
                    ctx_u.request_repaint();
                    thread::sleep(Duration::from_secs(1_800));
                }
            });
        }

        // Spawn 1.5s non-blocking telemetry & auto-stealth-sweep poller thread:
        {
            let app_dir_p = app_dir.clone();
            let state_p = Arc::clone(state);
            let seed_p = Arc::clone(unlocked_seed);
            let bot_p = Arc::clone(&bot_proxy_seed);
            let t_port_p = Arc::clone(&testnet_port);
            let m_port_p = Arc::clone(&mainnet_port);
            let ctx_p = egui_ctx;
            let cmd_p = cmd_tx.clone();

            thread::spawn(move || {
                let mut tick = 0u64;
                let mut rpc_pool = PollerRpcPool::default();
                let mut sync_watch = wallet_route::SyncWatch::default();
                let mut scanned_non_mine: HashSet<Address> = HashSet::new();
                let mut last_scan_scope: Option<(Address, ActiveNetworkMode)> = None;
                loop {
                    thread::sleep(Duration::from_millis(1_500));
                    tick = tick.wrapping_add(1);
                    // About every ten minutes, a short list of nodes asks for introductions.
                    if tick % 400 == 1 {
                        wallet_route::introduce_if_short(read_state(&state_p).active_mode);
                    }
                    poll_network_and_wallet(
                        tick,
                        &app_dir_p,
                        &state_p,
                        &seed_p,
                        &bot_p,
                        &t_port_p,
                        &m_port_p,
                        &mut rpc_pool,
                        &mut sync_watch,
                        &mut scanned_non_mine,
                        &mut last_scan_scope,
                    );
                    // The outbox: loaded for each wallet, and sent once the app is back online.
                    super::outbox::tick(&state_p, &cmd_p);
                    // Lightning locks: loaded for each wallet, and taken back past their time limit.
                    super::lightning::tick(&state_p, &cmd_p);
                    // Use this computer from your phone: the port, the code and the phone.
                    if tick % 4 == 1 {
                        super::home_node::refresh(&app_dir_p, &state_p);
                    }
                    ctx_p.request_repaint();
                }
            });
        }
    }

    /// Signs an `xcrown1_` address ownership proof for `challenge`, or `None` while locked.
    pub fn prove_ownership_if_unlocked(
        &self,
        challenge: &str,
    ) -> Option<Result<String, xcr_sdk::OwnershipError>> {
        let chain = read_state(&self.state).active_mode.chain_domain();
        let guard = self.unlocked_seed.lock().unwrap();
        Some(xcr_sdk::prove_account_ownership(
            &chain,
            guard.as_ref()?.as_bytes(),
            challenge,
        ))
    }

    pub fn export_mnemonic_if_unlocked(&self) -> Option<(String, String)> {
        let seed_bytes = {
            let guard = self.unlocked_seed.lock().unwrap();
            // The recovery words are the master seed's: they restore the wallet on every network.
            ZeroizingSeed::new(*guard.as_ref()?.master())
        };
        let addr = read_state(&self.state).short_address.clone();
        let words = encode_mnemonic_24(seed_bytes.as_bytes());
        let card = format!(
            "=== CREDITS (XCR) 24-WORD RECOVERY BACKUP CARD ===\nWallet Address: {addr}\n\n{}\nKeep these 24 words strictly private and offline.\n",
            format_backup_card_24(seed_bytes.as_bytes())
        );
        Some((words, card))
    }

    /// The same secret as the recovery words, as the 11 rows of a metal plate
    /// (`xcr_sdk::format_century_backup_plate`), while unlocked. Never saved.
    pub fn export_plate_if_unlocked(&self) -> Option<String> {
        let guard = self.unlocked_seed.lock().unwrap();
        Some(xcr_sdk::format_century_backup_plate(
            guard.as_ref()?.master(),
        ))
    }

    /// Confirms that `password` opens `wallet.dat` to the currently unlocked wallet's master seed
    /// (works for both the main wallet and a duress PIN decoy session without modifying disk).
    pub fn verify_passphrase_if_unlocked(&self, password: &str) -> bool {
        let current_master = {
            let guard = self.unlocked_seed.lock().unwrap();
            let Some(seed) = guard.as_ref() else {
                return false;
            };
            ZeroizingSeed::new(*seed.master())
        };
        let wallet_file = self.app_dir.join("wallet.dat");
        let Ok(raw) = fs::read(&wallet_file) else {
            return false;
        };
        if let Ok(opened) = xcr_sdk::open_any_wallet(&raw, Some(password)) {
            return opened.seed.as_bytes() == current_master.as_bytes();
        }
        false
    }
}

/// Status text shown beside a spinner while a slow signing, proving, or network command runs.
fn busy_label_for(cmd: &UserCommand) -> Option<&'static str> {
    use UserCommand as C;
    match cmd {
        C::ShieldedPool(super::shielded_pool::ShieldedPoolCommand::Refresh) => {
            Some("Scanning private pool…")
        }
        C::ShieldedPool(_) => Some("Signing and proving…"),
        C::KeyRotation(super::key_rotation::KeyRotationCommand::Refresh) => {
            Some("Checking key status…")
        }
        C::KeyRotation(_) => Some("Signing key rotation…"),
        C::SendSimplePayment { .. }
        | C::SendNativeCurrency { .. }
        | C::ClaimHandle { .. }
        | C::CreateDrop { .. }
        | C::RedeemGiftOrHeldPayment { .. }
        | C::VaultDeposit { .. }
        | C::VaultQueueWithdraw { .. }
        | C::VaultEmergencyUndo { .. }
        | C::ExecuteBestPriceSwap { .. }
        | C::PayConverting { .. }
        | C::RunBundle { .. }
        | C::PlaceLimitOrder { .. }
        | C::CancelLimitOrder { .. }
        | C::ModifyPoolLiquidity { .. }
        | C::LaunchAssetAndOptionalPool { .. }
        | C::LockCrossChainHtlc { .. }
        | C::ClaimCrossChainHtlc { .. }
        | C::RefundCrossChainHtlc { .. }
        | C::ConfirmWalletMove
        | C::Cancellable(_)
        | C::Subscriptions(
            super::subscriptions::SubscriptionsCommand::CreateMandate { .. }
            | super::subscriptions::SubscriptionsCommand::PullMandate { .. }
            | super::subscriptions::SubscriptionsCommand::UndoPull { .. }
            | super::subscriptions::SubscriptionsCommand::CancelMandate { .. },
        )
        | C::Multisig(super::multisig::MultisigCommand::SignShare { .. })
        | C::ColdSign(
            super::cold_sign::ColdSignCommand::PrepareTransfer { .. }
            | super::cold_sign::ColdSignCommand::SignOffline { .. }
            | super::cold_sign::ColdSignCommand::BroadcastReply { .. },
        ) => Some("Signing and proving…"),
        _ => None,
    }
}

fn bootstrap_wallet(
    app_dir: &Path,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
) -> (SharedUiState, bool, bool) {
    let wallet_file = app_dir.join("wallet.dat");
    let settings_file = app_dir.join("settings.txt");
    let pubkey_cache_file = app_dir.join("public_identity.hex");

    // Load existing settings & wallet state on startup (before publishing shared Arc):
    let mut initial_earning = false;
    let mut initial_mainnet = true;
    let mut init_st = UiSnapshot::default();
    if let Ok(cfg_txt) = fs::read_to_string(&settings_file) {
        apply_settings_text(&cfg_txt, &mut init_st);
    }
    // The app's own lists of nodes, for when its node can't take wallet requests.
    wallet_route::open_peer_books(app_dir);
    load_vault_state_for_mode(app_dir, init_st.active_mode, &mut init_st.vault);
    // Core keeps one network per process, mainnet unless told: tell it the saved one first.
    xcr_wallet::set_cli_network(init_st.active_mode.network());
    set_ponc_miner_threads(init_st.cpu_power_mode.thread_count());
    set_gpu_zk_boost_enabled(init_st.gpu_boost_enabled);
    if wallet_file.exists()
        && let Ok(raw) = fs::read(&wallet_file)
    {
        init_st.initialized = true;
        init_st.encrypted_on_disk = is_encrypted_wallet_bytes(&raw);
        match open_wallet_bytes(&raw, None) {
            Ok(seed) => {
                let mode = init_st.active_mode;
                // Register wallet path in xcr-wallet's active-account & handle-pin registries.
                let _ = xcr_wallet::load_wallet_seed_with_role_zeroizing(
                    &xcr_wallet::WalletFile::new(&wallet_file),
                );
                let derived =
                    derive_identity_from_seed_for_wallet(seed.as_bytes(), mode, Some(&wallet_file));
                let _ = fs::write(&pubkey_cache_file, &derived.pubkey_cache_hex);
                init_st.seed_outdated = note_seed_check(
                    app_dir,
                    seed.as_bytes(),
                    derived.mainnet_pubkey.to_address(),
                );
                let keys = ZeroizingSeed::new(*derived.keys_seed.as_bytes());
                let acct_addr = derived.account_address;
                apply_derived_identity(&mut init_st, derived);
                let data_dir = crate::safety_tab::data_dir(app_dir);
                super::history::load_activity_history_into_snapshot(
                    &data_dir,
                    acct_addr,
                    mode,
                    keys.as_bytes(),
                    &mut init_st,
                );
                crate::safety_tab::begin_session(
                    app_dir,
                    &mut init_st,
                    keys.as_bytes(),
                    xcr_sdk::SlotRole::Alone,
                );
                // Load swap secrets and fiat escrows only after the wallet is unlocked.
                init_st.atomic_swaps.local_secrets =
                    super::swap_ops::load_scoped_swap_state(&data_dir, acct_addr, mode);
                init_st.p2p_fiat.escrows = load_fiat_escrows(&data_dir);
                *unlocked_seed.lock().unwrap() = Some(UnlockedSeed::new(seed, mode.network()));
            }
            Err(_) => {
                init_st.locked = true;
                // Even while locked, restore the earning keys from `public_identity.hex` so
                // background earning still works.
                if let Some((practice, mainnet)) = read_identity_cache(&pubkey_cache_file) {
                    apply_cached_identity(&mut init_st, practice, mainnet);
                }
            }
        }
    }
    if init_st.initialized && init_st.onboarding_done && init_st.earning_enabled {
        initial_earning = true;
        initial_mainnet = init_st.auto_mainnet_armed
            || init_st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby;
    }
    let state: SharedUiState = Arc::new(Mutex::new(Arc::new(init_st)));

    (state, initial_earning, initial_mainnet)
}
