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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Wallet creation, unlocking, locking, onboarding and the earning switch.

use std::fs;
use std::time::Duration;

use xcr_p2p::{NodeRpcRequest, rpc_call};
use xcr_primitives::Amount;
use xcr_sdk::{PLAIN_WALLET_MAGIC, ZeroizingSeed, decode_mnemonic_24};

use super::UnlockedSeed;
use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::node_supervisor::{ensure_node_running, stop_node_if_running};
use super::persist::{format_settings_body, write_settings_body};
use super::session::{
    apply_derived_identity, clear_wallet_view, derive_identity_from_seed,
    derive_identity_from_seed_for_wallet, restore_real_wallet_view,
};
use super::snapshot::{ActiveNetworkMode, mutate_state, read_state, set_toast};
use super::wallet_move_ops::note_seed_check;

pub(super) fn handle_create_or_setup_wallet(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        wallet_file,
        pubkey_cache_file,
        ..
    } = *ctx;
    // Opening a wallet starts a new session: what the old one kept goes, and the session is
    // the app folder's ([`crate::safety_tab::begin_session`]). Only the real wallet's own
    // check file and the node live there; any other data goes to [`CommandCtx::data_dir`].
    let app_dir = ctx.real_app_dir;
    let UserCommand::CreateOrSetupWallet {
        password,
        recovery_words,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    // Setup checks this as you type; the same rule holds here so no path makes a short one.
    if password
        .as_deref()
        .is_some_and(|p| !p.is_empty() && p.chars().count() < super::MIN_PASSWORD_LEN)
    {
        let words = super::PasswordRefusal::TooShort.words();
        mutate_state(state, |st| set_toast(st, words.to_owned(), false));
        return;
    }
    {
        let seed_bytes = if let Some(words) = recovery_words.filter(|w| !w.trim().is_empty()) {
            match decode_mnemonic_24(&words) {
                Ok(s) => s,
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Recovery error: {e}"), false)
                    });
                    return;
                }
            }
        } else {
            xcr_sdk::new_master_seed()
        };

        // Tighten an existing app folder when OS ACL policy permits; `write_owner_only_file`
        // below still strictly creates missing folders owner-only and writes `wallet.dat`
        // with an owner-only mode/ACL, failing closed if the file cannot be written safely.
        let _ = xcr_secrets::ensure_owner_only_dir(app_dir);
        let encrypted = if let Some(pw) = password.filter(|p| !p.is_empty()) {
            // Independent random salt: the salt is stored in clear, so it must never be seed bytes.
            // Two slots, the other one random, like every wallet file (`xcr_sdk::keystore_v6`).
            match xcr_sdk::seal_paired_wallet(&seed_bytes, &pw) {
                Ok(mut bytes) => {
                    let write_res = xcr_secrets::write_owner_only_file(wallet_file, &bytes);
                    bytes.fill(0);
                    std::hint::black_box(&mut bytes);
                    if let Err(e) = write_res {
                        mutate_state(state, |st| {
                            set_toast(st, format!("Couldn't save wallet file: {e}"), false);
                        });
                        return;
                    }
                    true
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Encryption failed: {e}"), false);
                    });
                    return;
                }
            }
        } else {
            let mut plain = Vec::with_capacity(40);
            plain.extend_from_slice(&PLAIN_WALLET_MAGIC);
            plain.extend_from_slice(&seed_bytes);
            let write_res = xcr_secrets::write_owner_only_file(wallet_file, &plain);
            plain.fill(0);
            std::hint::black_box(&mut plain);
            if let Err(e) = write_res {
                mutate_state(state, |st| {
                    set_toast(st, format!("Couldn't save wallet file: {e}"), false);
                });
                return;
            }
            false
        };

        let mode = read_state(state).active_mode;
        let derived = derive_identity_from_seed(&seed_bytes, mode);
        xcr_wallet::key_change::register_active_account_wallet_for_network(
            derived.keys_seed.as_bytes(),
            wallet_file.to_path_buf(),
            mode.network(),
        );
        let _ = fs::write(pubkey_cache_file, &derived.pubkey_cache_hex);
        let outdated = note_seed_check(app_dir, &seed_bytes, derived.mainnet_pubkey.to_address());
        let keys = ZeroizingSeed::new(*derived.keys_seed.as_bytes());
        *unlocked_seed.lock().unwrap() = Some(UnlockedSeed::new(
            ZeroizingSeed::new(seed_bytes),
            mode.network(),
        ));
        mutate_state(state, |st| {
            st.seed_outdated = outdated;
            st.initialized = true;
            st.encrypted_on_disk = encrypted;
            apply_derived_identity(st, derived);
            crate::safety_tab::begin_session(
                app_dir,
                st,
                keys.as_bytes(),
                xcr_sdk::SlotRole::Alone,
            );
            st.daily_limit = crate::daily_limit_card::load_policy_for_session(
                app_dir,
                false,
                crate::kit::now_unix(),
            );
            super::phrase_check::load(&crate::safety_tab::data_dir(app_dir), st);
            set_toast(
                st,
                "Wallet created! Save your 24 recovery words safely.",
                true,
            );
        });
    }
}

pub(super) fn handle_unlock_wallet(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        m_port,
        wallet_file,
        pubkey_cache_file,
        ..
    } = *ctx;
    // Opening a wallet starts a new session: what the old one kept goes, and the session is
    // the app folder's ([`crate::safety_tab::begin_session`]). Only the real wallet's own
    // check file and the node live there; any other data goes to [`CommandCtx::data_dir`].
    let app_dir = ctx.real_app_dir;
    let UserCommand::UnlockWallet { password } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        if !wallet_file.exists() {
            return;
        }
        // Opens whichever wallet the password opens; an older one-slot file becomes two-slot.
        match xcr_wallet::duress_pin::unlock_and_pair(wallet_file, &password) {
            Ok(opened) => {
                let (seed, role) = (opened.seed, opened.role);
                let mode = read_state(state).active_mode;
                xcr_wallet::set_cli_network(mode.network());
                let derived = derive_identity_from_seed_for_wallet(
                    seed.as_bytes(),
                    mode,
                    (!role.is_decoy()).then_some(wallet_file),
                );
                if !role.is_decoy() {
                    xcr_wallet::key_change::register_active_account_wallet_for_network(
                        derived.keys_seed.as_bytes(),
                        wallet_file.to_path_buf(),
                        mode.network(),
                    );
                }
                let pk = derived.mainnet_pubkey;
                let outdated = if role.is_decoy() {
                    // The decoy leaves the real wallet's cached identity and notes alone.
                    !xcr_sdk::is_current_seed(seed.as_bytes())
                } else {
                    let _ = fs::write(pubkey_cache_file, &derived.pubkey_cache_hex);
                    note_seed_check(app_dir, seed.as_bytes(), pk.to_address())
                };
                let keys = ZeroizingSeed::new(*derived.keys_seed.as_bytes());
                // The session (and so where this wallet's data goes) is set before its seed is,
                // so the background poller never pairs this seed with another folder.
                let acct_addr = derived.account_address;
                mutate_state(state, |st| {
                    if role.is_decoy() {
                        clear_wallet_view(st);
                    }
                    apply_derived_identity(st, derived);
                    st.seed_outdated = outdated;
                    crate::safety_tab::begin_session(app_dir, st, keys.as_bytes(), role);
                    st.daily_limit = crate::daily_limit_card::load_policy_for_session(
                        app_dir,
                        role.is_decoy(),
                        crate::kit::now_unix(),
                    );
                    let scoped_dir = crate::safety_tab::data_dir(app_dir);
                    super::history::load_activity_history_into_snapshot(
                        &scoped_dir,
                        acct_addr,
                        mode,
                        keys.as_bytes(),
                        st,
                    );
                    st.atomic_swaps.local_secrets =
                        super::swap_ops::load_scoped_swap_state(&scoped_dir, acct_addr, mode);
                    st.p2p_fiat.escrows = xcr_wallet::fiat_escrow::load_fiat_escrows(&scoped_dir);
                    super::phrase_check::load(&scoped_dir, st);
                    set_toast(st, "Wallet unlocked.", true);
                });
                *unlocked_seed.lock().unwrap() = Some(UnlockedSeed::new(seed, mode.network()));
                let snap = read_state(state);
                if !role.is_decoy()
                    && !outdated
                    && snap.onboarding_done
                    && snap.earning_enabled
                    && (snap.auto_mainnet_armed
                        || snap.active_mode == ActiveNetworkMode::MainnetLiveOrStandby)
                {
                    ensure_node_running(app_dir, true, pk, m_port);
                }
            }
            Err(e) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Incorrect password: {e}"), false);
                });
            }
        }
    }
}

pub(super) fn handle_complete_onboarding(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        t_port,
        m_port,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::CompleteOnboarding {
        enable_earning,
        arm_mainnet,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let (pk_opt, settings_body) = mutate_state(state, |st| {
            st.onboarding_done = true;
            st.earning_enabled = enable_earning;
            st.auto_mainnet_armed = arm_mainnet;
            (
                st.practice_pubkey.zip(st.mainnet_pubkey),
                format_settings_body(st),
            )
        });
        write_settings_body(app_dir, &settings_body);
        if let Some((practice, mainnet)) = pk_opt {
            // Register Account on Testnet so new users immediately get starter practice coins!
            let practice_seed = ctx.unlocked_seed.lock().unwrap().as_ref().map(|z| {
                ZeroizingSeed::new(xcr_sdk::network_seed(
                    z.master(),
                    ActiveNetworkMode::PracticeTestnet.network(),
                ))
            });
            if let Some(pseed) = practice_seed {
                let grant_from_miner = Amount::from_credits(25).unwrap();
                let daily_limit = crate::daily_limit_card::effective_limit_for_session(
                    ctx.real_app_dir,
                    crate::safety_tab::decoy_open(ctx.real_app_dir),
                    crate::kit::now_unix(),
                );
                let (address, public_key, signature) = xcr_sdk::sign_account_registration(
                    &ActiveNetworkMode::PracticeTestnet.chain_domain(),
                    pseed.as_bytes(),
                    daily_limit,
                    grant_from_miner,
                );
                let _ = rpc_call(
                    ctx.wallet_rpc_endpoint(ActiveNetworkMode::PracticeTestnet),
                    &NodeRpcRequest::RegisterAccount {
                        address,
                        public_key,
                        grant_from_miner,
                        daily_limit,
                        signature,
                    },
                    Duration::from_secs(3),
                );
            }
            if enable_earning {
                ensure_node_running(app_dir, false, practice, t_port);
                if arm_mainnet {
                    ensure_node_running(app_dir, true, mainnet, m_port);
                }
            }
        }
        mutate_state(state, |st| {
            set_toast(
                st,
                "Welcome to Credits! Connected to global mesh & earning automatically.",
                true,
            );
        });
    }
}

pub(super) fn handle_set_earning_enabled(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        t_port,
        m_port,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::SetEarningEnabled(enabled) = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let (pk_opt, run_main, settings_body) = mutate_state(state, |st| {
            st.earning_enabled = enabled;
            (
                st.practice_pubkey.zip(st.mainnet_pubkey),
                st.auto_mainnet_armed || st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby,
                format_settings_body(st),
            )
        });
        write_settings_body(app_dir, &settings_body);
        if enabled {
            if let Some((practice, mainnet)) = pk_opt {
                ensure_node_running(app_dir, false, practice, t_port);
                if run_main {
                    ensure_node_running(app_dir, true, mainnet, m_port);
                }
            }
            mutate_state(state, |st| {
                set_toast(st, "Automatic background earning resumed.", true);
            });
        } else {
            stop_node_if_running(t_port);
            stop_node_if_running(m_port);
            mutate_state(state, |st| {
                set_toast(st, "Background earning paused.", true);
            });
        }
    }
}

pub(super) fn handle_lock_wallet(ctx: &CommandCtx<'_>) {
    let CommandCtx {
        real_app_dir,
        state,
        unlocked_seed,
        bot_proxy_seed,
        pubkey_cache_file,
        ..
    } = *ctx;
    *unlocked_seed.lock().unwrap() = None;
    *bot_proxy_seed.lock().unwrap() = None;
    super::wallet_move_ops::clear_pending_move();
    super::swap_ops::clear_swap_session_state();
    let ended = mutate_state(state, |st| {
        st.shamir = Default::default();
        st.wallet_move = Default::default();
        st.latest_drop.clear();
        st.atomic_swaps = Default::default();
        st.p2p_fiat.escrows.clear();
        st.recent_events.clear();
        st.activity_history.clear();
        st.shielded_pool = Default::default();
        st.key_rotation = Default::default();
        st.multisig = Default::default();
        st.cold_sign = Default::default();
        st.subscriptions = Default::default();
        st.daily_limit = Default::default();
        st.safety = Default::default();
        st.payments.new_limited_key = None;
        st.payments.presigned_signed.clear();
        st.payments.presigned_unsigned.clear();
        st.legacy.executor_card = None;
        st.exchange.spread_bot.enabled = false;
        st.exchange.spread_bot.stopped_at_price = None;
        st.exchange.spread_bot.last_status = String::from(
            "Paused when the wallet locked. Its key stays set up with your limits: start the bot \
             again after unlocking, or revoke the key under Limited keys.",
        );
        // A new cash link's PIN and a cheque being shown go with the session.
        st.cash_links.latest = None;
        st.metered.shown = None;
        st.presigned_later = Default::default();
        // Estate cards are kept in memory only, and never past a lock.
        st.estate = Default::default();
        // The tax report holds the decrypted history.
        st.tax = Default::default();
        // Payments in come from the decrypted history too.
        st.tills = Default::default();
        // So does the list of Lightning payments; it is read again after the next unlock.
        st.lightning = Default::default();
        let ended = crate::safety_tab::end_session(real_app_dir, st);
        if let Some(real) = &ended {
            // The decoy closed: show the real wallet's locked screen and data again.
            restore_real_wallet_view(real_app_dir, pubkey_cache_file, st, real);
        }
        st.locked = true;
        set_toast(
            st,
            "Wallet locked (background earning continues safely!).",
            true,
        );
        ended
    });
    // And the miner, the nodes and the node lists as the real wallet left them; outside the
    // view's lock, as starting and stopping nodes takes a moment.
    if let Some(real) = ended {
        super::app_wide::put_back(real.app, real_app_dir, ctx.t_port, ctx.m_port);
    }
}
