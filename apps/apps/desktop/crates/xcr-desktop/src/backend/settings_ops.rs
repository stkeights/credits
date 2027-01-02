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

//! Settings: the appearance, earning-power and update switches, and which network and nodes the
//! wallet uses.

use std::net::{IpAddr, SocketAddr};

use xcr_node::{set_gpu_zk_boost_enabled, set_ponc_miner_threads};

use super::dispatch::CommandCtx;
use super::node_supervisor::ensure_node_running;
use super::persist::{format_settings_body, write_settings_body};
use super::session::switch_network;
use super::snapshot::{
    ActiveNetworkMode, CpuPowerMode, ThemePreference, UiSnapshot, mutate_state, read_state,
    set_toast,
};
use super::wallet_route;

/// Applies one settings change to the snapshot and saves the settings file. `change` returns
/// the toast to show, if any.
fn change_setting(ctx: &CommandCtx<'_>, change: impl FnOnce(&mut UiSnapshot) -> Option<String>) {
    let settings_body = mutate_state(ctx.state, |st| {
        let toast = change(st);
        let body = format_settings_body(st);
        if let Some(msg) = toast {
            set_toast(st, msg, true);
        }
        body
    });
    write_settings_body(&ctx.data_dir(), &settings_body);
}

pub(super) fn set_dark_mode(dark: bool, ctx: &CommandCtx<'_>) {
    change_setting(ctx, |st| {
        st.dark_mode = dark;
        st.theme_preference = if dark {
            ThemePreference::Dark
        } else {
            ThemePreference::Light
        };
        None
    });
}

pub(super) fn set_theme_preference(pref: ThemePreference, ctx: &CommandCtx<'_>) {
    change_setting(ctx, |st| {
        st.theme_preference = pref;
        match pref {
            ThemePreference::Light => st.dark_mode = false,
            ThemePreference::Dark => st.dark_mode = true,
            ThemePreference::System => {}
        }
        None
    });
}

pub(super) fn set_high_contrast(enabled: bool, ctx: &CommandCtx<'_>) {
    change_setting(ctx, |st| {
        st.high_contrast = enabled;
        None
    });
}

pub(super) fn set_reduce_motion(enabled: bool, ctx: &CommandCtx<'_>) {
    change_setting(ctx, |st| {
        st.reduce_motion = enabled;
        None
    });
}

pub(super) fn set_hide_figures(hide: bool, ctx: &CommandCtx<'_>) {
    change_setting(ctx, |st| {
        st.hide_figures = hide;
        None
    });
}

pub(super) fn set_cpu_power_mode(mode: CpuPowerMode, ctx: &CommandCtx<'_>) {
    let threads = mode.thread_count();
    set_ponc_miner_threads(threads);
    change_setting(ctx, |st| {
        st.cpu_power_mode = mode;
        st.active_threads = threads;
        Some(format!(
            "Processor power set: {threads} of this computer's threads earn for you."
        ))
    });
}

pub(super) fn set_gpu_boost_enabled(enabled: bool, ctx: &CommandCtx<'_>) {
    set_gpu_zk_boost_enabled(enabled);
    change_setting(ctx, |st| {
        st.gpu_boost_enabled = enabled;
        let msg = if enabled {
            "The graphics card now helps prove. It idles at 0 W when there's nothing to prove."
        } else {
            "The graphics card no longer proves. The processor keeps earning."
        };
        Some(msg.to_owned())
    });
}

pub(super) fn set_auto_update_enabled(enabled: bool, ctx: &CommandCtx<'_>) {
    change_setting(ctx, |st| {
        st.auto_update_enabled = enabled;
        let msg = if enabled {
            "Updates now download on their own. Credits still asks before it installs one."
        } else {
            "Updates no longer download on their own. Check for them in Settings."
        };
        Some(msg.to_owned())
    });
}

/// Adds a node the user typed: an IP address, with the network's usual port unless one is given.
pub(super) fn add_node(text: &str, ctx: &CommandCtx<'_>) {
    let state = ctx.state;
    let mode = read_state(state).active_mode;
    let port = match mode {
        ActiveNetworkMode::PracticeTestnet => 9501,
        ActiveNetworkMode::MainnetLiveOrStandby => 9500,
    };
    let text = text.trim();
    let parsed = text.parse::<SocketAddr>().ok().or_else(|| {
        text.parse::<IpAddr>()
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

/// Switches network. A wallet whose key can be guessed stays off mainnet; on mainnet the
/// wallet's own node starts if it is earning. The node lives in the app's own folder, never a
/// decoy session's.
pub(super) fn set_active_network(mode: ActiveNetworkMode, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        real_app_dir,
        state,
        unlocked_seed,
        bot_proxy_seed,
        m_port,
        ..
    } = *ctx;
    if mode == ActiveNetworkMode::MainnetLiveOrStandby && read_state(state).seed_outdated {
        mutate_state(state, |st| {
            set_toast(
                st,
                "Move to a new wallet before using mainnet: this wallet's key can be guessed.",
                false,
            );
        });
        return;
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
