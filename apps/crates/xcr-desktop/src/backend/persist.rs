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

//! The settings file and the per-network vault ledger on disk.

use std::fs;
use std::path::{Path, PathBuf};

use xcr_primitives::VaultState;

use super::snapshot::{ActiveNetworkMode, CpuPowerMode, ThemePreference, UiSnapshot, mode_net_tag};

fn vault_ledger_path(app_dir: &Path, mode: ActiveNetworkMode) -> PathBuf {
    app_dir.join(format!("vault-{}.txt", mode_net_tag(mode)))
}

pub(super) fn format_vault_state_body(vault: &VaultState) -> String {
    xcr_sdk::format_vault_ledger(vault)
}

pub(super) fn write_vault_state_for_mode(app_dir: &Path, mode: ActiveNetworkMode, body: &str) {
    let _ = fs::write(vault_ledger_path(app_dir, mode), body);
}

pub(super) fn load_vault_state_for_mode(
    app_dir: &Path,
    mode: ActiveNetworkMode,
    vault: &mut VaultState,
) {
    let scoped = vault_ledger_path(app_dir, mode);
    if let Ok(raw) = fs::read_to_string(&scoped) {
        xcr_sdk::apply_vault_ledger(vault, &raw);
    } else if mode == ActiveNetworkMode::PracticeTestnet
        && let Ok(raw) = fs::read_to_string(app_dir.join(xcr_sdk::VAULT_LEDGER_FILE))
    {
        // Legacy pre-4.0 PracticeTestnet ledger file fallback (never read into Mainnet).
        xcr_sdk::apply_vault_ledger(vault, &raw);
    }
}

pub(super) fn apply_settings_text(cfg_txt: &str, st: &mut UiSnapshot) {
    let mut legacy_handle = None;
    for ln in cfg_txt.lines() {
        if let Some(v) = ln.strip_prefix("onboarding_done=") {
            st.onboarding_done = v == "1";
        } else if let Some(v) = ln.strip_prefix("earning=") {
            st.earning_enabled = v == "1";
        } else if let Some(v) = ln.strip_prefix("arm_mainnet=") {
            st.auto_mainnet_armed = v == "1";
        } else if let Some(v) = ln.strip_prefix("handle_practice=") {
            st.practice_claimed_handle = v.to_owned();
        } else if let Some(v) = ln.strip_prefix("handle_mainnet=") {
            st.mainnet_claimed_handle = v.to_owned();
        } else if let Some(v) = ln.strip_prefix("handle=") {
            legacy_handle = Some(v.to_owned());
        } else if let Some(v) = ln.strip_prefix("power_mode=") {
            st.cpu_power_mode = CpuPowerMode::from_code(v);
            st.active_threads = st.cpu_power_mode.thread_count();
        } else if let Some(v) = ln.strip_prefix("gpu_boost=") {
            st.gpu_boost_enabled = v != "0";
        } else if let Some(v) = ln.strip_prefix("dark_mode=") {
            st.dark_mode = v == "1";
            if !cfg_txt.lines().any(|l| l.starts_with("theme=")) {
                st.theme_preference = if st.dark_mode {
                    ThemePreference::Dark
                } else {
                    ThemePreference::Light
                };
            }
        } else if let Some(v) = ln.strip_prefix("theme=") {
            st.theme_preference = ThemePreference::from_code(v);
            match st.theme_preference {
                ThemePreference::Light => st.dark_mode = false,
                ThemePreference::Dark => st.dark_mode = true,
                ThemePreference::System => {}
            }
        } else if let Some(v) = ln.strip_prefix("high_contrast=") {
            st.high_contrast = v == "1";
        } else if let Some(v) = ln.strip_prefix("reduce_motion=") {
            st.reduce_motion = v == "1";
        } else if let Some(v) = ln.strip_prefix("hide_figures=") {
            st.hide_figures = v == "1";
        } else if let Some(v) = ln.strip_prefix("auto_update=") {
            st.auto_update_enabled = v != "0";
        }
    }
    if st.practice_claimed_handle.is_empty()
        && let Some(h) = legacy_handle
    {
        st.practice_claimed_handle = h;
    }
    st.claimed_handle = match st.active_mode {
        ActiveNetworkMode::PracticeTestnet => st.practice_claimed_handle.clone(),
        ActiveNetworkMode::MainnetLiveOrStandby => st.mainnet_claimed_handle.clone(),
    };
}

pub(crate) fn format_settings_body(st: &UiSnapshot) -> String {
    format!(
        "onboarding_done={}\nearning={}\narm_mainnet={}\nhandle_practice={}\nhandle_mainnet={}\npower_mode={}\ngpu_boost={}\ndark_mode={}\ntheme={}\nhigh_contrast={}\nreduce_motion={}\nhide_figures={}\nauto_update={}\n",
        st.onboarding_done as u8,
        st.earning_enabled as u8,
        st.auto_mainnet_armed as u8,
        st.practice_claimed_handle,
        st.mainnet_claimed_handle,
        st.cpu_power_mode.as_code(),
        st.gpu_boost_enabled as u8,
        st.dark_mode as u8,
        st.theme_preference.as_code(),
        st.high_contrast as u8,
        st.reduce_motion as u8,
        st.hide_figures as u8,
        st.auto_update_enabled as u8
    )
}

pub(super) fn write_settings_body(app_dir: &Path, body: &str) {
    let _ = fs::write(app_dir.join("settings.txt"), body);
}
