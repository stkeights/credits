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

//! Signed updates: the background check, and installing one once the user says *Update now*.
//!
//! The background check only finds (and, when the user allows it, downloads and verifies) a
//! newer release. Installing happens in [`handle_apply_update_and_restart`] alone, which runs only
//! for [`super::UserCommand::ApplyUpdateAndRestart`]: the user's *Update now* in the update dialog
//! or *Restart to update*.

use std::path::Path;
use std::sync::Arc;
use std::thread;

use crate::updater::{
    AutoUpdateStatus, apply_staged_update_and_relaunch, download_and_verify_staged_binary,
    fetch_verified_newer_manifest, staged_update_matches, staged_update_path,
};

use super::dispatch::CommandCtx;
use super::node_supervisor::stop_node_if_running;
use super::snapshot::{SharedUiState, mutate_state, read_state, set_toast};

/// Checks for an update now, off the command thread. Updates belong to the app's own folder,
/// never a decoy session's.
pub(super) fn handle_check_for_updates_now(ctx: &CommandCtx<'_>) {
    let dir_c = ctx.real_app_dir.to_path_buf();
    let state_c = Arc::clone(ctx.state);
    thread::spawn(move || {
        run_background_update_cycle(&dir_c, &state_c, true);
    });
}

/// Installs the update the user said yes to (downloading and verifying it first if it is only
/// known about), stops both nodes and relaunches.
pub(super) fn handle_apply_update_and_restart(ctx: &CommandCtx<'_>) {
    let CommandCtx {
        real_app_dir: app_dir,
        state,
        t_port,
        m_port,
        ..
    } = *ctx;
    let maybe_manifest = match &read_state(state).update_status {
        AutoUpdateStatus::StagedReady { manifest } => Some(manifest.clone()),
        AutoUpdateStatus::Available { manifest } => Some(manifest.clone()),
        _ => None,
    };
    let Some(manifest) = maybe_manifest else {
        return;
    };
    if !staged_update_matches(app_dir, &manifest) {
        mutate_state(state, |st| {
            st.update_status = AutoUpdateStatus::Downloading {
                display_version: manifest.display_version(),
                required_by_epoch: manifest.required_by_epoch,
            };
        });
        if let Err(e) = download_and_verify_staged_binary(app_dir, &manifest) {
            mutate_state(state, |st| {
                st.update_status = AutoUpdateStatus::Available { manifest };
                set_toast(st, format!("Update error: {e}"), false);
            });
            return;
        }
    }
    stop_node_if_running(t_port);
    stop_node_if_running(m_port);
    if let Err(e) = apply_staged_update_and_relaunch(app_dir, &manifest) {
        mutate_state(state, |st| {
            // The staged file is removed when it fails its check; offer a fresh download then.
            st.update_status = if staged_update_path(app_dir).is_some_and(|p| p.exists()) {
                AutoUpdateStatus::StagedReady { manifest }
            } else {
                AutoUpdateStatus::Available { manifest }
            };
            set_toast(st, format!("Update error: {e}"), false);
        });
    }
}

pub(super) fn run_background_update_cycle(app_dir: &Path, state: &SharedUiState, manual: bool) {
    let maybe_auto_dl = mutate_state(state, |st| {
        if matches!(st.update_status, AutoUpdateStatus::StagedReady { .. }) && !manual {
            return None;
        }
        st.update_status = AutoUpdateStatus::Checking;
        Some(st.auto_update_enabled)
    });
    let Some(auto_dl) = maybe_auto_dl else {
        return;
    };

    match fetch_verified_newer_manifest(app_dir) {
        Ok(Some(manifest)) => {
            if auto_dl || manual {
                let disp_ver = manifest.display_version();
                mutate_state(state, |st| {
                    st.update_status = AutoUpdateStatus::Downloading {
                        display_version: disp_ver.clone(),
                        required_by_epoch: manifest.required_by_epoch,
                    };
                });
                match download_and_verify_staged_binary(app_dir, &manifest) {
                    Ok(_) => {
                        mutate_state(state, |st| {
                            st.update_status = AutoUpdateStatus::StagedReady { manifest };
                            set_toast(
                                st,
                                format!("Verified update {disp_ver} is ready to install."),
                                true,
                            );
                        });
                    }
                    Err(e) => {
                        mutate_state(state, |st| {
                            st.update_status = AutoUpdateStatus::Error(e.clone());
                            if manual {
                                set_toast(st, format!("Update check: {e}"), false);
                            }
                        });
                    }
                }
            } else {
                mutate_state(state, |st| {
                    st.update_status = AutoUpdateStatus::Available { manifest };
                });
            }
        }
        Ok(None) => {
            mutate_state(state, |st| {
                st.update_status = AutoUpdateStatus::UpToDate;
                if manual {
                    set_toast(
                        st,
                        "✔ Credits Desktop is up to date (signature verified).",
                        true,
                    );
                }
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                if manual {
                    st.update_status = AutoUpdateStatus::Error(e.clone());
                    set_toast(st, format!("Update check: {e}"), false);
                } else {
                    st.update_status = AutoUpdateStatus::UpToDate;
                }
            });
        }
    }
}
