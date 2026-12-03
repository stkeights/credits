// SPDX-License-Identifier: Apache-2.0

//! Signed updates: the background check, and applying a downloaded one.

use std::path::Path;
use std::sync::Arc;
use std::thread;

use crate::updater::{
    AutoUpdateStatus, apply_staged_update_and_relaunch, download_and_verify_staged_binary,
    fetch_verified_newer_manifest,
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

/// Installs the update that is ready (downloading it first if it is only known about), stops
/// both nodes and relaunches.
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
    let staged_file = app_dir.join("staged-xcr-desktop.exe");
    if !staged_file.exists()
        && let Err(e) = download_and_verify_staged_binary(app_dir, &manifest)
    {
        mutate_state(state, |st| {
            set_toast(st, format!("Update error: {e}"), false)
        });
        return;
    }
    stop_node_if_running(t_port);
    stop_node_if_running(m_port);
    if let Err(e) = apply_staged_update_and_relaunch(app_dir, &manifest) {
        mutate_state(state, |st| {
            set_toast(st, format!("Update error: {e}"), false)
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
                                format!(
                                    "✨ Verified update {disp_ver} downloaded! Click 'Update Ready' in top bar to restart."
                                ),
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
