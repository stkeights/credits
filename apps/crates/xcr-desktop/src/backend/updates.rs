// SPDX-License-Identifier: Apache-2.0

//! The background check for a signed update.

use std::path::Path;

use crate::updater::{
    AutoUpdateStatus, download_and_verify_staged_binary, fetch_verified_newer_manifest,
};

use super::snapshot::{SharedUiState, mutate_state, set_toast};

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
