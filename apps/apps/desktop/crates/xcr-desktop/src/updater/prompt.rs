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

//! Asking the user before an update is installed.
//!
//! When the app finds a newer signed release (on start, then every 30 minutes) it shows
//! "A new update is available." with *Update now* and *Later*. The only way the update dialog
//! leads to an install is the user's *Update now*: [`UpdatePrompt::answer`] returns `true`
//! (`should_install_now`) for that answer and `false` for any other. The background check itself
//! never installs anything.
//!
//! *Later* puts the dialog away for 24 hours, so it is a daily reminder rather than a nag: the
//! time is kept in a small file (`update-later`) beside the wallet, so closing and reopening the
//! app does not bring it back early, and the first time the app is open after the 24 hours it
//! shows again (for whichever release is newest by then). The top bar's update button shows it at
//! once.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_sdk::DesktopUpdateManifest;

use super::AutoUpdateStatus;

/// How long *Later* puts the update dialog away.
pub const REMIND_AFTER_SECS: u64 = 24 * 60 * 60;

/// File name inside the app directory where the *Later* snooze timestamp is persisted.
pub const UPDATE_LATER_FILE: &str = "update-later";

/// The user's answer to the "A new update is available." dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateChoice {
    UpdateNow,
    Later,
}

/// When the update dialog may show, and what it has already been answered for.
#[derive(Clone, Debug, Default)]
pub struct UpdatePrompt {
    /// The newest build the user chose *Update now* for in this run.
    installing_build: Option<u64>,
    /// When the user last chose *Later* (seconds since 1970), kept across restarts.
    later_at: Option<u64>,
    /// The user asked for the dialog from the top bar, so *Later* is set aside until answered.
    reopened: bool,
    /// The file that keeps `later_at`, if any (none in tests and screenshots).
    store: Option<PathBuf>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl UpdatePrompt {
    /// A prompt that remembers *Later* in `store`, reading what an earlier run left there. A
    /// missing or unreadable file means the dialog may show.
    pub fn load(store: PathBuf) -> Self {
        let later_at = fs::read_to_string(&store)
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok());
        Self {
            later_at,
            store: Some(store),
            ..Self::default()
        }
    }

    /// The release to show the dialog for now, if any.
    pub fn pending<'a>(&self, status: &'a AutoUpdateStatus) -> Option<&'a DesktopUpdateManifest> {
        self.pending_at(status, now_unix())
    }

    /// [`Self::pending`] at `now` (seconds since 1970): a release newer than this app
    /// (downloaded or not) that the user has not chosen to install, unless *Later* was chosen
    /// less than 24 hours before `now` and the dialog was not asked for since.
    pub fn pending_at<'a>(
        &self,
        status: &'a AutoUpdateStatus,
        now: u64,
    ) -> Option<&'a DesktopUpdateManifest> {
        let manifest = match status {
            AutoUpdateStatus::Available { manifest }
            | AutoUpdateStatus::StagedReady { manifest } => manifest,
            _ => return None,
        };
        if self
            .installing_build
            .is_some_and(|b| manifest.build_number <= b)
        {
            return None;
        }
        // A clock set back before the answer counts as "not yet".
        let snoozed = self
            .later_at
            .is_some_and(|at| now < at.saturating_add(REMIND_AFTER_SECS));
        (self.reopened || !snoozed).then_some(manifest)
    }

    /// Records the user's answer about `manifest`. Returns `true` (`should_install_now`) only
    /// when the user chose *Update now*, and `false` for *Later*.
    pub fn answer(&mut self, manifest: &DesktopUpdateManifest, choice: UpdateChoice) -> bool {
        self.answer_at(manifest, choice, now_unix())
    }

    /// [`Self::answer`] at `now` (seconds since 1970).
    pub fn answer_at(
        &mut self,
        manifest: &DesktopUpdateManifest,
        choice: UpdateChoice,
        now: u64,
    ) -> bool {
        self.reopened = false;
        match choice {
            UpdateChoice::UpdateNow => {
                self.installing_build = Some(
                    self.installing_build
                        .map_or(manifest.build_number, |b| b.max(manifest.build_number)),
                );
                true
            }
            UpdateChoice::Later => {
                self.later_at = Some(now);
                self.save();
                false
            }
        }
    }

    /// Shows the dialog again at once (the user clicked the update button in the top bar).
    pub fn reopen(&mut self) {
        self.reopened = true;
        self.installing_build = None;
    }

    /// Writes `later_at` to the store, through a temporary file so a crash leaves the old one.
    /// Failing to write only means the reminder may come back sooner.
    fn save(&self) {
        let (Some(store), Some(at)) = (&self.store, self.later_at) else {
            return;
        };
        if let Some(parent) = store.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = store.with_extension("tmp");
        if fs::write(&tmp, format!("{at}\n")).is_ok() && fs::rename(&tmp, store).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(build: u64) -> DesktopUpdateManifest {
        DesktopUpdateManifest::sign_for_binary(
            &[0x51; 32],
            format!("0.5.{build}.abcdef1"),
            build,
            "https://example.invalid/xcr-desktop.exe",
            "",
            b"MZ",
        )
        .0
    }

    #[test]
    fn nothing_is_installed_without_the_users_yes() {
        let mut prompt = UpdatePrompt::default();
        let r300 = release(300);
        let t0 = 1_800_000_000;

        // Every state the background check can leave behind: none of them asks for an install
        // by itself, and only a found release is shown.
        for status in [
            AutoUpdateStatus::UpToDate,
            AutoUpdateStatus::Checking,
            AutoUpdateStatus::Downloading {
                display_version: r300.display_version(),
                required_by_epoch: None,
            },
            AutoUpdateStatus::Error(String::from("offline")),
        ] {
            assert!(prompt.pending_at(&status, t0).is_none(), "{status:?}");
        }
        let available = AutoUpdateStatus::Available {
            manifest: r300.clone(),
        };
        let staged = AutoUpdateStatus::StagedReady {
            manifest: r300.clone(),
        };
        assert_eq!(prompt.pending_at(&available, t0), Some(&r300));
        assert_eq!(prompt.pending_at(&staged, t0), Some(&r300));

        // Later installs nothing.
        let should_install = prompt.answer_at(&r300, UpdateChoice::Later, t0);
        assert!(!should_install);

        // Only Update now installs, and that release is then not shown again.
        let r301 = release(301);
        let available_301 = AutoUpdateStatus::Available {
            manifest: r301.clone(),
        };
        prompt.reopen();
        let should_install = prompt.answer_at(&r301, UpdateChoice::UpdateNow, t0 + 10);
        assert!(should_install);
        assert!(prompt.pending_at(&available_301, t0 + 10).is_none());
        assert!(prompt.pending_at(&staged, t0 + 10).is_none());
    }

    #[test]
    fn later_reminds_once_a_day_even_across_restarts() {
        let dir = std::env::temp_dir().join(format!("xcr_update_later_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = dir.join(UPDATE_LATER_FILE);
        let r300 = release(300);
        let available = AutoUpdateStatus::Available {
            manifest: r300.clone(),
        };
        let t0 = 1_800_000_000;

        let mut prompt = UpdatePrompt::load(store.clone());
        assert_eq!(prompt.pending_at(&available, t0), Some(&r300));
        assert!(!prompt.answer_at(&r300, UpdateChoice::Later, t0));

        // Put away for the rest of the day, also for a newer release, and also after a restart.
        assert!(prompt.pending_at(&available, t0 + 3_600).is_none());
        let r301 = release(301);
        let available_301 = AutoUpdateStatus::Available {
            manifest: r301.clone(),
        };
        assert!(prompt.pending_at(&available_301, t0 + 3_600).is_none());
        let reopened = UpdatePrompt::load(store.clone());
        assert!(
            reopened
                .pending_at(&available, t0 + REMIND_AFTER_SECS - 1)
                .is_none()
        );

        // The first look after 24 hours shows it again, for the newest release.
        assert_eq!(
            reopened.pending_at(&available_301, t0 + REMIND_AFTER_SECS),
            Some(&r301)
        );

        // The top bar shows it at once, and answering Later again starts a new day.
        let mut prompt = reopened;
        prompt.reopen();
        assert_eq!(prompt.pending_at(&available, t0 + 60), Some(&r300));
        assert!(!prompt.answer_at(&r300, UpdateChoice::Later, t0 + 60));
        assert!(prompt.pending_at(&available, t0 + 120).is_none());
        assert!(
            UpdatePrompt::load(store.clone())
                .pending_at(&available, t0 + 60 + REMIND_AFTER_SECS - 1)
                .is_none()
        );

        // A missing or damaged file never hides the dialog.
        fs::write(&store, "not a time").unwrap();
        assert!(
            UpdatePrompt::load(store)
                .pending_at(&available, t0)
                .is_some()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
