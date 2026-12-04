// SPDX-License-Identifier: Apache-2.0

//! Asking the user before an update is installed.
//!
//! When the app finds a newer signed release (on start, then every 30 minutes) it asks
//! *Update now* or *Later*. The only way the update dialog leads to an install is the user's
//! *Update now*: [`UpdatePrompt::answer`] returns [`UserCommand::ApplyUpdateAndRestart`] for that
//! answer and nothing for any other. The background check itself never installs anything.
//! *Later* puts the question away for that release until the app is next opened; a newer
//! release asks again.

use xcr_sdk::DesktopUpdateManifest;

use super::AutoUpdateStatus;
use crate::backend::UserCommand;

/// The user's answer to "Update Credits?".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateChoice {
    UpdateNow,
    Later,
}

/// What the update dialog has already asked about in this run of the app.
#[derive(Clone, Debug, Default)]
pub struct UpdatePrompt {
    /// The newest build the user has answered for, either way.
    answered_build: Option<u64>,
}

impl UpdatePrompt {
    /// The release to ask the user about now: one found newer than this app (downloaded or not)
    /// that the user hasn't answered for yet.
    pub fn pending<'a>(&self, status: &'a AutoUpdateStatus) -> Option<&'a DesktopUpdateManifest> {
        match status {
            AutoUpdateStatus::Available { manifest }
            | AutoUpdateStatus::StagedReady { manifest }
                if self
                    .answered_build
                    .is_none_or(|b| manifest.build_number > b) =>
            {
                Some(manifest)
            }
            _ => None,
        }
    }

    /// Records the user's answer about `manifest`. Returns the command to send: the install for
    /// *Update now*, nothing for *Later*.
    pub fn answer(
        &mut self,
        manifest: &DesktopUpdateManifest,
        choice: UpdateChoice,
    ) -> Option<UserCommand> {
        self.answered_build = Some(
            self.answered_build
                .map_or(manifest.build_number, |b| b.max(manifest.build_number)),
        );
        match choice {
            UpdateChoice::UpdateNow => Some(UserCommand::ApplyUpdateAndRestart),
            UpdateChoice::Later => None,
        }
    }

    /// Asks again about the release already answered *Later* (the user clicked the update
    /// button in the top bar).
    pub fn reopen(&mut self) {
        self.answered_build = None;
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

    fn installs(cmd: &Option<UserCommand>) -> bool {
        matches!(cmd, Some(UserCommand::ApplyUpdateAndRestart))
    }

    #[test]
    fn nothing_is_installed_without_the_users_yes() {
        let mut prompt = UpdatePrompt::default();
        let r300 = release(300);

        // Every state the background check can leave behind: none of them asks for an install
        // by itself, and only a found release is asked about.
        for status in [
            AutoUpdateStatus::UpToDate,
            AutoUpdateStatus::Checking,
            AutoUpdateStatus::Downloading {
                display_version: r300.display_version(),
                required_by_epoch: None,
            },
            AutoUpdateStatus::Error(String::from("offline")),
        ] {
            assert!(prompt.pending(&status).is_none(), "{status:?}");
        }
        let available = AutoUpdateStatus::Available {
            manifest: r300.clone(),
        };
        let staged = AutoUpdateStatus::StagedReady {
            manifest: r300.clone(),
        };
        assert_eq!(prompt.pending(&available), Some(&r300));
        assert_eq!(prompt.pending(&staged), Some(&r300));

        // Later: no install, and no asking again about this release in this run, even once it
        // has been downloaded.
        let cmd = prompt.answer(&r300, UpdateChoice::Later);
        assert!(!installs(&cmd) && cmd.is_none());
        assert!(prompt.pending(&available).is_none());
        assert!(prompt.pending(&staged).is_none());

        // A newer release asks again.
        let r301 = release(301);
        let available_301 = AutoUpdateStatus::Available {
            manifest: r301.clone(),
        };
        assert_eq!(prompt.pending(&available_301), Some(&r301));

        // The top bar's update button asks again about the one put off.
        prompt.reopen();
        assert_eq!(prompt.pending(&staged), Some(&r300));

        // Only Update now installs, and the question is then answered.
        let cmd = prompt.answer(&r301, UpdateChoice::UpdateNow);
        assert!(installs(&cmd));
        assert!(prompt.pending(&available_301).is_none());
        assert!(prompt.pending(&staged).is_none());
    }
}
