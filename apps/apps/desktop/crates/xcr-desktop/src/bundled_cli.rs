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

//! **The command line tool `xcr-cli`, shipped with the app.**
//!
//! Every release of Credits Desktop carries the `xcr-cli` built from the same `xcr-core` the app
//! links (one `Cargo.lock`), so the two always match, and the tool is covered by the same
//! signatures and the same updates as the app:
//!
//! - **Windows and Linux:** the release build carries `xcr-cli` inside the app's own executable
//!   (`build.rs`, `XCR_DESKTOP_BUNDLED_CLI`). The app keeps a copy beside itself:
//!   `xcr-cli.exe` in `%LOCALAPPDATA%\Programs\Credits`, `xcr-cli` in `~/.local/bin`. The
//!   installers put it there (`xcr-desktop --install-cli`), and after an update the new app
//!   replaces its older copy when it starts. The release authority signs the app's exact bytes,
//!   so it signs the tool inside them too.
//! - **macOS:** `xcr-cli` sits in `Credits.app/Contents/MacOS`, code-signed with the bundle,
//!   and the installer links it into `~/.local/bin`. An update swaps the whole bundle, tool
//!   included.
//!
//! Only `--install-cli` adds the tool where there is none, so an app saved and opened from, say,
//! a Downloads folder doesn't leave a second program there. On start the app replaces only the
//! copy it wrote last (recorded by SHA-256 in `bundled-cli.sha256` in its data folder). An
//! `xcr-cli` installed some other way, such as by xcr-core's installer, is left alone unless
//! `--install-cli --replace` says otherwise.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use xcr_crypto::sha256;

include!(concat!(env!("OUT_DIR"), "/bundled_cli.rs"));

/// The tool's file name on this system.
pub const CLI_FILE_NAME: &str = if cfg!(windows) {
    "xcr-cli.exe"
} else {
    "xcr-cli"
};

/// Where the app records the SHA-256 of the copy it wrote, inside its data folder.
pub const RECORD_FILE_NAME: &str = "bundled-cli.sha256";

/// What [`keep_beside`] may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliAction {
    /// Replace the app's own older copy; never add one or touch another `xcr-cli` (on start).
    RefreshOwn,
    /// Also add the tool where there is none (`--install-cli`).
    Install,
    /// Also replace an `xcr-cli` the app didn't write (`--install-cli --replace`).
    Replace,
}

/// What [`keep_beside`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum CliInstall {
    /// Wrote this release's tool (it was missing, or was the app's older copy).
    Installed(PathBuf),
    /// This release's tool is already there.
    AlreadyCurrent(PathBuf),
    /// An `xcr-cli` the app didn't write is there; it was left as it was.
    LeftAlone(PathBuf),
    /// There is no `xcr-cli` there, and the action doesn't add one.
    Absent,
    /// This build carries no `xcr-cli` (an everyday build, or macOS, where it is in the bundle).
    NotCarried,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The record line for `target` holding a file with digest `digest`.
fn record_line(target: &Path, digest: &[u8; 32]) -> String {
    format!("{}  {}\n", hex(digest), target.display())
}

/// Puts `bytes` (this release's `xcr-cli`) at `dir/xcr-cli` as far as `action` allows. `record`
/// is the file holding the SHA-256 and path of the copy the app wrote last.
pub fn keep_beside(
    dir: &Path,
    record: &Path,
    bytes: &[u8],
    action: CliAction,
) -> io::Result<CliInstall> {
    let target = dir.join(CLI_FILE_NAME);
    let wanted = sha256(bytes);
    match fs::read(&target) {
        Ok(existing) => {
            let have = sha256(&existing);
            if have == wanted {
                // Ours from now on, even if an installer put it there.
                write_record(record, &target, &wanted);
                return Ok(CliInstall::AlreadyCurrent(target));
            }
            let ours = fs::read_to_string(record).is_ok_and(|r| r == record_line(&target, &have));
            if !ours && action != CliAction::Replace {
                return Ok(CliInstall::LeftAlone(target));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if action == CliAction::RefreshOwn {
                return Ok(CliInstall::Absent);
            }
        }
        Err(e) => return Err(e),
    }
    write_executable(&target, bytes)?;
    write_record(record, &target, &wanted);
    Ok(CliInstall::Installed(target))
}

fn write_record(record: &Path, target: &Path, digest: &[u8; 32]) {
    if let Some(parent) = record.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(record, record_line(target, digest));
}

/// Replaces `target` with `bytes` so that it is always one whole executable.
#[cfg(unix)]
fn write_executable(target: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::updater::install::replace_executable_atomically(target, bytes)
}

/// Writes the new tool beside `target`, moves a running or old `target` aside to
/// `<name>.<pid>.old` (Windows lets a running executable be renamed, not overwritten; the next
/// start removes it), and renames the new one into place.
#[cfg(not(unix))]
fn write_executable(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let pid = std::process::id();
    let with_suffix = |suffix: &str| {
        let mut s = target.as_os_str().to_owned();
        s.push(suffix);
        PathBuf::from(s)
    };
    let tmp = with_suffix(&format!(".{pid}.tmp"));
    let old = with_suffix(&format!(".{pid}.old"));
    let _ = fs::remove_file(&tmp);
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let moved_aside = target.exists();
    if moved_aside {
        let _ = fs::remove_file(&old);
        if let Err(e) = fs::rename(target, &old) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = fs::rename(&tmp, target) {
        if moved_aside {
            let _ = fs::rename(&old, target);
        }
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if moved_aside {
        let _ = fs::remove_file(&old);
    }
    Ok(())
}

/// The folder of the running app's executable.
fn app_exe_dir() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| io::Error::other("the app's executable has no folder"))
}

/// Keeps this release's `xcr-cli` beside the running app, if this build carries one.
pub fn keep_beside_app(app_data_dir: &Path, action: CliAction) -> io::Result<CliInstall> {
    let Some(bytes) = BUNDLED_CLI else {
        return Ok(CliInstall::NotCarried);
    };
    keep_beside(
        &app_exe_dir()?,
        &app_data_dir.join(RECORD_FILE_NAME),
        bytes,
        action,
    )
}

/// On start: after an update, replace the app's older `xcr-cli` with this release's. Runs on
/// its own thread so a slow disk never holds up the window; a failure is tried again next start.
pub fn refresh_in_background(app_data_dir: PathBuf) {
    if BUNDLED_CLI.is_none() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name(String::from("xcr-cli-refresh"))
        .spawn(move || {
            let _ = keep_beside_app(&app_data_dir, CliAction::RefreshOwn);
        });
}

/// `xcr-desktop --install-cli [--replace]`, as the installers run it. Returns the exit code:
/// 0 installed or already current, 1 failed, 2 another `xcr-cli` left alone, 3 none carried.
pub fn install_command(app_data_dir: &Path, replace_foreign: bool) -> i32 {
    let action = if replace_foreign {
        CliAction::Replace
    } else {
        CliAction::Install
    };
    match keep_beside_app(app_data_dir, action) {
        Ok(CliInstall::Installed(p)) => {
            println!("Installed xcr-cli to {}", p.display());
            0
        }
        Ok(CliInstall::AlreadyCurrent(p)) => {
            println!("{} is already this updated version's xcr-cli", p.display());
            0
        }
        Ok(CliInstall::LeftAlone(p)) => {
            eprintln!(
                "Left {} as it is: it is an xcr-cli this app didn't install. To replace it with this updated version's, run: xcr-desktop --install-cli --replace",
                p.display()
            );
            2
        }
        Ok(CliInstall::NotCarried | CliInstall::Absent) => {
            if cfg!(target_os = "macos") {
                eprintln!(
                    "On macOS, xcr-cli is inside Credits.app: Credits.app/Contents/MacOS/xcr-cli"
                );
            } else {
                eprintln!(
                    "This build doesn't carry xcr-cli (release builds do). Build it with: cargo build --release --locked -p xcr-cli"
                );
            }
            3
        }
        Err(e) => {
            eprintln!("Couldn't install xcr-cli: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-desktop-bundled-cli-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn writes_the_tool_where_there_is_none_and_records_it() {
        let dir = temp_dir("fresh");
        let record = dir.join("data").join(RECORD_FILE_NAME);
        let got = keep_beside(&dir, &record, b"release one", CliAction::Install).unwrap();
        let target = dir.join(CLI_FILE_NAME);
        assert_eq!(got, CliInstall::Installed(target.clone()));
        assert_eq!(fs::read(&target).unwrap(), b"release one");
        assert_eq!(
            fs::read_to_string(&record).unwrap(),
            record_line(&target, &sha256(b"release one"))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0o111, "the tool must be executable");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replaces_its_own_older_copy_after_an_update() {
        let dir = temp_dir("update");
        let record = dir.join(RECORD_FILE_NAME);
        keep_beside(&dir, &record, b"release one", CliAction::Install).unwrap();
        let got = keep_beside(&dir, &record, b"release two", CliAction::RefreshOwn).unwrap();
        assert!(matches!(got, CliInstall::Installed(_)));
        assert_eq!(fs::read(dir.join(CLI_FILE_NAME)).unwrap(), b"release two");
        let again = keep_beside(&dir, &record, b"release two", CliAction::RefreshOwn).unwrap();
        assert!(matches!(again, CliInstall::AlreadyCurrent(_)));
        // Nothing but the tool and the record is left behind.
        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let mut want = vec![CLI_FILE_NAME.to_owned(), RECORD_FILE_NAME.to_owned()];
        want.sort();
        assert_eq!(names, want);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaves_an_xcr_cli_it_did_not_write_unless_told_to_replace_it() {
        let dir = temp_dir("foreign");
        let record = dir.join(RECORD_FILE_NAME);
        let target = dir.join(CLI_FILE_NAME);
        fs::write(&target, b"installed by xcr-core's installer").unwrap();
        let got = keep_beside(&dir, &record, b"release one", CliAction::Install).unwrap();
        assert_eq!(got, CliInstall::LeftAlone(target.clone()));
        assert_eq!(
            fs::read(&target).unwrap(),
            b"installed by xcr-core's installer"
        );
        assert!(!record.exists());

        // A copy the app wrote but someone then changed is not the app's any more either.
        keep_beside(&dir, &record, b"release one", CliAction::Replace).unwrap();
        fs::write(&target, b"rebuilt by hand").unwrap();
        let got = keep_beside(&dir, &record, b"release two", CliAction::RefreshOwn).unwrap();
        assert_eq!(got, CliInstall::LeftAlone(target.clone()));
        assert_eq!(fs::read(&target).unwrap(), b"rebuilt by hand");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn starting_the_app_never_adds_the_tool_where_there_is_none() {
        let dir = temp_dir("absent");
        let record = dir.join(RECORD_FILE_NAME);
        let got = keep_beside(&dir, &record, b"release one", CliAction::RefreshOwn).unwrap();
        assert_eq!(got, CliInstall::Absent);
        assert!(!dir.join(CLI_FILE_NAME).exists());
        assert!(!record.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_for_another_folder_does_not_claim_this_one() {
        let dir = temp_dir("elsewhere");
        let record = dir.join(RECORD_FILE_NAME);
        let target = dir.join(CLI_FILE_NAME);
        fs::write(&target, b"someone else's").unwrap();
        fs::write(
            &record,
            record_line(
                &dir.join("other").join(CLI_FILE_NAME),
                &sha256(b"someone else's"),
            ),
        )
        .unwrap();
        let got = keep_beside(&dir, &record, b"release one", CliAction::Install).unwrap();
        assert_eq!(got, CliInstall::LeftAlone(target));
        let _ = fs::remove_dir_all(&dir);
    }
}
