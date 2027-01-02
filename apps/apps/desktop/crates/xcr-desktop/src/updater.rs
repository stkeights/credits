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

//! Signed, user-approved self-updates for Credits Desktop on Windows, macOS and Linux.
//!
//! - **Pinned release authority (`xcr_sdk::ReleaseAuthority::official`):** an update manifest is
//!   used only if it carries a valid classical signature and a valid quantum-safe signature under
//!   the pinned release keys, and a download is used only if its SHA-256 is the one that manifest
//!   signs for this platform (`docs/QUANTUM_READINESS.md` item 15).
//! - **One manifest, every platform:** `desktop-update.manifest` signs a build for
//!   `windows-x86_64`, `macos-aarch64`, `macos-x86_64` and `linux-x86_64`. Each app takes only the
//!   entry for its own OS and architecture, so no platform ever stages another's build.
//! - **The user decides:** the app checks on start and then every 30 minutes, and asks
//!   ([`UpdatePrompt`]: *Update now* / *Later*). Nothing is installed without *Update now*.
//!   Updates that install themselves are for nodes only.
//! - **Replacing itself** ([`install`]): Windows renames the running `.exe` aside and writes the
//!   new one; Linux writes the new executable beside the old one and renames it over it; macOS
//!   unpacks the signed `.app` bundle beside the running one, checks its code signature, and
//!   swaps the bundle directories, so the bundle's code-signing seal stays intact (XCR-26).
//!
//! # Post-Launch Change Impact: `[UPGRADE-ABI-FROZEN]`
//!
//! `UPDATE_MANIFEST_URLS`, pinned `ReleaseAuthority`, manifest verification, and the matching
//! reproducible-builder trust list (`contrib/repro/builders/allowed_signers`) form the deployed
//! upgrade trust anchor; breaking them strands installed desktop clients on old versions.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use xcr_sdk::{DesktopUpdateManifest, ReleaseAuthority};

pub mod install;
mod prompt;

pub use crate::{APP_BUILD_NUMBER, APP_FULL_VERSION, APP_GIT_SHA};
pub use prompt::{REMIND_AFTER_SECS, UPDATE_LATER_FILE, UpdateChoice, UpdatePrompt};

pub const UPDATE_MANIFEST_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/stkeights/credits/desktop-binaries/desktop-update.manifest",
    "https://github.com/stkeights/credits/releases/latest/download/desktop-update.manifest",
];

/// Alias for [`UPDATE_MANIFEST_URLS`].
pub const MANIFEST_CANDIDATE_URLS: &[&str] = UPDATE_MANIFEST_URLS;

/// The largest download the updater accepts. A release is a few tens of MiB; the signed SHA-256
/// fixes the exact bytes, and this cap stops a hostile mirror from filling the disk first.
pub const MAX_UPDATE_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// A real release is never smaller than this; anything smaller is an error page or a truncation.
pub const MIN_UPDATE_BYTES: usize = 500_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoUpdateStatus {
    UpToDate,
    Checking,
    Available {
        manifest: DesktopUpdateManifest,
    },
    Downloading {
        display_version: String,
        required_by_epoch: Option<u64>,
    },
    StagedReady {
        manifest: DesktopUpdateManifest,
    },
    Error(String),
}

/// How long the network takes for one epoch: it closes one every 60 seconds
/// (`docs/GETTING_STARTED.md`, "What takes longer").
const EPOCH_SECS: u64 = 60;

/// Beyond this, the deadline reads as a date rather than a span.
const DEADLINE_AS_DATE_SECS: u64 = 7 * 86_400;

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Formats a Unix timestamp as `1 January 2027 at 00:00 UTC` using Howard Hinnant's pure-Rust
/// civil-from-days algorithm (valid for any timestamp from 1970 onward).
pub fn format_utc_moment(unix: u64) -> String {
    let days_u64 = unix / 86_400;
    let days = i64::try_from(days_u64)
        .unwrap_or(i64::MAX / 2)
        .saturating_add(719_468);
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let secs = unix % 86_400;
    let month_name = MONTHS
        .get(usize::try_from(month - 1).unwrap_or(0))
        .copied()
        .unwrap_or("January");
    format!(
        "{day} {month_name} {year} at {:02}:{:02} UTC",
        secs / 3_600,
        (secs % 3_600) / 60
    )
}

/// The chip beside an update whose signed manifest says when it must be installed by, and the
/// tooltip that explains it. The manifest counts in network epochs; people read time
/// (`docs/DESIGN.md` §1.5), so the deadline is "Required within 3 days" when it is close and
/// "Required by 15 January 2027" when it isn't. `current_epoch` is the network's, from the
/// node (0 while the app hasn't heard from one): without it the app can't say when, and says
/// only that the update is required.
pub fn required_update_notice(
    required_by_epoch: Option<u64>,
    current_epoch: u64,
    now_unix: u64,
) -> Option<(String, String)> {
    let required = required_by_epoch?;
    if current_epoch == 0 {
        return Some((
            String::from("Required update"),
            String::from(
                "This version stops following the network after a set time. Install the update \
                 soon.",
            ),
        ));
    }
    let left = required
        .saturating_sub(current_epoch)
        .saturating_mul(EPOCH_SECS);
    if left == 0 {
        return Some((
            String::from("Required now"),
            String::from(
                "This version no longer follows the network. Install the update to keep using it.",
            ),
        ));
    }
    let at = format_utc_moment(now_unix.saturating_add(left));
    let chip = if left >= DEADLINE_AS_DATE_SECS {
        let day = at.split(" at ").next().unwrap_or(&at);
        format!("Required by {day}")
    } else {
        format!("Required within {}", deadline_span(left))
    };
    // About: the network closes an epoch every minute, not to the second.
    let hint = format!(
        "This version stops following the network at about {at}. Install the update before then."
    );
    Some((chip, hint))
}

/// A span until a deadline, rounded down so it never promises more time than there is: "a
/// minute", "45 minutes", "6 hours", "3 days".
fn deadline_span(secs: u64) -> String {
    match secs {
        0..=119 => String::from("a minute"),
        120..=7_199 => format!("{} minutes", secs / 60),
        7_200..=172_799 => format!("{} hours", secs / 3_600),
        _ => format!("{} days", secs / 86_400),
    }
}

/// The release keys compiled into this app: the classical key and the quantum-safe key, both of
/// which every update must be signed with. They are pinned once, in `xcr-sdk`, and shared with
/// the node updater and `xcr-cli release-verify`.
///
/// The classical key replaced `7c597663533b...` on 2026-11-30: that key came from a build whose
/// seeds could be guessed (`docs/QUANTUM_READINESS.md` §3.4). The private keys are kept strictly
/// offline.
pub fn pinned_release_authority() -> ReleaseAuthority {
    ReleaseAuthority::official()
}

/// `true` when `authority` is one this app installs updates under: a real pinned quantum-safe key
/// (either a single pinned launch key starting `04` or a `k`-of-`n` release policy starting `05`,
/// never the all-zero placeholder that stands in until the key ceremony). Credits Desktop is one
/// build for every network, Mainnet included, so it takes `xcr-core`'s Mainnet readiness rule.
pub fn release_authority_is_ready(authority: &ReleaseAuthority) -> bool {
    authority.is_mainnet_ready()
}

/// What the updater says when this build has no such authority: it checks nothing and installs
/// nothing, with no fallback to an unsigned checksum.
pub const NO_RELEASE_AUTHORITY: &str = "This version of Credits has no pinned authentication key and release key, so it can't check an updated version and installs none. Download the newest updated version from https://github.com/stkeights/credits/releases.";

/// The authority every update is checked under, or [`NO_RELEASE_AUTHORITY`] when
/// [`release_authority_is_ready`] refuses the pinned one.
pub fn update_release_authority() -> Result<ReleaseAuthority, String> {
    let authority = pinned_release_authority();
    if release_authority_is_ready(&authority) {
        Ok(authority)
    } else {
        Err(NO_RELEASE_AUTHORITY.to_owned())
    }
}

/// `true` on the desktop targets a release manifest carries a build for (`windows-x86_64`,
/// `macos-aarch64`, `macos-x86_64`, `linux-x86_64`).
#[inline]
pub const fn is_supported_self_update_target() -> bool {
    cfg!(any(
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
    ))
}

/// How a platform's release is published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdatePackage {
    /// The executable itself (`xcr-desktop-windows-x86_64.exe`, `xcr-desktop-linux-x86_64`).
    Executable,
    /// A zipped, code-signed `Credits.app` bundle (`Credits-macos-<arch>.app.zip`).
    MacAppZip,
}

impl UpdatePackage {
    /// The package a release ships for `os`, or `None` where there is none.
    pub fn for_os(os: &str) -> Option<Self> {
        match os {
            "windows" | "linux" => Some(Self::Executable),
            "macos" => Some(Self::MacAppZip),
            _ => None,
        }
    }

    /// Whether `bytes` start like this package for `os`: a PE `.exe` on Windows, an ELF on
    /// Linux, a zip archive on macOS.
    pub fn looks_like(self, os: &str, bytes: &[u8]) -> bool {
        if bytes.len() < MIN_UPDATE_BYTES {
            return false;
        }
        match (self, os) {
            (Self::Executable, "windows") => bytes.starts_with(b"MZ"),
            (Self::Executable, "linux") => bytes.starts_with(b"\x7fELF"),
            (Self::MacAppZip, "macos") => bytes.starts_with(b"PK\x03\x04"),
            _ => false,
        }
    }

    /// The file a verified download is kept in until the user installs it.
    pub fn staged_file_name(self, os: &str) -> &'static str {
        match (self, os) {
            (Self::MacAppZip, _) => "staged-xcr-desktop.app.zip",
            (Self::Executable, "windows") => "staged-xcr-desktop.exe",
            (Self::Executable, _) => "staged-xcr-desktop",
        }
    }
}

/// Why an update was refused. Every refusal leaves the installed app exactly as it was.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateRefusal {
    /// The manifest lacks a valid classical or quantum-safe signature under the release authority.
    BadSignature,
    /// The manifest's build is not newer than this app.
    NotNewer,
    /// The manifest signs no build for this OS and architecture.
    NoBuildForPlatform,
    /// The download is not this platform's kind of package.
    WrongPackage,
    /// The download's SHA-256 is not the one the manifest signs for this platform.
    HashMismatch,
}

/// Each refusal says what happened and what to do, calmly: the app is unchanged and nothing
/// was installed, so there is nothing to fear and usually nothing to do (DESIGN.md §1.8).
impl std::fmt::Display for UpdateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BadSignature => {
                "An update was offered that isn't signed by Credits, so it was ignored. Nothing was installed and this app is unchanged. You don't need to do anything: Credits checks again later."
            }
            Self::NotNewer => "That update isn't newer than this app, so there is nothing to install.",
            Self::NoBuildForPlatform => {
                "That update has no version for this computer, so there is nothing to install."
            }
            Self::WrongPackage => {
                "The download wasn't a Credits app for this computer, so it was deleted and nothing was installed. Try again later."
            }
            Self::HashMismatch => {
                "The downloaded update didn't match the one Credits signed, so it was deleted and nothing was installed. This app is unchanged. Try again later; if it keeps happening, download Credits from its releases page."
            }
        })
    }
}

/// Checks `bytes` as the update for `(os, arch)`: the manifest's signatures under `authority`,
/// that it is newer than `current_build`, that it signs a build for this platform, that the
/// download is that platform's kind of package, and that its SHA-256 is the signed one.
pub fn check_update_bytes(
    manifest: &DesktopUpdateManifest,
    os: &str,
    arch: &str,
    authority: &ReleaseAuthority,
    current_build: u64,
    bytes: &[u8],
) -> Result<(), UpdateRefusal> {
    if !manifest.verify(authority) {
        return Err(UpdateRefusal::BadSignature);
    }
    if manifest.build_number <= current_build {
        return Err(UpdateRefusal::NotNewer);
    }
    let (Some(package), Some(_)) = (
        UpdatePackage::for_os(os),
        manifest.artifact_for_os_arch(os, arch),
    ) else {
        return Err(UpdateRefusal::NoBuildForPlatform);
    };
    if !package.looks_like(os, bytes) {
        return Err(UpdateRefusal::WrongPackage);
    }
    if !manifest.verify_downloaded_binary_for_os_arch(os, arch, authority, bytes) {
        return Err(UpdateRefusal::HashMismatch);
    }
    Ok(())
}

/// Evaluates all candidate manifest fetch results and selects the cryptographically verified
/// manifest with the **highest `build_number > current_build`** that signs a build for
/// `(os, arch)`. A newer release without a build for this platform is not an update for it.
pub fn select_best_newer_manifest<I>(
    candidate_texts: I,
    current_build: u64,
    authority: &ReleaseAuthority,
    os: &str,
    arch: &str,
) -> Result<Option<DesktopUpdateManifest>, String>
where
    I: IntoIterator<Item = Result<String, String>>,
{
    let mut last_err =
        String::from("Couldn't reach the update server. Check your connection and try again.");
    let mut any_valid_seen = false;
    let mut best_manifest: Option<DesktopUpdateManifest> = None;

    for item in candidate_texts {
        let txt = match item {
            Ok(t) => t,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let Some(manifest) = DesktopUpdateManifest::from_manifest_text(&txt) else {
            last_err = String::from("The update information couldn't be read. Try again later.");
            continue;
        };
        if !manifest.verify(authority) {
            last_err = UpdateRefusal::BadSignature.to_string();
            continue;
        }
        any_valid_seen = true;
        if manifest.build_number > current_build
            && manifest.artifact_for_os_arch(os, arch).is_some()
            && best_manifest
                .as_ref()
                .is_none_or(|b| manifest.build_number > b.build_number)
        {
            best_manifest = Some(manifest);
        }
    }

    if best_manifest.is_some() {
        Ok(best_manifest)
    } else if any_valid_seen {
        Ok(None)
    } else {
        Err(last_err)
    }
}

/// Removes what an earlier update left behind: `xcr-desktop*.old` / `credit-desktop*.old` /
/// `xcr-cli*.old` executables, `verified-<pid>.exe` post-exit images, unfinished `.tmp` /
/// `.part` staging files in `<app_dir>/updates/`, and on macOS the previous `.app` bundle and
/// any unpacked one that was never swapped in.
pub fn cleanup_leftovers_on_startup(app_dir: &Path) {
    let cur = env::current_exe()
        .ok()
        .map(|p| fs::canonicalize(&p).unwrap_or(p));
    if let Some(ref cur_exe) = cur {
        if let Some(dir) = cur_exe.parent() {
            install::cleanup_executable_leftovers(dir, cur_exe);
        }
        if let Some(bundle) = install::enclosing_app_bundle(cur_exe) {
            install::cleanup_bundle_leftovers(&bundle);
        }
    }
    let stage_dir = staged_update_dir(app_dir);
    let sentinel = cur.as_deref().unwrap_or_else(|| Path::new(""));
    install::cleanup_executable_leftovers(&stage_dir, sentinel);
    cleanup_staging_temporaries(&stage_dir);
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Removes stale `.update_check.<pid>.manifest.tmp` and `staged-xcr-desktop*.<pid>.part`
/// temporary files in `stage_dir` without touching verified staged images.
fn cleanup_staging_temporaries(stage_dir: &Path) {
    let Ok(entries) = fs::read_dir(stage_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let stale_manifest_tmp = name
            .strip_prefix(".update_check.")
            .and_then(|n| n.strip_suffix(".manifest.tmp"))
            .is_some_and(is_ascii_digits);
        let stale_part = name.starts_with("staged-xcr-desktop")
            && name
                .strip_suffix(".part")
                .and_then(|n| n.rsplit_once('.'))
                .is_some_and(|(_, pid)| is_ascii_digits(pid));
        if (stale_manifest_tmp || stale_part) && entry.file_type().is_ok_and(|t| t.is_file()) {
            let _ = fs::remove_file(p);
        }
    }
}

/// Resolves the OS `curl` binary without searching CWD or user `PATH` on Windows.
pub(crate) fn system_curl_binary() -> io::Result<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        windows_system32_binary(env::var_os("SystemRoot").as_deref(), "curl.exe")
    }
    #[cfg(not(target_os = "windows"))]
    {
        for candidate in ["/usr/bin/curl", "/bin/curl"] {
            let p = Path::new(candidate);
            if p.is_file() {
                return Ok(p.to_path_buf());
            }
        }
        Ok(PathBuf::from("curl"))
    }
}

/// Resolves `%SystemRoot%\System32\<exe>` strictly as an absolute path, refusing empty or
/// relative `SystemRoot` values so Windows `CreateProcessW` never falls back to CWD or `PATH`.
pub(crate) fn windows_system32_binary(
    system_root: Option<&std::ffi::OsStr>,
    exe: &str,
) -> io::Result<PathBuf> {
    let root = system_root
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SystemRoot is not set"))?;
    let root_path = Path::new(root);
    let is_abs = root_path.is_absolute()
        || root.to_str().is_some_and(|s| {
            let b = s.as_bytes();
            b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
        });
    if !is_abs {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SystemRoot must be an absolute path",
        ));
    }
    Ok(root_path.join("System32").join(exe))
}

fn silent_curl_download(url: &str, dest: &Path, max_secs: u32) -> io::Result<()> {
    let curl = system_curl_binary()?;
    let mut cmd = Command::new(curl);
    cmd.args([
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "-fsSL",
        "--max-time",
        &max_secs.to_string(),
        "--max-filesize",
        &MAX_UPDATE_DOWNLOAD_BYTES.to_string(),
        "-H",
        "Cache-Control: no-cache",
        url,
        "-o",
    ])
    .arg(dest);

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let status = cmd.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("curl exited with {status}")))
    }
}

/// Owner-only staging folder inside `app_dir`, never `%TEMP%`.
pub fn staged_update_dir(app_dir: &Path) -> PathBuf {
    app_dir.join("updates")
}

fn ensure_staged_update_dir(app_dir: &Path) -> Result<PathBuf, String> {
    xcr_secrets::ensure_owner_only_dir(app_dir)
        .map_err(|e| format!("Couldn't secure the app folder ({e}). Try again."))?;
    let dir = staged_update_dir(app_dir);
    xcr_secrets::ensure_owner_only_dir(&dir)
        .map_err(|e| format!("Couldn't prepare the update folder ({e}). Try again."))?;
    Ok(dir)
}

/// The file a verified download for this platform is staged in.
pub fn staged_update_path(app_dir: &Path) -> Option<PathBuf> {
    UpdatePackage::for_os(env::consts::OS)
        .map(|p| staged_update_dir(app_dir).join(p.staged_file_name(env::consts::OS)))
}

/// Whether a file is staged that passes [`check_update_bytes`] for `manifest`: one downloaded for
/// an older release, or damaged since, doesn't count and is downloaded again.
pub fn staged_update_matches(app_dir: &Path, manifest: &DesktopUpdateManifest) -> bool {
    let Ok(authority) = update_release_authority() else {
        return false;
    };
    staged_update_path(app_dir)
        .and_then(|p| fs::read(p).ok())
        .is_some_and(|bytes| {
            check_update_bytes(
                manifest,
                env::consts::OS,
                env::consts::ARCH,
                &authority,
                APP_BUILD_NUMBER,
                &bytes,
            )
            .is_ok()
        })
}

/// Fetches and cryptographically verifies all candidate `DesktopUpdateManifest` URLs, returning
/// the verified manifest with the highest `build_number > APP_BUILD_NUMBER` that signs a build
/// for this OS and architecture.
pub fn fetch_verified_newer_manifest(
    app_dir: &Path,
) -> Result<Option<DesktopUpdateManifest>, String> {
    if !is_supported_self_update_target() {
        return Ok(None);
    }
    let authority = update_release_authority()?;
    let stage_dir = ensure_staged_update_dir(app_dir)?;
    let tmp_manifest = stage_dir.join(format!(".update_check.{}.manifest.tmp", std::process::id()));
    let mut results = Vec::with_capacity(MANIFEST_CANDIDATE_URLS.len());

    for &url in MANIFEST_CANDIDATE_URLS {
        match silent_curl_download(url, &tmp_manifest, 12) {
            Ok(()) => match fs::read_to_string(&tmp_manifest) {
                Ok(txt) => results.push(Ok(txt)),
                Err(_) => results.push(Err(String::from(
                    "The update information couldn't be read. Try again later.",
                ))),
            },
            Err(_) => results.push(Err(String::from(
                "Couldn't reach the update server. Check your connection and try again.",
            ))),
        }
        let _ = fs::remove_file(&tmp_manifest);
    }
    select_best_newer_manifest(
        results,
        APP_BUILD_NUMBER,
        &authority,
        env::consts::OS,
        env::consts::ARCH,
    )
}

/// Downloads this platform's build into `app_dir`, verifies it against the signed manifest
/// ([`check_update_bytes`]), writes it owner-only into `<app_dir>/updates/`, and returns both
/// the staged path and verified bytes. Downloading installs nothing.
pub fn download_and_stage_verified_update(
    app_dir: &Path,
    manifest: &DesktopUpdateManifest,
) -> Result<(PathBuf, Vec<u8>), String> {
    if !is_supported_self_update_target() {
        return Err(String::from(
            "Credits can't update itself on this computer. Download the new version from its releases page.",
        ));
    }
    let (os, arch) = (env::consts::OS, env::consts::ARCH);
    let authority = update_release_authority()?;
    if !manifest.verify(&authority) {
        return Err(UpdateRefusal::BadSignature.to_string());
    }
    if manifest.build_number <= APP_BUILD_NUMBER {
        return Err(UpdateRefusal::NotNewer.to_string());
    }
    let Some((download_url, _)) = manifest.artifact_for_os_arch(os, arch) else {
        return Err(UpdateRefusal::NoBuildForPlatform.to_string());
    };
    let _ = ensure_staged_update_dir(app_dir)?;
    let staged_final =
        staged_update_path(app_dir).ok_or_else(|| UpdateRefusal::NoBuildForPlatform.to_string())?;
    let mut part = staged_final.clone().into_os_string();
    part.push(format!(".{}.part", std::process::id()));
    let dl_tmp = PathBuf::from(part);
    let _ = fs::remove_file(&dl_tmp);

    if silent_curl_download(download_url, &dl_tmp, 300).is_err() {
        let _ = fs::remove_file(&dl_tmp);
        return Err(String::from(
            "The update didn't download. Check your connection and try again.",
        ));
    }

    let bytes = fs::read(&dl_tmp)
        .map_err(|e| format!("The downloaded update couldn't be read ({e}). Try again."))?;
    let _ = fs::remove_file(&dl_tmp);
    if let Err(refusal) =
        check_update_bytes(manifest, os, arch, &authority, APP_BUILD_NUMBER, &bytes)
    {
        return Err(refusal.to_string());
    }

    let _ = fs::remove_file(&staged_final);
    xcr_secrets::write_owner_only_file(&staged_final, &bytes)
        .map_err(|e| format!("The downloaded update couldn't be kept ({e}). Try again."))?;
    Ok((staged_final, bytes))
}

/// Alias for [`download_and_stage_verified_update`] returning only the staged path.
pub fn download_and_verify_staged_binary(
    app_dir: &Path,
    manifest: &DesktopUpdateManifest,
) -> Result<PathBuf, String> {
    download_and_stage_verified_update(app_dir, manifest).map(|(path, _)| path)
}

/// Background-worker helper: checks candidate manifests for a newer signed build; if a newer
/// build is already validly staged returns [`AutoUpdateStatus::StagedReady`]; otherwise if
/// `auto_stage` is true downloads and verifies it and returns [`AutoUpdateStatus::StagedReady`]
/// (or [`AutoUpdateStatus::Error`] on failure); otherwise returns [`AutoUpdateStatus::Available`].
/// Never installs anything.
pub fn check_and_stage_update(app_dir: &Path, auto_stage: bool) -> AutoUpdateStatus {
    match fetch_verified_newer_manifest(app_dir) {
        Ok(None) => AutoUpdateStatus::UpToDate,
        Ok(Some(manifest)) => {
            if staged_update_matches(app_dir, &manifest) {
                return AutoUpdateStatus::StagedReady { manifest };
            }
            if auto_stage {
                match download_and_stage_verified_update(app_dir, &manifest) {
                    Ok(_) => AutoUpdateStatus::StagedReady { manifest },
                    Err(err) => AutoUpdateStatus::Error(err),
                }
            } else {
                AutoUpdateStatus::Available { manifest }
            }
        }
        Err(err) => AutoUpdateStatus::Error(err),
    }
}

/// Installs `manifest` and relaunches. Called only for the user's *Update now*.
///
/// Uses the already-staged file when it passes [`check_update_bytes`] on disk; otherwise removes
/// any stale/corrupt staged file, downloads fresh via [`download_and_stage_verified_update`],
/// verifies again with [`check_update_bytes`], and invokes [`install::install_and_relaunch`]. On
/// success the process exits; on failure the installed app is unchanged.
pub fn apply_staged_or_download_and_relaunch(
    app_dir: &Path,
    manifest: &DesktopUpdateManifest,
) -> Result<(), String> {
    if !is_supported_self_update_target() {
        return Err(String::from(
            "Credits can't update itself on this computer. Download the new version from its releases page.",
        ));
    }
    let (os, arch) = (env::consts::OS, env::consts::ARCH);
    let authority = update_release_authority()?;
    let staged_path =
        staged_update_path(app_dir).ok_or_else(|| UpdateRefusal::NoBuildForPlatform.to_string())?;

    let (verified_path, bytes) = match fs::read(&staged_path) {
        Ok(existing)
            if check_update_bytes(manifest, os, arch, &authority, APP_BUILD_NUMBER, &existing)
                .is_ok() =>
        {
            (staged_path, existing)
        }
        Ok(_) => {
            let _ = fs::remove_file(&staged_path);
            download_and_stage_verified_update(app_dir, manifest)?
        }
        Err(_) => download_and_stage_verified_update(app_dir, manifest)?,
    };

    if let Err(refusal) =
        check_update_bytes(manifest, os, arch, &authority, APP_BUILD_NUMBER, &bytes)
    {
        let _ = fs::remove_file(&verified_path);
        return Err(refusal.to_string());
    }

    let current_exe = env::current_exe()
        .map_err(|e| format!("Couldn't find this app's own file ({e}). Nothing was installed."))?;
    install::install_and_relaunch(app_dir, &verified_path, &bytes, &current_exe)
}

/// Installs an already-staged update and relaunches without downloading. Called only for the
/// user's *Update now*.
///
/// The staged file is checked against the signed manifest again first (so nothing that changed
/// on disk since the download is installed), then this platform's installer in [`install`]
/// replaces the app. On success the process exits; on failure the installed app is unchanged.
pub fn apply_staged_update_and_relaunch(
    app_dir: &Path,
    manifest: &DesktopUpdateManifest,
) -> Result<(), String> {
    if !is_supported_self_update_target() {
        return Err(String::from(
            "Credits can't update itself on this computer. Download the new version from its releases page.",
        ));
    }
    let (os, arch) = (env::consts::OS, env::consts::ARCH);
    let authority = update_release_authority()?;
    let staged_path =
        staged_update_path(app_dir).ok_or_else(|| UpdateRefusal::NoBuildForPlatform.to_string())?;
    let bytes = fs::read(&staged_path).map_err(|_| {
        String::from("The downloaded update is no longer there. Download it again.")
    })?;
    if let Err(refusal) =
        check_update_bytes(manifest, os, arch, &authority, APP_BUILD_NUMBER, &bytes)
    {
        let _ = fs::remove_file(&staged_path);
        return Err(refusal.to_string());
    }

    let current_exe = env::current_exe()
        .map_err(|e| format!("Couldn't find this app's own file ({e}). Nothing was installed."))?;
    install::install_and_relaunch(app_dir, &staged_path, &bytes, &current_exe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::desktop_update::ReleaseProtocol;

    const SEED: [u8; 32] = [0x44; 32];
    const BASE: &str = "https://github.com/stkeights/credits/releases/download/desktop-0.5.300/";

    /// A release-sized payload that starts like `os`'s package.
    fn package(os: &str, fill: u8) -> Vec<u8> {
        let magic: &[u8] = match os {
            "windows" => b"MZ",
            "linux" => b"\x7fELF",
            _ => b"PK\x03\x04",
        };
        let mut v = magic.to_vec();
        v.resize(MIN_UPDATE_BYTES + 64, fill);
        v
    }

    struct Release {
        manifest: DesktopUpdateManifest,
        authority: ReleaseAuthority,
        windows: Vec<u8>,
        mac_arm: Vec<u8>,
        mac_intel: Vec<u8>,
        linux: Vec<u8>,
    }

    /// A release signed by a test signer for all four platforms, as
    /// `publish-desktop-release.ps1` signs one with `xcr-cli release-sign --artifact`.
    fn multi_platform_release(build: u64) -> Release {
        let windows = package("windows", 1);
        let mac_arm = package("macos", 2);
        let mac_intel = package("macos", 3);
        let linux = package("linux", 4);
        let (mut manifest, authority) = DesktopUpdateManifest::sign_for_binary_with_protocol(
            &SEED,
            format!("0.5.{build}.abcdef1"),
            build,
            format!("{BASE}xcr-desktop-windows-x86_64.exe"),
            "multi-platform release",
            &windows,
            ReleaseProtocol::default(),
        );
        let sha = xcr_crypto::sha256;
        manifest.macos_aarch64 = Some((
            format!("{BASE}Credits-macos-aarch64.app.zip"),
            sha(&mac_arm),
        ));
        manifest.macos_x86_64 = Some((
            format!("{BASE}Credits-macos-x86_64.app.zip"),
            sha(&mac_intel),
        ));
        manifest.linux_x86_64 = Some((format!("{BASE}xcr-desktop-linux-x86_64"), sha(&linux)));
        manifest.resign_multi_os(&SEED);
        Release {
            manifest,
            authority,
            windows,
            mac_arm,
            mac_intel,
            linux,
        }
    }

    /// A release readiness gate, like xcr-core's `official_release_authority_is_pinned`: the
    /// release keys are a placeholder until the key ceremony, so ordinary CI skips it, and
    /// `.github/workflows/release.yml` runs it with `--include-ignored` and refuses to stage a
    /// release while it fails (an app with the placeholder could never be updated).
    #[test]
    #[ignore = "release readiness gate: run with --include-ignored (release.yml enforces it)"]
    fn pinned_release_authority_is_set() {
        let authority = pinned_release_authority();
        assert_ne!(authority.classical_pubkey(), &[0u8; 32]);
        assert_ne!(
            authority.commitment(),
            &[0u8; 32],
            "pin xcr_sdk::OFFICIAL_RELEASE_AUTHORITY_KEY_HEX before shipping: no update verifies against the placeholder"
        );
        assert!(
            authority.is_mainnet_ready(),
            "the app takes updates under a pinned launch key (04\u{2026}) or k-of-n release policy (05\u{2026}): pin the key before shipping"
        );
        assert!(update_release_authority().is_ok());
        // The installers pin the verifier that checks a release for them.
        for (script, tag, sha) in [
            (INSTALL_SH, "VERIFIER_TAG=", "VERIFIER_SHA256="),
            (INSTALL_PS1, "$VerifierTag = ", "$VerifierSha256 = "),
        ] {
            for name in [tag, sha] {
                let value = pinned_value(script, name);
                assert!(
                    !value.is_empty(),
                    "pin {name} in the desktop installers (docs/KEY_CEREMONY.md in xcr-core)"
                );
            }
        }
    }

    const INSTALL_SH: &str = include_str!("../../../scripts/install-desktop.sh");
    const INSTALL_PS1: &str = include_str!("../../../scripts/install-desktop.ps1");

    /// The quoted value of the line `<name>"<value>"` in an installer.
    fn pinned_value<'a>(script: &'a str, name: &str) -> &'a str {
        let line = script
            .lines()
            .find(|l| l.starts_with(name))
            .unwrap_or_else(|| panic!("no line starting {name}"));
        line[name.len()..].trim().trim_matches('"')
    }

    /// The desktop installers pin the same release keys as the app they install.
    #[test]
    fn the_installers_pin_the_apps_release_keys() {
        let authority = pinned_release_authority();
        for (script, classical, quantum_safe) in [
            (
                INSTALL_SH,
                "RELEASE_CLASSICAL_KEY=",
                "RELEASE_AUTHORITY_KEY=",
            ),
            (
                INSTALL_PS1,
                "$ReleaseClassicalKey = ",
                "$ReleaseAuthorityKey = ",
            ),
        ] {
            assert_eq!(
                pinned_value(script, classical),
                authority.classical_pubkey_hex()
            );
            assert_eq!(
                pinned_value(script, quantum_safe),
                authority.authority_key_hex()
            );
        }
    }

    /// The app installs updates only under a pinned launch key (`04...`) or `k`-of-`n` release
    /// policy (`05...`), never the all-zero placeholder, and refuses before downloading otherwise.
    #[test]
    fn without_a_pinned_threshold_authority_the_app_checks_and_installs_no_update() {
        use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme};
        let r = multi_platform_release(301);
        // A real pinned single launch key (04...) is mainnet-ready.
        assert!(r.manifest.verify(&r.authority));
        assert!(release_authority_is_ready(&r.authority));
        // The all-zero placeholder is NOT ready.
        let placeholder = ReleaseAuthority::new(*r.authority.classical_pubkey(), {
            let mut key = *r.authority.quantum_safe_key();
            key.merkle_root = xcr_primitives::Hash32([0; 32]);
            key
        })
        .unwrap();
        assert!(!release_authority_is_ready(&placeholder));
        // A k-of-n policy (05...) is ready too.
        let member =
            |seed: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32]);
        let policy = MultisigPolicy::new(
            2,
            vec![
                member(1).public_key(),
                member(2).public_key(),
                member(3).public_key(),
            ],
        )
        .unwrap();
        let threshold =
            ReleaseAuthority::threshold(*r.authority.classical_pubkey(), &policy).unwrap();
        assert!(release_authority_is_ready(&threshold));

        // This build: until its pinned authority is ready, every entry point refuses before it
        // downloads anything, with no unsigned fallback.
        if !release_authority_is_ready(&pinned_release_authority()) {
            let dir =
                env::temp_dir().join(format!("xcr-desktop-no-authority-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            assert_eq!(
                update_release_authority(),
                Err(NO_RELEASE_AUTHORITY.to_owned())
            );
            if is_supported_self_update_target() {
                assert_eq!(
                    fetch_verified_newer_manifest(&dir),
                    Err(NO_RELEASE_AUTHORITY.to_owned())
                );
                assert_eq!(
                    download_and_stage_verified_update(&dir, &r.manifest),
                    Err(NO_RELEASE_AUTHORITY.to_owned())
                );
                assert_eq!(
                    apply_staged_or_download_and_relaunch(&dir, &r.manifest),
                    Err(NO_RELEASE_AUTHORITY.to_owned())
                );
                assert_eq!(
                    apply_staged_update_and_relaunch(&dir, &r.manifest),
                    Err(NO_RELEASE_AUTHORITY.to_owned())
                );
            }
            assert!(!staged_update_matches(&dir, &r.manifest));
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn stale_v0_3_0_url_removed() {
        for url in UPDATE_MANIFEST_URLS {
            assert!(
                !url.contains("v0.3.0-testnet"),
                "stale v0.3.0-testnet URL must not remain in candidate list: {url}"
            );
        }
    }

    #[test]
    fn format_utc_moment_handles_epoch_leap_years_and_future_dates() {
        assert_eq!(format_utc_moment(0), "1 January 1970 at 00:00 UTC");
        assert_eq!(
            format_utc_moment(1_709_164_800),
            "29 February 2024 at 00:00 UTC"
        );
        assert_eq!(
            format_utc_moment(1_798_761_600),
            "1 January 2027 at 00:00 UTC"
        );
        assert_eq!(
            format_utc_moment(1_798_761_600 + 23 * 3_600 + 59 * 60),
            "1 January 2027 at 23:59 UTC"
        );
    }

    /// The deadline in time, from the network's current epoch (one a minute): a span while it
    /// is within a week, a date after that, and never the network's count.
    #[test]
    fn a_required_update_says_when_in_time() {
        let now = 1_798_761_600; // 1 January 2027, 00:00 UTC
        let chip = |required, current| {
            required_update_notice(required, current, now).map(|(chip, _)| chip)
        };
        assert_eq!(chip(None, 1_000), None);
        assert_eq!(chip(Some(5_000), 0).as_deref(), Some("Required update"));
        assert_eq!(chip(Some(1_000), 1_000).as_deref(), Some("Required now"));
        assert_eq!(chip(Some(1_000), 2_000).as_deref(), Some("Required now"));
        assert_eq!(
            chip(Some(1_045), 1_000).as_deref(),
            Some("Required within 45 minutes")
        );
        assert_eq!(
            chip(Some(1_000 + 6 * 60 + 30), 1_000).as_deref(),
            Some("Required within 6 hours")
        );
        // Three and a half days left: within 3 days, never rounded up to 4.
        assert_eq!(
            chip(Some(1_000 + 3 * 1_440 + 720), 1_000).as_deref(),
            Some("Required within 3 days")
        );
        assert_eq!(
            chip(Some(1_000 + 14 * 1_440), 1_000).as_deref(),
            Some("Required by 15 January 2027")
        );
        let (_, hint) = required_update_notice(Some(1_060), 1_000, now).unwrap();
        assert_eq!(
            hint,
            "This version stops following the network at about 1 January 2027 at 01:00 UTC. \
             Install the update before then."
        );
        // Spelt out, so the plain-words test doesn't find the word in this one.
        let word: String = ['e', 'p', 'o', 'c', 'h'].iter().collect();
        for (c, h) in [
            required_update_notice(Some(5_000), 0, now),
            required_update_notice(Some(5_000), 4_000, now),
            required_update_notice(Some(5_000), 5_000, now),
        ]
        .into_iter()
        .flatten()
        {
            assert!(!c.to_lowercase().contains(&word), "{c}");
            assert!(!h.to_lowercase().contains(&word), "{h}");
        }
    }

    #[test]
    fn a_multi_platform_manifest_parses_and_each_platform_takes_its_own_build() {
        let r = multi_platform_release(300);
        let text = r.manifest.to_manifest_text();
        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parses");
        assert_eq!(parsed, r.manifest);
        assert!(parsed.verify(&r.authority));

        for (os, arch, bytes, file) in [
            (
                "windows",
                "x86_64",
                &r.windows,
                "xcr-desktop-windows-x86_64.exe",
            ),
            (
                "macos",
                "aarch64",
                &r.mac_arm,
                "Credits-macos-aarch64.app.zip",
            ),
            (
                "macos",
                "x86_64",
                &r.mac_intel,
                "Credits-macos-x86_64.app.zip",
            ),
            ("linux", "x86_64", &r.linux, "xcr-desktop-linux-x86_64"),
        ] {
            let (url, _) = parsed.artifact_for_os_arch(os, arch).expect("entry");
            assert_eq!(url, format!("{BASE}{file}"), "{os}-{arch}");
            assert_eq!(
                check_update_bytes(&parsed, os, arch, &r.authority, 299, bytes),
                Ok(()),
                "{os}-{arch}"
            );
            let chosen =
                select_best_newer_manifest([Ok(text.clone())], 299, &r.authority, os, arch)
                    .unwrap()
                    .expect("newer");
            assert_eq!(chosen.build_number, 300);
        }
        // No build for a platform the release doesn't carry.
        assert_eq!(
            select_best_newer_manifest([Ok(text)], 299, &r.authority, "linux", "aarch64").unwrap(),
            None
        );
    }

    #[test]
    fn a_newer_release_without_this_platform_does_not_hide_an_older_one_with_it() {
        let with_linux = multi_platform_release(300);
        let (windows_only, _) = DesktopUpdateManifest::sign_for_binary(
            &SEED,
            "0.5.310.abcdef1",
            310,
            format!("{BASE}xcr-desktop-windows-x86_64.exe"),
            "windows only",
            &package("windows", 9),
        );
        let texts = || {
            [
                Ok(windows_only.to_manifest_text()),
                Ok(with_linux.manifest.to_manifest_text()),
            ]
        };
        let auth = &with_linux.authority;
        let linux = select_best_newer_manifest(texts(), 200, auth, "linux", "x86_64").unwrap();
        assert_eq!(linux.map(|m| m.build_number), Some(300));
        let win = select_best_newer_manifest(texts(), 200, auth, "windows", "x86_64").unwrap();
        assert_eq!(win.map(|m| m.build_number), Some(310));
    }

    #[test]
    fn wrong_signature_wrong_hash_and_wrong_platform_are_each_refused() {
        let r = multi_platform_release(300);
        let auth = &r.authority;
        let m = &r.manifest;

        // Wrong signature: a different release authority, and a tampered platform line.
        let (_, other_authority) =
            DesktopUpdateManifest::sign_for_binary(&[0x45; 32], "0.0.1.x", 1, BASE, "", b"x");
        assert_eq!(
            check_update_bytes(m, "linux", "x86_64", &other_authority, 299, &r.linux),
            Err(UpdateRefusal::BadSignature)
        );
        let mut tampered = m.clone();
        tampered.linux_x86_64 = Some((
            format!("{BASE}evil"),
            xcr_crypto::sha256(&package("linux", 7)),
        ));
        assert_eq!(
            check_update_bytes(
                &tampered,
                "linux",
                "x86_64",
                auth,
                299,
                &package("linux", 7)
            ),
            Err(UpdateRefusal::BadSignature)
        );
        let err = select_best_newer_manifest(
            [Ok(tampered.to_manifest_text())],
            299,
            auth,
            "linux",
            "x86_64",
        )
        .unwrap_err();
        assert!(err.contains("isn't signed by Credits"), "{err}");

        // Wrong hash: right kind of file, different bytes.
        assert_eq!(
            check_update_bytes(m, "linux", "x86_64", auth, 299, &package("linux", 8)),
            Err(UpdateRefusal::HashMismatch)
        );
        // Another platform's build, though signed in the same manifest.
        assert_eq!(
            check_update_bytes(m, "macos", "x86_64", auth, 299, &r.mac_arm),
            Err(UpdateRefusal::HashMismatch)
        );
        assert_eq!(
            check_update_bytes(m, "linux", "x86_64", auth, 299, &r.windows),
            Err(UpdateRefusal::WrongPackage)
        );
        assert_eq!(
            check_update_bytes(m, "macos", "aarch64", auth, 299, &r.linux),
            Err(UpdateRefusal::WrongPackage)
        );
        // A platform the manifest has no build for.
        assert_eq!(
            check_update_bytes(m, "linux", "aarch64", auth, 299, &r.linux),
            Err(UpdateRefusal::NoBuildForPlatform)
        );
        assert_eq!(
            check_update_bytes(m, "freebsd", "x86_64", auth, 299, &r.linux),
            Err(UpdateRefusal::NoBuildForPlatform)
        );
        // Not newer.
        assert_eq!(
            check_update_bytes(m, "linux", "x86_64", auth, 300, &r.linux),
            Err(UpdateRefusal::NotNewer)
        );
    }

    #[test]
    fn manifest_selection_checks_all_candidates_and_picks_highest_verified_build() {
        let url = "https://github.com/stkeights/credits/releases/latest/download/xcr-desktop.exe";
        let exe = b"MZ\x90\x00-desktop-payload";

        let sign = |version: &str, build: u64, notes: &str| {
            DesktopUpdateManifest::sign_for_binary_with_protocol(
                &SEED,
                version,
                build,
                url,
                notes,
                exe,
                ReleaseProtocol::default(),
            )
        };
        let select = |texts: Vec<Result<String, String>>, authority: &ReleaseAuthority| {
            select_best_newer_manifest(texts, 118, authority, "windows", "x86_64")
        };
        let (m_old, authority) = sign("0.4.115.aaaaaaa", 115, "older branch copy");
        let (m_mid, _) = sign("0.4.120.bbbbbbb", 120, "newer release");
        let (m_newest, _) = sign("0.4.125.ccccccc", 125, "newest release");

        // Regression test: URL #1 serves build 115 (<= current 118), URL #2 serves build 125.
        // Must NOT stop early at URL #1 with Ok(None)!
        let chosen = select(
            vec![
                Ok(m_old.to_manifest_text()),
                Err("timeout".into()),
                Ok(m_newest.to_manifest_text()),
                Ok(m_mid.to_manifest_text()),
            ],
            &authority,
        )
        .unwrap()
        .expect("should find build 125 on later candidate URL");
        assert_eq!(chosen.build_number, 125);

        // When all valid manifests are <= current_build, returns Ok(None):
        let up_to_date = select(
            vec![Err("404".into()), Ok(m_old.to_manifest_text())],
            &authority,
        )
        .unwrap();
        assert_eq!(up_to_date, None);

        // A manifest signed by the classical key alone is rejected: here a newer build whose
        // quantum-safe lines were stripped, as someone who had broken the classical key would
        // serve it.
        let (m_130, _) = sign("0.4.130.ddddddd", 130, "v2");
        let classical_only: String = m_130
            .to_manifest_text()
            .lines()
            .filter(|l| !l.starts_with("hybrid_commitment_v3=") && !l.starts_with("hybrid_sig_v3="))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(DesktopUpdateManifest::from_manifest_text(&classical_only).is_some());
        let err = select(vec![Ok(classical_only.clone())], &authority).unwrap_err();
        assert!(err.contains("isn't signed by Credits"), "{err}");
        // So is one signed by the right classical key and someone else's quantum-safe key.
        let mut m_foreign = DesktopUpdateManifest::from_manifest_text(&classical_only).unwrap();
        m_foreign.attach_v3_hybrid(&[0x45; 32]);
        let err = select(vec![Ok(m_foreign.to_manifest_text())], &authority).unwrap_err();
        assert!(err.contains("isn't signed by Credits"), "{err}");
        // A mirror serving a rejected manifest does NOT block a valid newer mirror:
        let chosen_after_bad = select(
            vec![Ok(classical_only), Ok(m_newest.to_manifest_text())],
            &authority,
        )
        .unwrap()
        .expect("valid mirror must succeed even if an earlier mirror was rejected");
        assert_eq!(chosen_after_bad.build_number, 125);
    }

    #[test]
    fn staged_file_and_package_match_the_platform() {
        assert_eq!(
            UpdatePackage::for_os("macos"),
            Some(UpdatePackage::MacAppZip)
        );
        assert_eq!(
            UpdatePackage::for_os("linux"),
            Some(UpdatePackage::Executable)
        );
        assert_eq!(UpdatePackage::for_os("freebsd"), None);
        assert_eq!(
            UpdatePackage::MacAppZip.staged_file_name("macos"),
            "staged-xcr-desktop.app.zip"
        );
        assert_eq!(
            UpdatePackage::Executable.staged_file_name("windows"),
            "staged-xcr-desktop.exe"
        );
        assert_eq!(
            staged_update_path(Path::new("/x")).is_some(),
            UpdatePackage::for_os(env::consts::OS).is_some()
        );
        if let Some(p) = staged_update_path(Path::new("/x")) {
            assert_eq!(p.parent(), Some(Path::new("/x/updates")));
        }
        assert!(windows_system32_binary(None, "curl.exe").is_err());
        assert!(
            windows_system32_binary(Some(std::ffi::OsStr::new("relative\\win")), "curl.exe")
                .is_err()
        );
        let win_curl =
            windows_system32_binary(Some(std::ffi::OsStr::new(r"C:\Windows")), "curl.exe").unwrap();
        assert!(win_curl.to_string_lossy().ends_with("curl.exe"));
        // A short download is an error page, not a release.
        assert!(!UpdatePackage::Executable.looks_like("linux", b"\x7fELF tiny"));
    }

    #[test]
    fn startup_cleanup_removes_stale_staging_files_and_keeps_verified_stage() {
        let app_dir = env::temp_dir().join(format!("xcr-desktop-cleanup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&app_dir);
        let stage_dir = staged_update_dir(&app_dir);
        fs::create_dir_all(&stage_dir).unwrap();

        let keep_stage = stage_dir.join("staged-xcr-desktop.exe");
        let keep_note = stage_dir.join("notes.txt");
        let stale_manifest = stage_dir.join(".update_check.9999.manifest.tmp");
        let stale_part = stage_dir.join("staged-xcr-desktop.exe.9999.part");
        let stale_verified = stage_dir.join("verified-9999.exe");
        let stale_old = stage_dir.join("xcr-desktop.exe.9999.old");

        for p in [
            &keep_stage,
            &keep_note,
            &stale_manifest,
            &stale_part,
            &stale_verified,
            &stale_old,
        ] {
            fs::write(p, b"test").unwrap();
        }

        cleanup_leftovers_on_startup(&app_dir);

        assert!(keep_stage.exists(), "verified staged update must be kept");
        assert!(keep_note.exists(), "unrelated files must be kept");
        assert!(
            !stale_manifest.exists(),
            "stale manifest temp must be removed"
        );
        assert!(
            !stale_part.exists(),
            "stale partial download must be removed"
        );
        assert!(
            !stale_verified.exists(),
            "stale verified-<pid>.exe must be removed"
        );
        assert!(!stale_old.exists(), "stale .old binary must be removed");

        let _ = fs::remove_dir_all(&app_dir);
    }

    #[test]
    fn target_guard_matches_compile_target() {
        assert_eq!(
            is_supported_self_update_target(),
            cfg!(any(
                all(target_os = "windows", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64"),
                all(target_os = "macos", target_arch = "x86_64"),
                all(target_os = "linux", target_arch = "x86_64"),
            ))
        );
    }
}
