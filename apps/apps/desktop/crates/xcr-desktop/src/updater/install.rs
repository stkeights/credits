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

//! Putting a verified update in place of the running app, one way per platform.
//!
//! - **Windows:** the running `.exe` is renamed to `<exe>.<pid>.old` and the new one written in
//!   its place (or, when antivirus holds the file, a hidden helper swaps it after the app exits).
//! - **Linux:** the new executable is written beside the old one as a hidden temporary file,
//!   flushed, and renamed over it, so the path always holds one complete executable.
//! - **macOS:** the release is a zipped, code-signed `Credits.app`. It is unpacked beside the
//!   running bundle with `ditto`, checked (`codesign --verify --deep --strict`), and the two
//!   bundle directories are swapped by rename. Nothing inside a bundle is ever rewritten, so its
//!   `Contents/_CodeSignature` seal stays valid (XCR-26).
//!
//! Every path ends with a relaunch of the new app and an exit, or with an error and the old app
//! left exactly where it was. Leftovers (`*.old`, unfinished temporaries, the previous bundle) are
//! removed on the next start.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Replaces the app with the verified update in `bytes` (staged at `staged_path`) and relaunches.
/// Returns only on failure.
#[allow(unused_variables)]
pub fn install_and_relaunch(
    app_dir: &Path,
    staged_path: &Path,
    bytes: &[u8],
    current_exe: &Path,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows::install_and_relaunch(app_dir, staged_path, bytes, current_exe)
    }
    #[cfg(target_os = "linux")]
    {
        let target = fs::canonicalize(current_exe).unwrap_or_else(|_| current_exe.to_path_buf());
        replace_executable_atomically(&target, bytes).map_err(|e| {
            format!(
                "couldn't replace {}: {e}. Install the new updated version with its installer.",
                target.display()
            )
        })?;
        let _ = fs::remove_file(staged_path);
        let _ = std::process::Command::new(&target).spawn();
        std::process::exit(0);
    }
    #[cfg(target_os = "macos")]
    {
        let exe = fs::canonicalize(current_exe).unwrap_or_else(|_| current_exe.to_path_buf());
        let Some(bundle) = enclosing_app_bundle(&exe) else {
            return Err(String::from(
                "Credits isn't running from Credits.app, so it can't update itself. Install the new updated version with its installer.",
            ));
        };
        let exe_name = exe.file_name().unwrap_or_default();
        macos::install_bundle(bytes, &bundle, exe_name)?;
        let _ = fs::remove_file(staged_path);
        let opened = std::process::Command::new("/usr/bin/open")
            .arg("-n")
            .arg(&bundle)
            .spawn()
            .is_ok();
        if !opened {
            let _ =
                std::process::Command::new(bundle.join("Contents/MacOS").join(exe_name)).spawn();
        }
        std::process::exit(0);
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Err(String::from(
            "in-place self-update is not supported on this OS",
        ))
    }
}

/// Writes `bytes` to a hidden temporary file beside `target`, flushes it, makes it executable
/// and renames it over `target`. A rename within one directory is atomic, so `target` is always
/// either the old executable or the new one, never a partial file. The running process keeps its
/// own copy, so replacing it while it runs is safe.
#[cfg(unix)]
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn replace_executable_atomically(target: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let (dir, name) = split_parent(target)?;
    let tmp = dir.join(format!(
        ".{}.update-{}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp, target)?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// The `.app` bundle whose `Contents/MacOS` holds `exe`, if it runs from one.
pub fn enclosing_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    (macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && app.extension()? == "app")
        .then(|| app.to_path_buf())
}

/// The one `.app` directory an update archive unpacked into `staging`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn find_unpacked_app(staging: &Path) -> Result<PathBuf, String> {
    let mut apps = fs::read_dir(staging)
        .map_err(|e| format!("couldn't read the unpacked update: {e}"))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "app") && p.is_dir());
    match (apps.next(), apps.next()) {
        (Some(app), None) => Ok(app),
        _ => Err(String::from(
            "the update archive must hold exactly one .app bundle",
        )),
    }
}

/// Checks an unpacked bundle before it may replace the running one: it has an `Info.plist`, its
/// executable has the running app's name and is a Mach-O file, and `verify_seal` (on a Mac,
/// `codesign --verify --deep --strict`) accepts its code signature.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn check_unpacked_bundle(
    app: &Path,
    exe_name: &OsStr,
    verify_seal: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let contents = app.join("Contents");
    if !contents.join("Info.plist").is_file() {
        return Err(String::from(
            "the update's bundle has no Contents/Info.plist",
        ));
    }
    let exe = contents.join("MacOS").join(exe_name);
    let mut head = [0u8; 4];
    let is_mach_o = fs::File::open(&exe)
        .and_then(|mut f| io::Read::read_exact(&mut f, &mut head))
        .is_ok()
        && matches!(
            head,
            [0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xca, 0xfe, 0xba, 0xbe]
        );
    if !is_mach_o {
        return Err(format!(
            "the update's bundle has no Mach-O executable Contents/MacOS/{}",
            exe_name.to_string_lossy()
        ));
    }
    verify_seal(app)
}

/// Puts the bundle at `new` where `current` is: `current` is renamed to a hidden
/// `.<name>.<pid>.old` beside it, then `new` is renamed to `current`. If the second rename fails
/// the first is undone, so the running app's bundle is back in place. Both are renames of whole
/// directories on one volume, so neither bundle's contents (its `_CodeSignature` seal included)
/// is touched. Returns where the previous bundle went.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn swap_app_bundles(current: &Path, new: &Path, pid: u32) -> io::Result<PathBuf> {
    let (dir, name) = split_parent(current)?;
    let old = dir.join(format!(".{}.{pid}.old", name.to_string_lossy()));
    if fs::symlink_metadata(&old).is_ok() {
        fs::remove_dir_all(&old)?;
    }
    fs::rename(current, &old)?;
    if let Err(e) = fs::rename(new, current) {
        let _ = fs::rename(&old, current);
        return Err(e);
    }
    Ok(old)
}

/// Removes `xcr-desktop*.old` / `credit-desktop*.old` / `xcr-cli*.old` files, `verified-<pid>.exe`
/// files, and unfinished `xcr-cli.exe.<pid>.tmp` files (Windows), and unfinished
/// `.<exe>.update-*.tmp` / `.xcr-cli.update-*.tmp` / `.xcr-cli.exe.update-*.tmp` files in `dir`,
/// never `current_exe` itself.
pub fn cleanup_executable_leftovers(dir: &Path, current_exe: &Path) {
    let exe_name = current_exe
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let old_exe = (name.starts_with("xcr-desktop")
            || name.starts_with("credit-desktop")
            || name.starts_with("xcr-cli"))
            && name.ends_with(".old");
        let unfinished_unix = |exe: &str| {
            !exe.is_empty()
                && name
                    .strip_prefix('.')
                    .and_then(|n| n.strip_prefix(exe))
                    .is_some_and(|n| n.starts_with(".update-") && n.ends_with(".tmp"))
        };
        let unfinished_cli_exe = name
            .strip_prefix("xcr-cli.exe.")
            .and_then(|n| n.strip_suffix(".tmp"))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()));
        let stale_verified = name
            .strip_prefix("verified-")
            .and_then(|n| n.strip_suffix(".exe"))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()));
        let unfinished = unfinished_unix(exe_name.as_str())
            || unfinished_unix("xcr-cli")
            || unfinished_unix("xcr-cli.exe")
            || unfinished_cli_exe
            || stale_verified;
        if (old_exe || unfinished)
            && p != current_exe
            && entry.file_type().is_ok_and(|t| t.is_file())
        {
            let _ = fs::remove_file(p);
        }
    }
}

/// Removes, beside `bundle`, the previous bundle (`.<name>.<pid>.old`) and any unpacked update
/// that was never swapped in (`.<name>.update-<pid>`).
pub fn cleanup_bundle_leftovers(bundle: &Path) {
    let Ok((dir, name)) = split_parent(bundle) else {
        return;
    };
    let prefix = format!(".{}.", name.to_string_lossy());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(file) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(rest) = file.strip_prefix(&prefix) else {
            continue;
        };
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let leftover = rest.strip_suffix(".old").is_some_and(digits)
            || rest.strip_prefix("update-").is_some_and(digits);
        if leftover {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn split_parent(path: &Path) -> io::Result<(&Path, &OsStr)> {
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) => Ok((dir, name)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has no parent directory", path.display()),
        )),
    }
}

/// Designated macOS code-signing requirement pinned by the self-updater: bundle identifier
/// `io.github.xcr-org.credits-desktop` anchored under Apple's root CA (`anchor apple generic`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const MACOS_DESIGNATED_REQUIREMENT: &str =
    "=identifier \"io.github.xcr-org.credits-desktop\" and anchor apple generic";

/// Resolves `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` without falling back
/// to CWD or `PATH`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn windows_powershell_binary(system_root: Option<&OsStr>) -> io::Result<PathBuf> {
    let sys32 = crate::updater::windows_system32_binary(system_root, "WindowsPowerShell")?;
    Ok(sys32.join("v1.0").join("powershell.exe"))
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::process::Command;

    /// Unpacks the verified archive bytes beside `bundle`, checks the bundle in it, and swaps it in.
    pub(super) fn install_bundle(
        verified_zip_bytes: &[u8],
        bundle: &Path,
        exe_name: &OsStr,
    ) -> Result<(), String> {
        let (dir, name) = split_parent(bundle).map_err(|e| e.to_string())?;
        let pid = std::process::id();
        let staging = dir.join(format!(".{}.update-{pid}", name.to_string_lossy()));
        let _ = fs::remove_dir_all(&staging);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&staging)
            .map_err(|e| {
                format!(
                    "couldn't write beside {}: {e}. Install the new updated version with its installer.",
                    bundle.display()
                )
            })?;
        let result = (|| {
            let zip = staging.join("verified-update.app.zip");
            xcr_secrets::write_owner_only_file(&zip, verified_zip_bytes)
                .map_err(|e| format!("couldn't stage verified archive: {e}"))?;
            // `ditto` keeps the bundle's extended attributes and signature exactly as signed.
            let status = Command::new("/usr/bin/ditto")
                .args(["-x", "-k"])
                .arg(&zip)
                .arg(&staging)
                .status()
                .map_err(|e| format!("couldn't unpack the update: {e}"))?;
            let _ = fs::remove_file(&zip);
            if !status.success() {
                return Err(format!("unpacking the update failed ({status})"));
            }
            let new_app = find_unpacked_app(&staging)?;
            check_unpacked_bundle(&new_app, exe_name, codesign_verify)?;
            swap_app_bundles(bundle, &new_app, pid)
                .map_err(|e| format!("couldn't swap in the new Credits.app: {e}"))?;
            Ok(())
        })();
        let _ = fs::remove_dir_all(&staging);
        result
    }

    /// `codesign --verify --deep --strict -R ...`, failing closed if `/usr/bin/codesign` is absent.
    fn codesign_verify(app: &Path) -> Result<(), String> {
        let codesign = Path::new("/usr/bin/codesign");
        if !codesign.is_file() {
            return Err(String::from(
                "couldn't verify the update because /usr/bin/codesign is missing",
            ));
        }
        let out = Command::new(codesign)
            .args([
                "--verify",
                "--deep",
                "--strict",
                "-R",
                MACOS_DESIGNATED_REQUIREMENT,
            ])
            .arg(app)
            .output()
            .map_err(|e| format!("couldn't run codesign: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "the update's code signature doesn't verify: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::*;
    use std::process::Command;

    /// Normalizes `current_exe` back to its canonical `.exe` path even if the running binary was
    /// renamed to `*.old` while open.
    fn canonical_target_exe(current_exe: &Path) -> PathBuf {
        if let (Some(dir), Some(name)) = (
            current_exe.parent(),
            current_exe.file_name().and_then(|n| n.to_str()),
        ) && name.ends_with(".old")
        {
            if name.starts_with("xcr-desktop.exe") {
                return dir.join("xcr-desktop.exe");
            }
            if name.starts_with("credit-desktop.exe") {
                return dir.join("credit-desktop.exe");
            }
        }
        current_exe.to_path_buf()
    }

    /// Swaps `<target_exe>` -> `<target_exe>.<pid>.old` and writes the new binary (or spawns a
    /// post-exit swapper if the file is locked), then relaunches.
    pub(super) fn install_and_relaunch(
        app_dir: &Path,
        staged_path: &Path,
        bytes: &[u8],
        current_exe: &Path,
    ) -> Result<(), String> {
        let target_exe = canonical_target_exe(current_exe);
        let pid = std::process::id();
        let mut old_os = target_exe.clone().into_os_string();
        old_os.push(format!(".{pid}.old"));
        let old_exe = PathBuf::from(old_os);
        let _ = fs::remove_file(&old_exe);

        // Fast path: NTFS rename `<target_exe>` -> `<target_exe>.<pid>.old`, then write.
        let direct_ok = if target_exe.exists() {
            if fs::rename(&target_exe, &old_exe).is_ok() {
                if fs::write(&target_exe, bytes).is_ok() {
                    true
                } else {
                    let _ = fs::rename(&old_exe, &target_exe);
                    false
                }
            } else {
                false
            }
        } else {
            fs::write(&target_exe, bytes).is_ok()
        };

        if direct_ok {
            let _ = fs::remove_file(staged_path);
            let _ = Command::new(&target_exe).spawn();
            std::process::exit(0);
        }

        // Fallback: if antivirus or a previously renamed `.old` handle blocked the in-place
        // rename (`os error 5`), write the in-memory verified `bytes` to an owner-only staging
        // file and pass an inline SHA-256-verifying command directly to System32 PowerShell
        // (never writing a `.ps1` file on disk and re-checking SHA-256 right before moving).
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let post_exit_dir = app_dir.join("updates");
        xcr_secrets::ensure_owner_only_dir(app_dir)
            .map_err(|e| format!("couldn't secure app folder: {e}"))?;
        xcr_secrets::ensure_owner_only_dir(&post_exit_dir)
            .map_err(|e| format!("couldn't secure update staging folder: {e}"))?;
        let verified_stage = post_exit_dir.join(format!("verified-{pid}.exe"));
        let _ = fs::remove_file(&verified_stage);
        xcr_secrets::write_owner_only_file(&verified_stage, bytes)
            .map_err(|e| format!("couldn't write verified update image: {e}"))?;

        let expected_sha256 = xcr_sdk::hex_encode(&xcr_crypto::sha256(bytes));
        let ps_exe = windows_powershell_binary(std::env::var_os("SystemRoot").as_deref())
            .map_err(|e| format!("couldn't locate System32 PowerShell: {e}"))?;
        let mut cmd = build_post_exit_swap_command(
            &ps_exe,
            pid,
            &verified_stage,
            staged_path,
            &target_exe,
            &old_exe,
            &expected_sha256,
        );
        cmd.creation_flags(CREATE_NO_WINDOW);

        cmd.spawn()
            .map_err(|e| format!("failed to launch post-exit updater: {e}"))?;
        std::process::exit(0);
    }

    /// Static PowerShell post-exit swapper. Every path, hash, and PID is passed strictly via
    /// process environment variables (`$env:XCR_*`) so no character — including ASCII or Unicode
    /// curly quotes (`'`, `‘`, `’`) — is ever interpolated into script code.
    const WINDOWS_POST_EXIT_SWAP_SCRIPT: &str = "\
        $ErrorActionPreference = 'Stop'; \
        Wait-Process -Id ([int]$env:XCR_PARENT_PID) -Timeout 12 -ErrorAction SilentlyContinue; \
        Start-Sleep -Milliseconds 350; \
        $h = (Get-FileHash -LiteralPath $env:XCR_VERIFIED_STAGE -Algorithm SHA256).Hash.ToLowerInvariant(); \
        if ($h -ne $env:XCR_EXPECTED_SHA256) { Remove-Item -Force -LiteralPath $env:XCR_VERIFIED_STAGE -ErrorAction SilentlyContinue; exit 1 }; \
        if (Test-Path -LiteralPath $env:XCR_TARGET_EXE) { \
            Move-Item -Force -LiteralPath $env:XCR_TARGET_EXE -Destination $env:XCR_OLD_EXE -ErrorAction SilentlyContinue \
        }; \
        Move-Item -Force -LiteralPath $env:XCR_VERIFIED_STAGE -Destination $env:XCR_TARGET_EXE; \
        Remove-Item -Force -LiteralPath $env:XCR_STAGED_PATH -ErrorAction SilentlyContinue; \
        $h2 = (Get-FileHash -LiteralPath $env:XCR_TARGET_EXE -Algorithm SHA256).Hash.ToLowerInvariant(); \
        if ($h2 -ne $env:XCR_EXPECTED_SHA256) { exit 1 }; \
        Start-Process -FilePath $env:XCR_TARGET_EXE";

    pub(super) fn build_post_exit_swap_command(
        ps_exe: &Path,
        pid: u32,
        verified_stage: &Path,
        staged_path: &Path,
        target_exe: &Path,
        old_exe: &Path,
        expected_sha256: &str,
    ) -> Command {
        let mut cmd = Command::new(ps_exe);
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            WINDOWS_POST_EXIT_SWAP_SCRIPT,
        ])
        .env("XCR_PARENT_PID", pid.to_string())
        .env("XCR_VERIFIED_STAGE", verified_stage)
        .env("XCR_STAGED_PATH", staged_path)
        .env("XCR_TARGET_EXE", target_exe)
        .env("XCR_OLD_EXE", old_exe)
        .env("XCR_EXPECTED_SHA256", expected_sha256);
        cmd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xcr-desktop-install-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A minimal signed-looking bundle: Info.plist, a Mach-O executable and a code seal.
    fn make_bundle(app: &Path, version: &str) {
        let contents = app.join("Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::create_dir_all(contents.join("_CodeSignature")).unwrap();
        fs::write(
            contents.join("Info.plist"),
            format!("<plist>{version}</plist>"),
        )
        .unwrap();
        let mut exe = vec![0xcf, 0xfa, 0xed, 0xfe];
        exe.extend_from_slice(version.as_bytes());
        fs::write(contents.join("MacOS/xcr-desktop"), exe).unwrap();
        fs::write(
            contents.join("_CodeSignature/CodeResources"),
            format!("seal of {version}"),
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn linux_replace_swaps_the_executable_in_one_rename_and_leaves_nothing_behind() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("linux");
        let target = dir.join("xcr-desktop");
        fs::write(&target, b"\x7fELF old build").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        let mut old_handle = fs::File::open(&target).unwrap();

        replace_executable_atomically(&target, b"\x7fELF new build").unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"\x7fELF new build");
        let mode = fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        // A process that had the old file open (as the running app does) still reads it whole.
        let mut seen = Vec::new();
        io::Read::read_to_end(&mut old_handle, &mut seen).unwrap();
        assert_eq!(seen, b"\x7fELF old build");
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("xcr-desktop")]);

        // A failed replacement leaves the old executable and no temporary.
        let missing_dir = dir.join("gone").join("xcr-desktop");
        assert!(replace_executable_atomically(&missing_dir, b"x").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"\x7fELF new build");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn executable_leftover_cleanup_removes_old_and_temp_files_across_platforms() {
        let dir = temp_dir("leftovers");
        let target = dir.join("xcr-desktop");
        let cli = dir.join("xcr-cli");
        let keep = dir.join("notes.txt");
        fs::write(&target, b"app").unwrap();
        fs::write(&cli, b"tool").unwrap();
        fs::write(&keep, b"keep").unwrap();

        let leftovers = [
            ".xcr-desktop.update-4242.tmp",
            "xcr-desktop.exe.17.old",
            "credit-desktop.exe.18.old",
            ".xcr-cli.update-4242.tmp",
            ".xcr-cli.exe.update-4242.tmp",
            "xcr-cli.exe.17.old",
            "xcr-cli.exe.17.tmp",
            "verified-9876.exe",
        ];
        for name in leftovers {
            fs::write(dir.join(name), b"partial").unwrap();
        }

        cleanup_executable_leftovers(&dir, &target);

        assert!(target.exists(), "running app must be kept");
        assert!(cli.exists(), "the CLI tool itself must be kept");
        assert!(keep.exists(), "unrelated files must be kept");
        for name in leftovers {
            assert!(!dir.join(name).exists(), "{name} was left behind");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_bundle_swap_keeps_each_bundle_and_its_code_seal_whole() {
        let dir = temp_dir("macos");
        let current = dir.join("Credits.app");
        make_bundle(&current, "build 300");
        let staging = dir.join(".Credits.app.update-77");
        make_bundle(&staging.join("Credits.app"), "build 301");

        let exe = current.join("Contents/MacOS/xcr-desktop");
        assert_eq!(
            enclosing_app_bundle(&exe).as_deref(),
            Some(current.as_path())
        );
        assert_eq!(enclosing_app_bundle(&dir.join("xcr-desktop")), None);

        let new_app = find_unpacked_app(&staging).unwrap();
        check_unpacked_bundle(&new_app, OsStr::new("xcr-desktop"), |_| Ok(())).unwrap();
        let old = swap_app_bundles(&current, &new_app, 77).unwrap();

        assert_eq!(old, dir.join(".Credits.app.77.old"));
        assert_eq!(
            fs::read_to_string(current.join("Contents/_CodeSignature/CodeResources")).unwrap(),
            "seal of build 301"
        );
        assert!(fs::read(&exe).unwrap().ends_with(b"build 301"));
        assert_eq!(
            fs::read_to_string(old.join("Contents/_CodeSignature/CodeResources")).unwrap(),
            "seal of build 300"
        );
        assert!(!new_app.exists());

        // The previous bundle and the empty staging folder go on the next start; the app stays.
        cleanup_bundle_leftovers(&current);
        assert!(!old.exists() && !staging.exists());
        assert!(
            current
                .join("Contents/_CodeSignature/CodeResources")
                .exists()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_bundle_swap_puts_the_running_bundle_back() {
        let dir = temp_dir("macos-rollback");
        let current = dir.join("Credits.app");
        make_bundle(&current, "build 300");
        let missing = dir.join(".Credits.app.update-5").join("Credits.app");
        assert!(swap_app_bundles(&current, &missing, 5).is_err());
        assert_eq!(
            fs::read_to_string(current.join("Contents/_CodeSignature/CodeResources")).unwrap(),
            "seal of build 300"
        );
        assert!(!dir.join(".Credits.app.5.old").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unpacked_bundle_that_fails_any_check_is_refused() {
        let dir = temp_dir("macos-check");
        let exe_name = OsStr::new("xcr-desktop");

        let good = dir.join("good/Credits.app");
        make_bundle(&good, "ok");
        // The code-signature check has the last word.
        let err = check_unpacked_bundle(&good, exe_name, |_| Err("seal broken".into()));
        assert_eq!(err, Err(String::from("seal broken")));
        // An executable with another name, or that isn't Mach-O.
        assert!(check_unpacked_bundle(&good, OsStr::new("other"), |_| Ok(())).is_err());
        fs::write(good.join("Contents/MacOS/xcr-desktop"), b"#!/bin/sh\n").unwrap();
        assert!(check_unpacked_bundle(&good, exe_name, |_| Ok(())).is_err());
        // No Info.plist.
        let bare = dir.join("bare/Credits.app");
        make_bundle(&bare, "ok");
        fs::remove_file(bare.join("Contents/Info.plist")).unwrap();
        assert!(check_unpacked_bundle(&bare, exe_name, |_| Ok(())).is_err());
        // An archive with two bundles, or none.
        let two = dir.join("two");
        make_bundle(&two.join("A.app"), "a");
        make_bundle(&two.join("B.app"), "b");
        assert!(find_unpacked_app(&two).is_err());
        fs::create_dir_all(dir.join("none")).unwrap();
        assert!(find_unpacked_app(&dir.join("none")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_powershell_and_macos_requirement_are_strictly_pinned() {
        assert!(MACOS_DESIGNATED_REQUIREMENT.contains("io.github.xcr-org.credits-desktop"));
        assert!(MACOS_DESIGNATED_REQUIREMENT.contains("anchor apple generic"));
        assert!(windows_powershell_binary(None).is_err());
        assert!(windows_powershell_binary(Some(OsStr::new("relative"))).is_err());
        let ps = windows_powershell_binary(Some(OsStr::new(r"C:\Windows"))).unwrap();
        assert!(
            ps.to_string_lossy()
                .ends_with(r"System32\WindowsPowerShell\v1.0\powershell.exe")
                || ps
                    .to_string_lossy()
                    .ends_with("System32/WindowsPowerShell/v1.0/powershell.exe"),
            "{}",
            ps.display()
        );
    }

    #[test]
    fn windows_post_exit_swap_passes_unicode_quote_paths_only_via_env_and_cleans_verified_stage() {
        let dir = temp_dir("win-h1");
        let stale_verified = dir.join("verified-12345.exe");
        let keep_other = dir.join("verified-notes.txt");
        fs::write(&stale_verified, b"stale").unwrap();
        fs::write(&keep_other, b"keep").unwrap();
        cleanup_executable_leftovers(&dir, &dir.join("xcr-desktop.exe"));
        assert!(
            !stale_verified.exists(),
            "stale verified-<pid>.exe must be removed"
        );
        assert!(keep_other.exists(), "unrelated files must stay");
        let _ = fs::remove_dir_all(&dir);

        #[cfg(target_os = "windows")]
        {
            let evil_path = PathBuf::from("C:\\Users\\O\u{2019}Connor; calc.exe\\xcr-desktop.exe");
            let cmd = windows::build_post_exit_swap_command(
                Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
                42,
                &evil_path,
                &evil_path,
                &evil_path,
                &evil_path,
                "abcd",
            );
            let args: Vec<String> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let joined = args.join(" ");
            assert!(
                !joined.contains("calc.exe") && !joined.contains('\u{2019}'),
                "paths must never be interpolated into PowerShell -Command: {joined}"
            );
            assert!(joined.contains("$env:XCR_TARGET_EXE"));
            assert!(joined.contains("$env:XCR_VERIFIED_STAGE"));
            let envs: Vec<(String, Option<String>)> = cmd
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.map(|vv| vv.to_string_lossy().into_owned()),
                    )
                })
                .collect();
            assert!(
                envs.iter().any(|(k, v)| k == "XCR_TARGET_EXE"
                    && v.as_deref() == Some(evil_path.to_str().unwrap()))
            );
        }
    }
}
