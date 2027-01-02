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

//! Replacing the running binary, and going back to the previous one if the new one does not
//! start.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Pre-swap 5-gate authorization (`MaySwapBinary` minted solely by
//!   `xcr_wire_protocol::update_machine::authorize_binary_swap`) and boot crash-loop rollback
//!   thresholds (`TrialConductGate`) live in `xcr-protocol` and are enforced here; this module
//!   retains only atomic OS file replacement, symlink refusal, and `exec`/spawn replacement.

use super::*;

/// Outcome of checking for and recovering an interrupted binary swap on startup (`[HIGH-4]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SwapRecoveryOutcome {
    /// No interrupted swap sentinel was active.
    NoInterruptedSwap,
    /// A swap crashed before replacing `cur_exe`; leftover `.new` and swap sentinel were cleaned.
    CleanedUnstartedSwap,
    /// `cur_exe` was missing (`ENOENT`) after a mid-swap crash and was restored from verified `<exe>.prev`.
    RestoredPreviousAfterCrash,
    /// `cur_exe` was missing (`ENOENT`) with no `.prev` and was completed from verified `<exe>.new`
    /// while keeping the boot watchdog armed.
    CompletedStagedAfterCrash,
    /// The swap had already placed the new image at `cur_exe` before crashing; watchdog transitioned
    /// from `swapping` to `armed`.
    ArmedCompletedSwap,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedBootGuard {
    target_build: u64,
    attempts: u32,
    swapping: bool,
    staged_sha256: Option<String>,
}

fn parse_boot_guard(raw: &str) -> ParsedBootGuard {
    let mut target_build = 0u64;
    let mut attempts = 0u32;
    let mut swapping = false;
    let mut staged_sha256 = None;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "target_build" => target_build = v.trim().parse().unwrap_or(0),
                // `prev_exe=` in `update_boot_guard.txt` is intentionally ignored so an attacker
                // or corrupted state file can never redirect rollback to an arbitrary path.
                "attempts" => attempts = v.trim().parse().unwrap_or(0),
                "state" => swapping = v.trim() == "swapping",
                "staged_sha256" => {
                    let h = v.trim();
                    if h.len() == 64 && xcr_release::decode_hex_32(h).is_some() {
                        staged_sha256 = Some(h.to_ascii_lowercase());
                    }
                }
                _ => {}
            }
        }
    }
    ParsedBootGuard {
        target_build,
        attempts,
        swapping,
        staged_sha256,
    }
}

fn format_boot_guard(
    target_build: u64,
    attempts: u32,
    swapping: bool,
    staged_sha256: Option<&str>,
) -> String {
    let state = if swapping { "swapping" } else { "armed" };
    let mut out = format!("target_build={target_build}\nattempts={attempts}\nstate={state}\n");
    if let Some(sha) = staged_sha256 {
        out.push_str(&format!("staged_sha256={sha}\n"));
    }
    out
}

/// Best-effort cleanup of stale `.aside.*` sibling files left behind when Windows replaces a
/// currently-running `.exe` or `.exe.prev` (`[HIGH-4]`). Never follows symlinks.
pub fn sweep_stale_aside_files(cur_exe: &Path) {
    let cur_exe = canonical_node_exe(cur_exe);
    let Some(parent) = cur_exe.parent() else {
        return;
    };
    let prev_exe = prev_exe_for(&cur_exe);
    let new_exe = staged_new_exe_for(&cur_exe);
    let prefixes: Vec<String> = [&cur_exe, &prev_exe, &new_exe]
        .into_iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
        .map(|base| format!(".{base}.aside."))
        .collect();
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if !prefixes.iter().any(|pref| name_s.starts_with(pref)) {
            continue;
        }
        let path = entry.path();
        if matches!(regular_file_status(&path), Ok(Some(()))) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Checks for and recovers any binary swap interrupted by `SIGKILL` or power loss (`[HIGH-4]`).
///
/// - If `cur_exe` is missing (`ENOENT`) while an armed sentinel is present, restores verified
///   `<cur_exe>.prev` (matching `update_boot_prev.sha256`), or promotes verified `<cur_exe>.new`
///   (matching `staged_sha256`) if `.prev` is absent, eliminating permanent `203/EXEC` stranding.
/// - If `state=swapping` and `cur_exe` still holds the previous image, removes leftover `.new`
///   and clears the swap sentinel.
/// - If `state=swapping` and `cur_exe` already holds the staged image, transitions the sentinel
///   atomically to `state=armed` so crash-loop rollback remains active.
pub fn recover_interrupted_swap(
    data_dir: &Path,
    cur_exe: &Path,
) -> io::Result<SwapRecoveryOutcome> {
    let cur_exe = canonical_node_exe(cur_exe);
    let prev_exe = prev_exe_for(&cur_exe);
    let new_exe = staged_new_exe_for(&cur_exe);
    let guard_path = data_dir.join(BOOT_GUARD_FILE);

    sweep_stale_aside_files(&cur_exe);
    ensure_not_symlink(&guard_path)?;
    let raw = match fs::read_to_string(&guard_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(SwapRecoveryOutcome::NoInterruptedSwap);
        }
        Err(e) => return Err(e),
    };
    let guard = parse_boot_guard(&raw);
    let cur_exists = regular_file_status(&cur_exe)?.is_some();

    if !guard.swapping && cur_exists {
        return Ok(SwapRecoveryOutcome::NoInterruptedSwap);
    }

    if !cur_exists {
        if matches!(regular_file_status(&prev_exe)?, Some(())) {
            restore_previous_executable(data_dir, &cur_exe)?;
            let _ = remove_regular_file_if_present(&new_exe);
            let _ = fs::remove_file(&guard_path);
            eprintln!(
                "[self-update] CRASH RECOVERY: live executable missing during interrupted swap of build {}; restored verified {}",
                guard.target_build,
                prev_exe.display()
            );
            return Ok(SwapRecoveryOutcome::RestoredPreviousAfterCrash);
        }
        if matches!(regular_file_status(&new_exe)?, Some(()))
            && let Some(expected_hex) = guard.staged_sha256.as_deref()
            && let Some(expected_sha) = xcr_release::decode_hex_32(expected_hex)
        {
            verify_regular_file_sha256(&new_exe, &expected_sha)?;
            place_temp_over_executable(&cur_exe, &new_exe)?;
            let armed = format_boot_guard(
                guard.target_build,
                guard.attempts,
                false,
                Some(expected_hex),
            );
            write_regular_file_atomically(&guard_path, armed.as_bytes())?;
            eprintln!(
                "[self-update] CRASH RECOVERY: completed interrupted swap of build {} from verified {}; boot watchdog armed",
                guard.target_build,
                new_exe.display()
            );
            return Ok(SwapRecoveryOutcome::CompletedStagedAfterCrash);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "live executable {} is missing after interrupted swap and no verified .prev or .new image is available",
                cur_exe.display()
            ),
        ));
    }

    // `cur_exe` exists AND `guard.swapping == true`: determine whether the crash occurred before
    // or after the live binary rename.
    let cur_bytes = read_regular_bytes(&cur_exe)?;
    if verify_stored_prev_image_hash(data_dir, &cur_bytes).is_ok() {
        let _ = remove_regular_file_if_present(&new_exe);
        let _ = fs::remove_file(&guard_path);
        return Ok(SwapRecoveryOutcome::CleanedUnstartedSwap);
    }

    let _ = remove_regular_file_if_present(&new_exe);
    let armed = format_boot_guard(
        guard.target_build,
        guard.attempts,
        false,
        guard.staged_sha256.as_deref(),
    );
    write_regular_file_atomically(&guard_path, armed.as_bytes())?;
    Ok(SwapRecoveryOutcome::ArmedCompletedSwap)
}

/// Checks `<data_dir>/update_boot_guard.txt` at daemon startup: first recovers any mid-swap crash
/// (`[HIGH-4]`), and if a newly swapped binary crashed twice before reaching the healthy mesh loop
/// (`mark_boot_healthy`), automatically restores `<exe>.prev` and returns the canonical executable
/// path captured **before** unlinking/renaming the running inode (preventing Linux
/// `"/path (deleted)"` -> `ENOENT` on re-exec, `SC-CRIT-02`).
///
/// Returns `Ok(Some(restored_exe))` when a rollback occurred and the caller should immediately
/// re-exec `restored_exe`, or `Ok(None)` when startup should proceed normally.
pub fn check_startup_boot_watchdog_path(data_dir: &Path) -> io::Result<Option<PathBuf>> {
    let cur_exe = canonical_node_exe(&env::current_exe()?);
    rollback_unhealthy_boot_path(data_dir, &cur_exe)
}

/// Checks `<data_dir>/update_boot_guard.txt` at daemon startup: first recovers any mid-swap crash
/// (`[HIGH-4]`), and if a newly swapped binary crashed twice before reaching the healthy mesh loop
/// (`mark_boot_healthy`), automatically restores `<exe>.prev` so a faulty build self-heals
/// without human SSH. Prefer [`check_startup_boot_watchdog_path`] when re-execing on Linux so
/// `current_exe()` is captured before the running binary is replaced.
pub fn check_startup_boot_watchdog(data_dir: &Path) -> io::Result<bool> {
    check_startup_boot_watchdog_path(data_dir).map(|p| p.is_some())
}

/// The same boot watchdog as [`check_startup_boot_watchdog_path`], for an executable named by
/// `cur_exe` rather than this process. Recovers any interrupted swap (`[HIGH-4]`), and restores
/// `<cur_exe>.prev` over `cur_exe` once two failed startups have occurred (`attempts >= 2`),
/// durably quarantining `target_build` in `releases/rolled_back.txt` and `rejected.txt` before
/// clearing the guard (`SC-CRIT-02`).
pub fn rollback_unhealthy_boot_path(
    data_dir: &Path,
    cur_exe: &Path,
) -> io::Result<Option<PathBuf>> {
    let cur_exe = canonical_node_exe(cur_exe);
    match recover_interrupted_swap(data_dir, &cur_exe)? {
        SwapRecoveryOutcome::RestoredPreviousAfterCrash => return Ok(Some(cur_exe)),
        SwapRecoveryOutcome::CleanedUnstartedSwap => return Ok(None),
        SwapRecoveryOutcome::NoInterruptedSwap
        | SwapRecoveryOutcome::CompletedStagedAfterCrash
        | SwapRecoveryOutcome::ArmedCompletedSwap => {}
    }

    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    ensure_not_symlink(&guard_path)?;
    let raw = match fs::read_to_string(&guard_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let guard = parse_boot_guard(&raw);
    let prev_exe = prev_exe_for(&cur_exe);
    let boot_verdict =
        crate::trial::evaluate_boot_attempts(guard.attempts, TrialConductPolicy::default());
    if matches!(
        boot_verdict,
        TrialVerdict::Rollback(TrialRollbackReason::CrashLoop { .. })
    ) {
        match regular_file_status(&prev_exe)? {
            None => {}
            Some(()) => {
                let restored = restore_previous_executable(data_dir, &cur_exe)?;
                // Durably quarantine `target_build` BEFORE clearing `update_boot_guard.txt` so
                // the restored binary never re-installs the crashing build in an infinite loop
                // (`SC-CRIT-02`).
                crate::health::record_boot_crash_rollback(data_dir, guard.target_build)?;
                eprintln!(
                    "[self-update] WATCHDOG ROLLBACK: build {} failed startup {} times; restoring {}",
                    guard.target_build,
                    guard.attempts,
                    prev_exe.display()
                );
                let _ = fs::remove_file(&guard_path);
                return Ok(Some(restored));
            }
        }
    }
    let next_raw = format_boot_guard(
        guard.target_build,
        guard.attempts.saturating_add(1),
        false,
        guard.staged_sha256.as_deref(),
    );
    write_regular_file_atomically(&guard_path, next_raw.as_bytes())?;
    Ok(None)
}

/// The same boot watchdog as [`check_startup_boot_watchdog`], for an executable named by
/// `cur_exe` rather than this process. Recovers any interrupted swap (`[HIGH-4]`), and restores
/// `<cur_exe>.prev` over `cur_exe` once two failed startups have occurred (`attempts >= 2`).
pub fn rollback_unhealthy_boot(data_dir: &Path, cur_exe: &Path) -> io::Result<bool> {
    rollback_unhealthy_boot_path(data_dir, cur_exe).map(|p| p.is_some())
}

/// Clears `update_boot_guard.txt` once the node has replayed its WAL, bound its UDP port, and
/// entered the healthy mesh event loop, and sweeps any stale Windows `.aside.*` swap files.
pub fn mark_boot_healthy(data_dir: &Path) {
    if let Ok(cur) = env::current_exe() {
        sweep_stale_aside_files(&cur);
    }
    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    if guard_path.exists() {
        let _ = fs::remove_file(&guard_path);
        eprintln!(
            "[self-update] Build {} verified healthy in live mesh; boot watchdog disarmed.",
            xcr_primitives::BUILD_NUMBER
        );
    }
}

pub(super) fn canonical_node_exe(cur: &Path) -> PathBuf {
    if let (Some(dir), Some(name)) = (cur.parent(), cur.file_name().and_then(|n| n.to_str())) {
        if let Some(stripped) = name.strip_suffix(".prev") {
            return dir.join(stripped);
        }
        if let Some(stripped) = name.strip_suffix(".new") {
            return dir.join(stripped);
        }
    }
    cur.to_path_buf()
}

pub(super) fn prev_exe_for(cur_exe: &Path) -> PathBuf {
    if let Some(ext) = cur_exe.extension().and_then(|e| e.to_str()) {
        cur_exe.with_extension(format!("{ext}.prev"))
    } else {
        cur_exe.with_extension("prev")
    }
}

pub(super) fn staged_new_exe_for(cur_exe: &Path) -> PathBuf {
    if let Some(ext) = cur_exe.extension().and_then(|e| e.to_str()) {
        cur_exe.with_extension(format!("{ext}.new"))
    } else {
        cur_exe.with_extension("new")
    }
}

pub(super) fn ensure_not_symlink(path: &Path) -> io::Result<()> {
    regular_file_status(path).map(|_| ())
}

/// `Ok(Some)` when `path` is a regular file, `Ok(None)` when it is absent.
/// Symlinks and every other non-regular file are refused without following them.
fn regular_file_status(path: &Path) -> io::Result<Option<()>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(Some(())),
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to follow symlink at {}", path.display()),
        )),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file at {}", path.display()),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) fn read_regular_bytes(path: &Path) -> io::Result<Vec<u8>> {
    if regular_file_status(path)?.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no regular file at {}", path.display()),
        ));
    }
    fs::read(path)
}

fn remove_regular_file_if_present(path: &Path) -> io::Result<()> {
    if regular_file_status(path)?.is_some() {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = xcr_crypto::sha256(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
        out.push(char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]));
    }
    out
}

pub(super) fn store_prev_image_hash(data_dir: &Path, prev_bytes: &[u8]) -> io::Result<()> {
    let path = data_dir.join(PREV_IMAGE_HASH_FILE);
    let text = format!("{}\n", sha256_hex(prev_bytes));
    write_regular_file_atomically(&path, text.as_bytes())
}

pub(super) fn verify_stored_prev_image_hash(data_dir: &Path, prev_bytes: &[u8]) -> io::Result<()> {
    let path = data_dir.join(PREV_IMAGE_HASH_FILE);
    let Some(()) = regular_file_status(&path)? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "previous executable has no stored hash",
        ));
    };
    let stored = fs::read_to_string(&path)?;
    let stored = stored.lines().next().unwrap_or("").trim();
    let got = sha256_hex(prev_bytes);
    if stored.len() != got.len() || !xcr_crypto::ct_eq_slice(stored.as_bytes(), got.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "previous executable does not match the hash stored at swap time",
        ));
    }
    Ok(())
}

/// Verifies `path` is a regular (non-symlink) file whose full contents match `expected_sha256`
/// in constant time, closing TOCTOU gaps immediately before atomic executable replacement.
pub(super) fn verify_regular_file_sha256(
    path: &Path,
    expected_sha256: &[u8; 32],
) -> io::Result<()> {
    let bytes = read_regular_bytes(path)?;
    let actual = xcr_crypto::sha256(&bytes);
    if !xcr_crypto::ct_eq_slice(&actual, expected_sha256) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} failed SHA-256 verification immediately before atomic swap",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// 96-bit OS CSPRNG hex token for unpredictable temporary filenames (`create_new(true)`).
fn random_temp_token() -> String {
    let hex = Hash32(xcr_crypto::os_random_32()).to_hex();
    hex[..24].to_owned()
}

/// Puts `<cur_exe>.prev` back at `cur_exe` only when those bytes match the hash stored beside
/// the boot guard. The live file is left in place until that write has finished.
pub(super) fn restore_previous_executable(data_dir: &Path, cur_exe: &Path) -> io::Result<PathBuf> {
    let cur_exe = canonical_node_exe(cur_exe);
    let prev_exe = prev_exe_for(&cur_exe);
    ensure_not_symlink(&cur_exe)?;
    let prev_bytes = read_regular_bytes(&prev_exe)?;
    verify_stored_prev_image_hash(data_dir, &prev_bytes)?;
    let expected_hash = xcr_crypto::sha256(&prev_bytes);
    let tmp = create_unique_temp_sibling(&cur_exe, true, &prev_bytes)?;
    if let Err(e) = verify_regular_file_sha256(&tmp, &expected_hash) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    place_temp_over_executable(&cur_exe, &tmp)?;
    Ok(cur_exe)
}

fn create_unique_temp_sibling(dest: &Path, executable: bool, bytes: &[u8]) -> io::Result<PathBuf> {
    use std::io::Write;
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let base = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("xcr-node");
    for _ in 0..32u32 {
        let token = random_temp_token();
        let tmp = parent.join(format!(".{base}.tmp.{token}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if executable { 0o755 } else { 0o600 });
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let res = (|| -> io::Result<()> {
                    file.write_all(bytes)?;
                    #[cfg(unix)]
                    if executable {
                        use std::os::unix::fs::PermissionsExt;
                        file.set_permissions(fs::Permissions::from_mode(0o755))?;
                    }
                    #[cfg(not(unix))]
                    let _ = executable;
                    file.sync_all()
                })();
                drop(file);
                if let Err(e) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
                return Ok(tmp);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "could not allocate temporary file adjacent to {}",
            dest.display()
        ),
    ))
}

#[cfg(test)]
pub(super) fn write_executable_atomically(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    ensure_not_symlink(dest)?;
    let tmp = create_unique_temp_sibling(dest, true, bytes)?;
    place_temp_over_executable(dest, &tmp)
}

pub(super) fn write_regular_file_atomically(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    ensure_not_symlink(dest)?;
    let tmp = create_unique_temp_sibling(dest, false, bytes)?;
    place_temp_over_dest(dest, &tmp)
}

/// Creates an unpredictable executable temp file inside `dir` preserving `binary_name` at the end
/// (including `.exe` on Windows) with `create_new(true)`, `0o755`, and `sync_all`.
pub(super) fn create_unique_staging_exe(
    dir: &Path,
    binary_name: &str,
    bytes: &[u8],
) -> io::Result<PathBuf> {
    use std::io::Write;
    for _ in 0..32u32 {
        let token = random_temp_token();
        let tmp = dir.join(format!(".staging.{token}.{binary_name}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let res = (|| -> io::Result<()> {
                    file.write_all(bytes)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        file.set_permissions(fs::Permissions::from_mode(0o755))?;
                    }
                    file.sync_all()
                })();
                drop(file);
                if let Err(e) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
                return Ok(tmp);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("could not allocate staging file inside {}", dir.display()),
    ))
}

/// `tmp` already holds a complete, synced regular (non-executable) file. `dest` stays where it is
/// until that write has finished, routing replacement strictly through
/// [`xcr_durable_fs::rename_durably`].
pub(super) fn place_temp_over_dest(dest: &Path, tmp: &Path) -> io::Result<()> {
    ensure_not_symlink(tmp)?;
    ensure_not_symlink(dest)?;
    if let Err(e) = xcr_durable_fs::rename_durably(tmp, dest) {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    Ok(())
}

/// Replaces a potentially currently-running executable image (`cur_exe`, `<cur_exe>.prev`,
/// `<cur_exe>.new`) strictly through [`xcr_durable_fs::rename_running_executable_durably`]
/// (`RB2-M04`), guarded by `binary_swap.rs`'s persistent pre-swap recovery journal.
pub(super) fn place_temp_over_executable(dest: &Path, tmp: &Path) -> io::Result<()> {
    ensure_not_symlink(tmp)?;
    ensure_not_symlink(dest)?;
    if let Err(e) = xcr_durable_fs::rename_running_executable_durably(tmp, dest) {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    Ok(())
}

/// Reads the staged binary at `staged_bin` and returns its bytes only if it is what `manifest`
/// signs for this machine and newer than `current_build`: the build number must be higher (no
/// downgrade, and no re-install of the running build), the manifest must carry an artifact for
/// this OS and CPU, and the whole file must have that artifact's length, SHA-256 and chunk root.
///
/// The swap writes these checked bytes, not the file again, so a file changed on disk after it
/// was staged (or between this check and the copy) is never installed.
pub fn verified_staged_binary(
    staged_bin: &Path,
    manifest: &NodeReleaseManifest,
    current_build: u64,
) -> io::Result<Vec<u8>> {
    let refuse = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
    if manifest.build_number <= current_build {
        return Err(refuse(format!(
            "build {} is not newer than the running build {current_build}",
            manifest.build_number
        )));
    }
    let target = PlatformTarget::current()
        .ok_or_else(|| refuse("this machine has no release target".to_owned()))?;
    let art = manifest.artifacts.get(&target).ok_or_else(|| {
        refuse(format!(
            "build {} has no binary for {}",
            manifest.build_number,
            target.as_str()
        ))
    })?;
    let bytes = read_regular_bytes(staged_bin)?;
    if !art.verify_complete_binary(&bytes) {
        return Err(refuse(format!(
            "{} is not the binary build {} signs for {}",
            staged_bin.display(),
            manifest.build_number,
            target.as_str()
        )));
    }
    Ok(bytes)
}

/// Returns the active operational network run identifier for `network`, sourcing `TestnetBeta`
/// from `xcr-core`'s mutable [`xcr_release::MainnetOperationalPins::compiled`] instead of
/// hardcoding read-only `xcr-protocol`'s `network.run()` (`HI-29`).
#[inline]
#[must_use]
pub const fn operational_network_run(network: NetworkProfile) -> u32 {
    match network {
        NetworkProfile::TestnetBeta => {
            xcr_release::MainnetOperationalPins::compiled().practice_network_run()
        }
        NetworkProfile::Mainnet | NetworkProfile::LocalDevnet => network.run(),
    }
}

/// Strictly on `TestnetBeta` when `manifest.practice_network_run > current_practice_run`, backs up
/// `<data_dir>` while preserving `node_identity.bin`, `node.wallet`, an earlier `miner.wallet`,
/// `peers.txt`, and `releases/`. Never runs on Mainnet (`HI-29`).
pub fn maybe_backup_testnet_run_with_run(
    network: NetworkProfile,
    data_dir: &Path,
    manifest: &NodeReleaseManifest,
    current_practice_run: u32,
) -> io::Result<()> {
    if network != NetworkProfile::TestnetBeta
        || manifest.practice_network_run <= current_practice_run
    {
        return Ok(());
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let backup_dir = data_dir.with_file_name(format!(
        "{}-run{}-backup-{ts}",
        data_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("testnet-data"),
        current_practice_run
    ));
    eprintln!(
        "[self-update] Practice network run {} -> {}: backing up {} to {}",
        current_practice_run,
        manifest.practice_network_run,
        data_dir.display(),
        backup_dir.display()
    );
    xcr_secrets::ensure_owner_only_dir(&backup_dir)?;
    if let Ok(entries) = fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let fname = entry.file_name();
            let name_s = fname.to_string_lossy();
            if matches!(
                name_s.as_ref(),
                "node_identity.bin" | "node.wallet" | "miner.wallet"
            ) {
                if let Ok(mut secret_bytes) = read_regular_bytes(&p) {
                    let _ =
                        xcr_secrets::write_owner_only_file(&backup_dir.join(&fname), &secret_bytes);
                    xcr_secrets::wipe_vec(&mut secret_bytes);
                }
                continue;
            }
            if matches!(name_s.as_ref(), "peers.txt" | "releases") {
                if let Ok(bytes) = read_regular_bytes(&p) {
                    let _ = write_regular_file_atomically(&backup_dir.join(&fname), &bytes);
                }
                continue;
            }
            let _ = fs::rename(&p, backup_dir.join(&fname));
        }
    }
    Ok(())
}

/// Strictly on `TestnetBeta` when `practice_network_run` increments past the compiled operational
/// pin ([`operational_network_run`]), backs up `<data_dir>`. Never runs on Mainnet (`HI-29`).
pub fn maybe_backup_testnet_run(
    network: NetworkProfile,
    data_dir: &Path,
    manifest: &NodeReleaseManifest,
) -> io::Result<()> {
    maybe_backup_testnet_run_with_run(
        network,
        data_dir,
        manifest,
        operational_network_run(network),
    )
}

/// Atomically swaps the running executable using a sealed [`MaySwapBinary`] capability token
/// minted by [`authorize_binary_swap`] after all 5 `xcr-protocol` pre-swap gates pass, comparing
/// `manifest.practice_network_run` against the caller-supplied operational `current_practice_run`
/// (`HI-29`).
pub fn swap_authorized_binary_with_run(
    authorized: &MaySwapBinary,
    network: NetworkProfile,
    data_dir: &Path,
    manifest: &NodeReleaseManifest,
    current_practice_run: u32,
) -> io::Result<PathBuf> {
    if authorized.build_number() != manifest.build_number
        || authorized.reproducible_build_hash() != manifest.reproducible_build_hash()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MaySwapBinary capability token does not match release manifest",
        ));
    }
    if authorized.build_number() <= xcr_primitives::BUILD_NUMBER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "authorized build {} is not newer than running build {}",
                authorized.build_number(),
                xcr_primitives::BUILD_NUMBER
            ),
        ));
    }
    // Capture canonical `current_exe()` BEFORE any backup/rename/unlink step (AGENTS.md §5.6).
    let cur_exe = canonical_node_exe(&env::current_exe()?);
    maybe_backup_testnet_run_with_run(network, data_dir, manifest, current_practice_run)?;
    install_authorized_executable(authorized, &cur_exe, data_dir)
}

/// Atomically swaps the running executable using a sealed [`MaySwapBinary`] capability token
/// minted by [`authorize_binary_swap`] after all 5 `xcr-protocol` pre-swap gates pass, delegating
/// practice-network run comparison to [`operational_network_run`] (`HI-29`).
pub fn swap_authorized_binary(
    authorized: &MaySwapBinary,
    network: NetworkProfile,
    data_dir: &Path,
    manifest: &NodeReleaseManifest,
) -> io::Result<PathBuf> {
    swap_authorized_binary_with_run(
        authorized,
        network,
        data_dir,
        manifest,
        operational_network_run(network),
    )
}

/// Atomically installs the verified bytes carried by a sealed [`MaySwapBinary`] capability token
/// over `cur_exe` (backing up `<cur_exe>.prev` and arming `update_boot_guard.txt`).
///
/// Together with [`swap_authorized_binary`] and [`NodeSwarmUpdater::apply_authorized_update`],
/// this is the sole public executable-replacement entrypoint (`SC-CRIT-01`).
pub fn install_authorized_executable(
    authorized: &MaySwapBinary,
    cur_exe: &Path,
    data_dir: &Path,
) -> io::Result<PathBuf> {
    install_staged_executable(
        cur_exe,
        authorized.verified_bytes(),
        data_dir,
        authorized.build_number(),
    )
}

/// Test-only direct access to low-level atomic executable swap mechanics for rollback/crash-recovery
/// unit tests (never exposed to production callers, `SC-CRIT-01`).
#[cfg(test)]
pub(super) fn install_staged_executable_for_test(
    cur_exe: &Path,
    staged_bytes: &[u8],
    data_dir: &Path,
    target_build: u64,
) -> io::Result<PathBuf> {
    install_staged_executable(cur_exe, staged_bytes, data_dir, target_build)
}

/// Crash-safe atomic executable replacement (`[HIGH-4]`, private behind `MaySwapBinary` — `SC-CRIT-01`):
///
/// 1. Persists `update_boot_prev.sha256` AND a full `sync_all()`'d verified copy of `cur_exe` at
///    `<cur_exe>.prev` BEFORE modifying `cur_exe` (never leaving `cur_exe` absent while copying).
/// 2. Stages `staged_bytes` in the same directory with `sync_all()` and verifies exact SHA-256.
/// 3. Persists and syncs the armed rollback sentinel (`update_boot_guard.txt`, `state=swapping`,
///    `attempts=0`, `staged_sha256=...`) **BEFORE** swapping the live binary so there is zero
///    unarmed-watchdog crash window.
/// 4. On Unix, performs a single atomic `rename(staged_tmp, cur_exe)` syscall (**zero `ENOENT`
///    window**); on Windows, stages `<cur_exe>.new` and replaces `cur_exe` atomically (moving a
///    locked running `.exe` aside if needed) so [`recover_interrupted_swap`] can recover cleanly
///    from a power cut at any instruction.
/// 5. Transitions `update_boot_guard.txt` atomically to `state=armed`.
fn install_staged_executable(
    cur_exe: &Path,
    staged_bytes: &[u8],
    data_dir: &Path,
    target_build: u64,
) -> io::Result<PathBuf> {
    let cur_exe = canonical_node_exe(cur_exe);
    let prev_exe = prev_exe_for(&cur_exe);
    let new_exe = staged_new_exe_for(&cur_exe);
    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    ensure_not_symlink(&cur_exe)?;
    ensure_not_symlink(&prev_exe)?;
    ensure_not_symlink(&new_exe)?;
    ensure_not_symlink(&guard_path)?;
    ensure_not_symlink(&data_dir.join(PREV_IMAGE_HASH_FILE))?;
    sweep_stale_aside_files(&cur_exe);

    // 1. Read and hash the live binary, persist `update_boot_prev.sha256`, and atomically stage
    //    `<cur_exe>.prev` BEFORE touching `cur_exe` — UNLESS `update_boot_guard.txt` already
    //    records an unbooted staged build (`attempts=0`) with a verified `<cur_exe>.prev` on disk
    //    (in which case preserving `.prev` prevents a newer staged build from overwriting the last
    //    known-good running binary before it ever boots!).
    fs::create_dir_all(data_dir)?;
    let preserve_existing_prev = fs::read_to_string(&guard_path)
        .ok()
        .is_some_and(|txt| {
            txt.lines().any(|l| {
                l.split_once('=')
                    .is_some_and(|(k, v)| k.trim() == "attempts" && v.trim() == "0")
            })
        })
        && read_regular_bytes(&prev_exe)
            .ok()
            .is_some_and(|existing_prev| verify_stored_prev_image_hash(data_dir, &existing_prev).is_ok());
    if !preserve_existing_prev {
        let prev_bytes = read_regular_bytes(&cur_exe)?;
        let prev_hash = xcr_crypto::sha256(&prev_bytes);
        store_prev_image_hash(data_dir, &prev_bytes)?;
        let prev_tmp = create_unique_temp_sibling(&prev_exe, true, &prev_bytes)?;
        if let Err(e) = verify_regular_file_sha256(&prev_tmp, &prev_hash) {
            let _ = fs::remove_file(&prev_tmp);
            return Err(e);
        }
        place_temp_over_executable(&prev_exe, &prev_tmp)?;
        verify_regular_file_sha256(&prev_exe, &prev_hash)?;
    }

    // 2. Stage the verified new binary in the same directory with `sync_all()` and check exact SHA-256.
    let expected_staged_hash = xcr_crypto::sha256(staged_bytes);
    let staged_hex = sha256_hex(staged_bytes);
    let staged_tmp = create_unique_temp_sibling(&cur_exe, true, staged_bytes)?;
    if let Err(e) = verify_regular_file_sha256(&staged_tmp, &expected_staged_hash) {
        let _ = fs::remove_file(&staged_tmp);
        return Err(e);
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = place_temp_over_executable(&new_exe, &staged_tmp) {
            let _ = fs::remove_file(&staged_tmp);
            return Err(e);
        }
        if let Err(e) = verify_regular_file_sha256(&new_exe, &expected_staged_hash) {
            let _ = fs::remove_file(&new_exe);
            return Err(e);
        }
    }

    // 3. Arm the rollback sentinel on disk BEFORE replacing `cur_exe` so a crash during or right
    //    after the swap NEVER leaves an unguarded binary or unbootable `ENOENT` state (`[HIGH-4]`).
    let swap_guard_txt = format_boot_guard(target_build, 0, true, Some(&staged_hex));
    if let Err(e) = write_regular_file_atomically(&guard_path, swap_guard_txt.as_bytes()) {
        #[cfg(unix)]
        let _ = fs::remove_file(&staged_tmp);
        #[cfg(not(unix))]
        let _ = fs::remove_file(&new_exe);
        return Err(e);
    }

    // 4. Replace `cur_exe` strictly through `xcr_durable_fs::rename_running_executable_durably`
    //    (`RB2-M04`):
    //    - Unix: single atomic `rename(staged_tmp, cur_exe)` + `sync_parent_dir` (ZERO `ENOENT` window!).
    //    - Windows: `place_temp_over_executable(&cur_exe, &new_exe)` ->
    //      `rename_running_executable_durably` (handling locked running `.exe` move-aside rollback
    //      with `FlushFileBuffers` + parent-directory sync), with armed sentinel + verified `.prev`
    //      & `.new` on disk for crash recovery.
    #[cfg(unix)]
    {
        if let Err(e) = place_temp_over_executable(&cur_exe, &staged_tmp) {
            let _ = fs::remove_file(&guard_path);
            let _ = xcr_durable_fs::sync_parent_dir(&guard_path);
            return Err(e);
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = place_temp_over_executable(&cur_exe, &new_exe) {
            let _ = remove_regular_file_if_present(&new_exe);
            let _ = fs::remove_file(&guard_path);
            let _ = xcr_durable_fs::sync_parent_dir(&guard_path);
            return Err(e);
        }
    }

    // 5. Transition the persisted sentinel from `swapping` to `armed` (`attempts=0`).
    let armed_guard_txt = format_boot_guard(target_build, 0, false, Some(&staged_hex));
    write_regular_file_atomically(&guard_path, armed_guard_txt.as_bytes())?;
    Ok(cur_exe)
}

/// Replaces the current process with `new_exe` carrying identical CLI arguments (must be called
/// *after* `UdpQuicEndpoint` and `PersistentLedger` have been dropped so sockets & locks are closed!).
pub fn exec_or_spawn_updated_node(new_exe: &Path) -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = Command::new(new_exe).args(&args).exec();
        Err(err)
    }
    #[cfg(not(unix))]
    {
        Command::new(new_exe).args(&args).spawn()?;
        // The child is the updated image. Returning would let this process keep running
        // the old image in the mesh loop.
        std::process::exit(0);
    }
}
