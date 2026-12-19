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

/// Checks `<data_dir>/update_boot_guard.txt` at daemon startup: if a newly swapped binary crashed
/// twice before reaching the healthy mesh loop (`mark_boot_healthy`), automatically restores
/// `<exe>.prev` and re-execs so a faulty build self-heals without human SSH!
pub fn check_startup_boot_watchdog(data_dir: &Path) -> io::Result<bool> {
    rollback_unhealthy_boot(data_dir, &env::current_exe()?)
}

/// The same boot watchdog as [`check_startup_boot_watchdog`], for an executable named by
/// `cur_exe` rather than this process. Two failed startups (`attempts` already at least 2, or
/// raised to 2 by earlier calls) restore `<cur_exe>.prev` over `cur_exe`.
pub fn rollback_unhealthy_boot(data_dir: &Path, cur_exe: &Path) -> io::Result<bool> {
    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    ensure_not_symlink(&guard_path)?;
    let raw = match fs::read_to_string(&guard_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut target_build = 0u64;
    let mut attempts = 0u32;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "target_build" => target_build = v.trim().parse().unwrap_or(0),
                // `prev_exe=` in `update_boot_guard.txt` is intentionally ignored so an attacker
                // or corrupted state file can never redirect rollback to an arbitrary path.
                "attempts" => attempts = v.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    let cur_exe = canonical_node_exe(cur_exe);
    let prev_exe = prev_exe_for(&cur_exe);
    let boot_verdict =
        crate::trial::evaluate_boot_attempts(attempts, TrialConductPolicy::default());
    if matches!(
        boot_verdict,
        TrialVerdict::Rollback(TrialRollbackReason::CrashLoop { .. })
    ) {
        match regular_file_status(&prev_exe)? {
            None => {}
            Some(()) => {
                restore_previous_executable(data_dir, &cur_exe)?;
                eprintln!(
                    "[self-update] WATCHDOG ROLLBACK: build {target_build} failed startup {attempts} times; restoring {}",
                    prev_exe.display()
                );
                let _ = fs::remove_file(&guard_path);
                return Ok(true);
            }
        }
    }
    let next_raw = format!(
        "target_build={target_build}\nattempts={}\n",
        attempts.saturating_add(1)
    );
    write_regular_file_atomically(&guard_path, next_raw.as_bytes())?;
    Ok(false)
}

/// Clears `update_boot_guard.txt` once the node has replayed its WAL, bound its UDP port, and
/// entered the healthy mesh event loop.
pub fn mark_boot_healthy(data_dir: &Path) {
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
    if let (Some(dir), Some(name)) = (cur.parent(), cur.file_name().and_then(|n| n.to_str()))
        && let Some(stripped) = name.strip_suffix(".prev")
    {
        return dir.join(stripped);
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
    place_temp_over_dest(&cur_exe, &tmp)?;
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

fn sync_parent_dir_best_effort(dest: &Path) {
    #[cfg(unix)]
    if let Some(parent) = dest.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dest;
}

#[cfg(test)]
pub(super) fn write_executable_atomically(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    ensure_not_symlink(dest)?;
    let tmp = create_unique_temp_sibling(dest, true, bytes)?;
    place_temp_over_dest(dest, &tmp)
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

/// `tmp` already holds a complete, synced image. `dest` stays where it is until that write has
/// finished. A failed replacement puts `dest` back.
pub(super) fn place_temp_over_dest(dest: &Path, tmp: &Path) -> io::Result<()> {
    ensure_not_symlink(tmp)?;
    ensure_not_symlink(dest)?;
    match fs::rename(tmp, dest) {
        Ok(()) => {
            sync_parent_dir_best_effort(dest);
            Ok(())
        }
        Err(replace_err) => {
            if !matches!(regular_file_status(dest), Ok(Some(()))) {
                let _ = fs::remove_file(tmp);
                return Err(replace_err);
            }
            let aside = unique_sibling(dest, "aside");
            if let Err(move_err) = fs::rename(dest, &aside) {
                let _ = fs::remove_file(tmp);
                return Err(move_err);
            }
            if let Err(place_err) = fs::rename(tmp, dest) {
                let restored = fs::rename(&aside, dest);
                let _ = fs::remove_file(tmp);
                if let Err(restore_err) = restored {
                    return Err(io::Error::new(
                        place_err.kind(),
                        format!(
                            "failed to place replacement bytes ({place_err}) and failed to restore {}: {restore_err}",
                            dest.display()
                        ),
                    ));
                }
                return Err(place_err);
            }
            sync_parent_dir_best_effort(dest);
            let _ = fs::remove_file(&aside);
            Ok(())
        }
    }
}

fn unique_sibling(dest: &Path, kind: &str) -> PathBuf {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let base = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("xcr-node");
    let token = random_temp_token();
    parent.join(format!(".{base}.{kind}.{token}"))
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

/// Strictly on `TestnetBeta` when `practice_network_run` increments, backs up `<data_dir>` while
/// preserving `node_identity.bin`, `node.wallet`, an earlier `miner.wallet`, `peers.txt`, and
/// `releases/`. Never runs on Mainnet.
fn maybe_backup_testnet_run(
    network: NetworkProfile,
    data_dir: &Path,
    manifest: &NodeReleaseManifest,
) -> io::Result<()> {
    if network != NetworkProfile::TestnetBeta || manifest.practice_network_run <= network.run() {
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
        network.run()
    ));
    eprintln!(
        "[self-update] Practice network run {} -> {}: backing up {} to {}",
        network.run(),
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

/// Atomically swaps the running executable using a sealed [`MaySwapBinary`] capability token
/// minted by [`authorize_binary_swap`] after all 5 `xcr-protocol` pre-swap gates pass.
pub fn swap_authorized_binary(
    authorized: &MaySwapBinary,
    network: NetworkProfile,
    data_dir: &Path,
    manifest: &NodeReleaseManifest,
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
    maybe_backup_testnet_run(network, data_dir, manifest)?;
    install_authorized_executable(authorized, &env::current_exe()?, data_dir)
}

/// Atomically installs the verified bytes carried by a sealed [`MaySwapBinary`] capability token
/// over `cur_exe` (backing up `<cur_exe>.prev` and arming `update_boot_guard.txt`).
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

/// Atomically swaps `staged_bin` over the current `xcr-headless-node` executable (preserving `<exe>.prev`
/// and arming `update_boot_guard.txt`) and, strictly on `TestnetBeta` when `practice_network_run`
/// increments, backs up `<data_dir>` while preserving `node_identity.bin`, `node.wallet`,
/// an earlier `miner.wallet`, `peers.txt`, and `releases/`.
pub fn stage_atomic_binary_swap(
    network: NetworkProfile,
    data_dir: &Path,
    staged_bin: &Path,
    manifest: &NodeReleaseManifest,
) -> io::Result<PathBuf> {
    // 0. The staged file again, in full, against the signed manifest, before anything changes.
    let bytes = verified_staged_binary(staged_bin, manifest, xcr_primitives::BUILD_NUMBER)?;

    // 1. Practice-network run auto-migration (NEVER on Mainnet!):
    maybe_backup_testnet_run(network, data_dir, manifest)?;

    // 2–3. Backup `<exe>` -> `<exe>.prev`, place the checked bytes, and arm the boot watchdog.
    install_staged_executable(
        &env::current_exe()?,
        &bytes,
        data_dir,
        manifest.build_number,
    )
}

/// Copies `cur_exe` to `<cur_exe>.prev`, writes the SHA-256 of those bytes beside
/// `update_boot_guard.txt`, replaces the live image with `staged_bytes`, and arms the guard at
/// `attempts=0` so [`rollback_unhealthy_boot`] can restore the previous bytes after two failed
/// startups.
pub fn install_staged_executable(
    cur_exe: &Path,
    staged_bytes: &[u8],
    data_dir: &Path,
    target_build: u64,
) -> io::Result<PathBuf> {
    let cur_exe = canonical_node_exe(cur_exe);
    let prev_exe = prev_exe_for(&cur_exe);
    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    ensure_not_symlink(&cur_exe)?;
    ensure_not_symlink(&prev_exe)?;
    ensure_not_symlink(&guard_path)?;
    ensure_not_symlink(&data_dir.join(PREV_IMAGE_HASH_FILE))?;

    // Hash the live bytes before anything is renamed. Rollback refuses a previous image
    // that does not match this file.
    fs::create_dir_all(data_dir)?;
    let prev_bytes = read_regular_bytes(&cur_exe)?;
    store_prev_image_hash(data_dir, &prev_bytes)?;

    let expected_staged_hash = xcr_crypto::sha256(staged_bytes);
    let staged_tmp = create_unique_temp_sibling(&cur_exe, true, staged_bytes)?;
    if let Err(e) = verify_regular_file_sha256(&staged_tmp, &expected_staged_hash) {
        let _ = fs::remove_file(&staged_tmp);
        return Err(e);
    }
    if let Err(e) = ensure_not_symlink(&cur_exe).and_then(|()| ensure_not_symlink(&prev_exe)) {
        let _ = fs::remove_file(&staged_tmp);
        return Err(e);
    }
    if let Err(e) = remove_regular_file_if_present(&prev_exe) {
        let _ = fs::remove_file(&staged_tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&cur_exe, &prev_exe) {
        let _ = fs::remove_file(&staged_tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&staged_tmp, &cur_exe) {
        let _ = fs::remove_file(&staged_tmp);
        let _ = fs::rename(&prev_exe, &cur_exe);
        return Err(e);
    }
    sync_parent_dir_best_effort(&cur_exe);

    let guard_txt = format!("target_build={target_build}\nattempts=0\n");
    write_regular_file_atomically(&guard_path, guard_txt.as_bytes())?;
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
