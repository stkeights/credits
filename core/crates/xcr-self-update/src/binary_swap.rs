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
    let Ok(raw) = fs::read_to_string(&guard_path) else {
        return Ok(false);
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
    if attempts >= 2 {
        ensure_not_symlink(&cur_exe)?;
        ensure_not_symlink(&prev_exe)?;
        if prev_exe.is_file() {
            eprintln!(
                "[self-update] WATCHDOG ROLLBACK: build {target_build} failed startup {attempts} times; restoring {}",
                prev_exe.display()
            );
            let prev_bytes = fs::read(&prev_exe)?;
            let rolled_aside = cur_exe.with_extension("failed");
            ensure_not_symlink(&rolled_aside)?;
            let _ = fs::remove_file(&rolled_aside);
            let _ = fs::rename(&cur_exe, &rolled_aside);
            write_executable_atomically(&cur_exe, &prev_bytes)?;
            let _ = fs::remove_file(&guard_path);
            return Ok(true);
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
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to follow symlink at {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn create_unique_temp_sibling(dest: &Path, executable: bool, bytes: &[u8]) -> io::Result<PathBuf> {
    use std::io::Write;
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let base = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("xcr-node");
    let pid = std::process::id();
    for seq in 0..256u32 {
        let tmp = parent.join(format!(".{base}.tmp.{pid}.{seq}"));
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

pub(super) fn write_executable_atomically(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    ensure_not_symlink(dest)?;
    let tmp = create_unique_temp_sibling(dest, true, bytes)?;
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sync_parent_dir_best_effort(dest);
    Ok(())
}

fn write_regular_file_atomically(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    ensure_not_symlink(dest)?;
    let tmp = create_unique_temp_sibling(dest, false, bytes)?;
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sync_parent_dir_best_effort(dest);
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
    let bytes = fs::read(staged_bin)?;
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
    if network == NetworkProfile::TestnetBeta && manifest.practice_network_run > network.run() {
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
        fs::create_dir_all(&backup_dir)?;
        if let Ok(entries) = fs::read_dir(data_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let fname = entry.file_name();
                let name_s = fname.to_string_lossy();
                if matches!(
                    name_s.as_ref(),
                    "node_identity.bin" | "node.wallet" | "miner.wallet" | "peers.txt" | "releases"
                ) {
                    if p.is_file() {
                        let _ = fs::copy(&p, backup_dir.join(&fname));
                    }
                    continue;
                }
                let _ = fs::rename(&p, backup_dir.join(&fname));
            }
        }
    }

    // 2–3. Backup `<exe>` -> `<exe>.prev`, place the checked bytes, and arm the boot watchdog.
    install_staged_executable(
        &env::current_exe()?,
        &bytes,
        data_dir,
        manifest.build_number,
    )
}

/// Copies `cur_exe` to `<cur_exe>.prev`, replaces it with `staged_bytes`, and arms
/// `update_boot_guard.txt` at `attempts=0` so [`rollback_unhealthy_boot`] can restore the
/// previous bytes after two failed startups.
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

    let staged_tmp = create_unique_temp_sibling(&cur_exe, true, staged_bytes)?;
    let _ = fs::remove_file(&prev_exe);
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
        Ok(())
    }
}
