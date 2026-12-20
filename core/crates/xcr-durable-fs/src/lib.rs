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

//! Crash-safe file replacement (`xcr-durable-fs`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local crash-safe file-replacement helper with no wire or on-disk format of
//!   its own; safe to harden locally while preserving atomic write-`fsync`-rename durability.
//!
//! Replacing a file safely takes four steps: write the new contents to a temporary file beside
//! it, `fsync` that file, rename it over the old one, and `fsync` the folder that holds both.
//! The rename alone is atomic but not durable: until the folder's own entry reaches the disk, a
//! power cut can bring back the old file, or on some file systems leave neither. Every node and
//! wallet file that is replaced through a temporary file goes through this crate, so none of
//! them forgets the last step.
//!
//! **Windows:** temporary and synced writes set `FILE_FLAG_WRITE_THROUGH`, [`rename_durably`]
//! reopens the renamed target file and calls `FlushFileBuffers` (`sync_all()`) to force the NTFS
//! `$LogFile` metadata transaction containing the directory rename to stable media, and
//! [`sync_dir`] opens the directory handle safely via `OpenOptionsExt` with
//! `FILE_FLAG_BACKUP_SEMANTICS` (zero `unsafe` code).

#![forbid(unsafe_code)]

use std::collections::hash_map::RandomState;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

fn random_tmp_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let seq = NEXT_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();

    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(pid);
    h1.write_u64(seq);
    h1.write_u64(nanos);
    let hi = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(hi ^ seq.rotate_left(17));
    h2.write_u64(nanos.rotate_right(11));
    let lo = h2.finish();

    #[cfg(unix)]
    let hi = if let Ok(mut urandom) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        let mut os_bytes = [0u8; 8];
        if urandom.read_exact(&mut os_bytes).is_ok() {
            hi ^ u64::from_le_bytes(os_bytes)
        } else {
            hi
        }
    } else {
        hi
    };

    format!("{hi:016x}{lo:016x}")
}

/// Returns the Linux/Android `O_NOFOLLOW` open flag for a Rust `target_arch` name (`WAL Audit C-3`).
///
/// Verified against Linux kernel `include/uapi/asm-generic/fcntl.h` (`0o400000` = `0x20000`) and
/// architecture-specific `arch/*/include/uapi/asm/fcntl.h` headers:
/// - `arm`, `aarch64`, `powerpc`, `powerpc64`, `m68k`: `0o100000` = `0x8000`
///   (`0x10000` is `O_DIRECT` on ARM/ARM64; `0x100000` is `__O_SYNC` on PowerPC).
/// - `x86`, `x86_64`, `riscv32`, `riscv64`, `s390x`, `mips`, `mips64`, `sparc`, `sparc64`,
///   `loongarch64`: `0o400000` = `0x20000`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn linux_o_nofollow_for_arch(arch: &str) -> Option<i32> {
    match arch {
        "arm" | "aarch64" | "powerpc" | "powerpc64" | "m68k" => Some(0x8000),
        "x86" | "x86_64" | "riscv32" | "riscv64" | "s390x" | "mips" | "mips64" | "sparc"
        | "sparc64" | "loongarch64" => Some(0x20000),
        _ => None,
    }
}

/// Platform `O_NOFOLLOW` flag for `OpenOptionsExt::custom_flags` on Unix (`M-3`, `WAL Audit C-3`),
/// avoiding any TOCTOU window between `symlink_metadata` and `open` without adding external crates.
#[cfg(unix)]
const fn unix_o_nofollow() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        // Linux `arch/{arm,arm64,powerpc,m68k}/include/uapi/asm/fcntl.h`: `#define O_NOFOLLOW 0100000` (octal).
        Some(0x8000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
            target_arch = "loongarch64"
        )
    ))]
    {
        // Linux `uapi/asm-generic/fcntl.h` & `arch/{mips,sparc}`: `#define O_NOFOLLOW 00400000` (octal).
        Some(0x20000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64",
                target_arch = "loongarch64"
            )
        )
    )))]
    {
        None
    }
}

#[cfg(windows)]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const WIN_FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
#[cfg(windows)]
const WIN_FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
#[cfg(windows)]
const WIN_FILE_GENERIC_READ: u32 = 0x0012_0089;
#[cfg(windows)]
const WIN_FILE_GENERIC_WRITE: u32 = 0x0012_0116;

/// Writes `bytes` to `path` (created, or truncated if it exists) and `fsync`s it before
/// returning, so a rename that follows never publishes a file whose contents are not yet on
/// disk. Refuses to follow an existing symbolic link at `path`.
pub fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write through symbolic link",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if let Some(nofollow) = unix_o_nofollow() {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nofollow);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_WRITE_THROUGH);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Appends `bytes` to `path` (creating it if absent) with write-through + `sync_all()` durability
/// (and `sync_parent_dir` when newly created), refusing symbolic links (`[HIGH-4]`).
///
/// Designed for append-only crash-safety journals (such as anti-equivocation vote logs) where
/// directory-rename metadata is avoided per write.
pub fn append_synced_write_through(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let existed = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to append through symbolic link",
                ));
            }
            if meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    "cannot append to a directory",
                ));
            }
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let mut opts = OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    if let Some(nofollow) = unix_o_nofollow() {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nofollow);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_WRITE_THROUGH);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    if !existed {
        sync_parent_dir(path)?;
    }
    Ok(())
}

/// On Windows, reopens a regular file at `path` after a rename and calls `sync_all()`
/// (`FlushFileBuffers`) so the NTFS `$LogFile` metadata transaction carrying the updated
/// `$FILE_NAME` attribute and parent directory entry is flushed to stable storage (`[HIGH-4]`).
#[cfg(windows)]
fn sync_renamed_target_windows(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Ok(());
    }
    match OpenOptions::new()
        .write(true)
        .share_mode(WIN_FILE_SHARE_ALL)
        .custom_flags(WIN_FILE_FLAG_WRITE_THROUGH)
        .open(path)
    {
        Ok(f) => f.sync_all(),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && meta.permissions().readonly() => {
            // Read-only destination cannot be opened for write; fall back to parent dir sync.
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Renames `from` over `to`, then makes the rename itself durable by flushing the renamed target
/// file's NTFS metadata transaction on Windows and `fsync`ing the folder that holds `to`
/// ([`sync_parent_dir`]).
///
/// `from` must already be `fsync`ed (see [`write_synced`]); this function makes the rename and
/// folder entry durable. If the rename fails, nothing has changed. If it succeeds but durability
/// flushing fails, the error is returned even though the new file is already in place, so the
/// caller learns that it may not survive a power cut.
pub fn rename_durably(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    #[cfg(windows)]
    sync_renamed_target_windows(to)?;
    sync_parent_dir(to)
}

/// Unpredictable sibling temporary path `<path>.tmp.<32-hex>` so local attackers cannot
/// pre-create symlinks or reparse points at a guessed temporary filename (`NODE-18`).
pub fn unique_sibling_tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp.");
    name.push(random_tmp_suffix());
    PathBuf::from(name)
}

/// Exclusively creates (`create_new(true)`) a uniquely named sibling temporary file next to
/// `path`, preserving existing permissions when `path` already exists and defaulting to `0600`
/// on Unix so newly created files have no default-umask exposure window.
///
/// Never opens, truncates, or depends on a predictable `<path>.tmp` filename (`WAL Audit M-4`),
/// so pre-created symlinks, files, or directories at `<path>.tmp` cannot hijack or DoS atomic
/// writes.
pub fn open_unique_sibling_tmp(path: &Path) -> io::Result<(fs::File, PathBuf)> {
    let dest_meta = fs::symlink_metadata(path).ok();
    if let Some(ref meta) = dest_meta
        && meta.is_dir()
    {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            "cannot replace a directory with a file",
        ));
    }
    // Preserve permissions only when `path` is already a regular file (never follow symlinks).
    let existing_perms = dest_meta
        .as_ref()
        .filter(|m| m.is_file())
        .map(fs::Metadata::permissions);
    for _ in 0..16 {
        let tmp = unique_sibling_tmp_path(path);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mode = existing_perms.as_ref().map_or(0o600, |p| p.mode() & 0o777);
            opts.mode(mode);
            if let Some(nofollow) = unix_o_nofollow() {
                opts.custom_flags(nofollow);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(WIN_FILE_FLAG_WRITE_THROUGH);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                if let Some(perms) = existing_perms
                    && let Err(e) = f.set_permissions(perms)
                {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
                return Ok((f, tmp));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary sibling file after 16 attempts",
    ))
}

/// Replaces `path` with `bytes` crash-safely: writes an exclusive `<path>.tmp.<random>` file,
/// `fsync`s it, renames it over `path` and `fsync`s the folder. After a crash, `path` holds
/// either the old contents or the new ones, never a mix. If writing or renaming fails, the
/// temporary file is removed.
///
/// If `path` already exists, the new file gets its permissions before any byte is written, so
/// a file its owner restricted (say to `0600`) is not widened by being replaced.
pub fn replace_file_durably(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (mut f, tmp) = open_unique_sibling_tmp(path)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = rename_durably(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// `<path>.tmp`: the whole file name with `.tmp` added, so two files that differ only in their
/// extension never share a temporary file.
pub fn sibling_tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

/// `fsync`s the folder that holds `path` (the current folder for a bare file name), so that a
/// rename into it, or a file just created in it, survives a power cut.
///
/// Some file systems cannot sync a folder and say so with `EINVAL` or `ENOTSUP`; there nothing
/// more can be done, and this returns `Ok`. Any other failure is returned.
///
/// On Windows, opens the directory handle safely via `OpenOptionsExt` with
/// `FILE_FLAG_BACKUP_SEMANTICS` and invokes `sync_all()` (`FlushFileBuffers`), validating that the
/// directory exists and tolerating only NTFS's non-admin directory-flush `PermissionDenied` /
/// `InvalidInput` / `Unsupported` kernel error (while [`rename_durably`] also flushes the target
/// file handle directly to force NTFS `$LogFile` metadata durability).
pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    sync_dir(parent)
}

/// `fsync`s the folder `dir` itself. See [`sync_parent_dir`].
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        match fs::File::open(dir).and_then(|d| d.sync_all()) {
            Ok(()) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let meta = fs::metadata(dir)?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sync_dir path is not a directory",
            ));
        }
        let open_dir = |access: u32| {
            OpenOptions::new()
                .access_mode(access)
                .share_mode(WIN_FILE_SHARE_ALL)
                .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_WRITE_THROUGH)
                .open(dir)
        };
        let handle = match open_dir(WIN_FILE_GENERIC_READ | WIN_FILE_GENERIC_WRITE) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                open_dir(WIN_FILE_GENERIC_READ)?
            }
            Err(e) => return Err(e),
        };
        match handle.sync_all() {
            Ok(()) => Ok(()),
            // NTFS rejects `FlushFileBuffers` on a directory handle for non-elevated callers with
            // `ERROR_ACCESS_DENIED` (and some virtual/network filesystems return `InvalidInput` or
            // `Unsupported`). Directory handle opening already validated existence and accessibility;
            // `rename_durably` additionally flushes the renamed file handle to commit NTFS `$LogFile`.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::PermissionDenied
                        | io::ErrorKind::InvalidInput
                        | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-durable-fs-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn replace_writes_new_contents_and_leaves_no_temporary_file() {
        let dir = scratch("replace");
        let path = dir.join("state.bin");
        fs::write(&path, b"old").unwrap();
        replace_file_durably(&path, b"new contents").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new contents");
        assert!(!sibling_tmp_path(&path).exists());
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("state.bin")]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replace_creates_a_file_that_did_not_exist() {
        let dir = scratch("create");
        let path = dir.join("fresh.dat");
        replace_file_durably(&path, b"x").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"x");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_rename_leaves_the_destination_untouched() {
        let dir = scratch("failed");
        let dst = dir.join("keep.bin");
        fs::write(&dst, b"keep").unwrap();
        let err = rename_durably(&dir.join("missing.tmp"), &dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&dst).unwrap(), b"keep");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_temporary_write_is_reported_and_the_old_file_kept() {
        let dir = scratch("tmpfail");
        // Missing parent directory prevents creating the unique temporary sibling.
        let missing_parent = dir.join("missing").join("keep.bin");
        assert_eq!(
            replace_file_durably(&missing_parent, b"new")
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        // Destination being a directory fails without altering existing files inside it.
        let as_dir = dir.join("dir_dest");
        fs::create_dir(&as_dir).unwrap();
        let inner = as_dir.join("keep.bin");
        fs::write(&inner, b"keep").unwrap();
        assert!(replace_file_durably(&as_dir, b"new").is_err());
        assert_eq!(fs::read(&inner).unwrap(), b"keep");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replacing_keeps_the_old_files_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("perms");
        let path = dir.join("wallet.dat");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        replace_file_durably(&path, b"new").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn temporary_names_keep_the_whole_file_name() {
        assert_eq!(
            sibling_tmp_path(Path::new("a/wallet.dat")),
            PathBuf::from("a/wallet.dat.tmp")
        );
        assert_eq!(sibling_tmp_path(Path::new("x")), PathBuf::from("x.tmp"));
    }

    #[test]
    fn syncing_the_folder_of_a_bare_name_or_a_real_folder_succeeds() {
        sync_parent_dir(Path::new("just-a-name")).unwrap();
        let dir = scratch("sync");
        sync_parent_dir(&dir.join("child")).unwrap();
        sync_dir(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn syncing_a_missing_folder_is_an_error() {
        let dir = scratch("missing");
        let gone = dir.join("gone");
        assert_eq!(
            sync_parent_dir(&gone.join("f")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_dir_rejects_regular_file_and_append_write_through_is_durable() {
        let dir = scratch("durability_high4");
        let file = dir.join("seal_votes.bin");
        append_synced_write_through(&file, b"vote-1\n").unwrap();
        append_synced_write_through(&file, b"vote-2\n").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"vote-1\nvote-2\n");

        // Rapid atomic replacement cycle (simulating anti-equivocation journal updates).
        for round in 0..8u32 {
            let payload = format!("epoch=1;round={round};hash=deadbeef");
            replace_file_durably(&file, payload.as_bytes()).unwrap();
            assert_eq!(fs::read(&file).unwrap(), payload.as_bytes());
        }

        // Passing a regular file (not a directory) to `sync_dir` fails on Windows.
        #[cfg(windows)]
        {
            let err = sync_dir(&file).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        // Appending to a directory fails cleanly.
        assert_eq!(
            append_synced_write_through(&dir, b"x").unwrap_err().kind(),
            io::ErrorKind::IsADirectory
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replace_uses_unpredictable_create_new_tmp_and_cleans_up_node_18() {
        let dir = scratch("node18");
        let path = dir.join("secret.bin");
        let t1 = unique_sibling_tmp_path(&path);
        let t2 = unique_sibling_tmp_path(&path);
        assert_ne!(t1, t2);
        assert!(
            t1.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("secret.bin.tmp.")
        );

        // Pre-existing file or directory at predictable `<path>.tmp` is never truncated,
        // followed, or allowed to DoS atomic replacement (`WAL Audit M-4`).
        let decoy = sibling_tmp_path(&path);
        fs::write(&decoy, b"untouched-decoy").unwrap();
        replace_file_durably(&path, b"fresh-secret").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"fresh-secret");
        assert_eq!(fs::read(&decoy).unwrap(), b"untouched-decoy");
        fs::remove_file(&decoy).unwrap();

        fs::create_dir(&decoy).unwrap();
        replace_file_durably(&path, b"after-dir-decoy").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"after-dir-decoy");
        assert!(decoy.is_dir());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn linux_o_nofollow_constants_match_kernel_uapi_headers_c3() {
        // ARM / ARM64 / PowerPC / m68k use octal 0100000 = 0x8000 (NOT 0x10000 O_DIRECT or
        // 0x100000 __O_SYNC).
        for arch in ["arm", "aarch64", "powerpc", "powerpc64", "m68k"] {
            assert_eq!(
                linux_o_nofollow_for_arch(arch),
                Some(0x8000),
                "wrong O_NOFOLLOW for {arch}"
            );
            assert_eq!(Some(0o100_000), linux_o_nofollow_for_arch(arch));
        }
        // asm-generic / x86 / RISC-V / s390x / MIPS / SPARC / LoongArch use octal 0400000 = 0x20000.
        for arch in [
            "x86",
            "x86_64",
            "riscv32",
            "riscv64",
            "s390x",
            "mips",
            "mips64",
            "sparc",
            "sparc64",
            "loongarch64",
        ] {
            assert_eq!(
                linux_o_nofollow_for_arch(arch),
                Some(0x20000),
                "wrong O_NOFOLLOW for {arch}"
            );
            assert_eq!(Some(0o400_000), linux_o_nofollow_for_arch(arch));
        }
        assert_eq!(linux_o_nofollow_for_arch("unknown_arch"), None);
    }

    #[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
    #[test]
    fn current_linux_unix_o_nofollow_matches_table() {
        assert_eq!(
            unix_o_nofollow(),
            linux_o_nofollow_for_arch(std::env::consts::ARCH)
        );
    }
}

mod release_probe;

pub use release_probe::release_probe;
