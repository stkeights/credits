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
pub fn linux_o_nofollow_for_arch(arch: &str) -> Option<i32> {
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
pub const fn unix_o_nofollow() -> Option<i32> {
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
    #[cfg(any(
        target_os = "illumos",
        target_os = "solaris",
        all(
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
        )
    ))]
    {
        // Linux `uapi/asm-generic/fcntl.h` & `arch/{mips,sparc}`, and illumos/Solaris: `#define O_NOFOLLOW 0x20000`.
        Some(0x20000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "illumos",
        target_os = "solaris",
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

/// Returns the Linux/Android `O_NONBLOCK` open flag for a Rust `target_arch` name (`RC-CORE-1-05`).
///
/// Verified against Linux kernel `include/uapi/asm-generic/fcntl.h` (`0o4000` = `0x0800`) and
/// architecture-specific `arch/*/include/uapi/asm/fcntl.h` headers:
/// - `mips`, `mips64`: `0x0080`.
/// - `sparc`, `sparc64`: `0x4000`.
/// - `x86`, `x86_64`, `arm`, `aarch64`, `riscv32`, `riscv64`, `powerpc`, `powerpc64`, `s390x`,
///   `m68k`, `loongarch64`: `0x0800`.
pub fn linux_o_nonblock_for_arch(arch: &str) -> Option<i32> {
    match arch {
        "mips" | "mips64" => Some(0x0080),
        "sparc" | "sparc64" => Some(0x4000),
        "x86" | "x86_64" | "arm" | "aarch64" | "riscv32" | "riscv64" | "powerpc" | "powerpc64"
        | "s390x" | "m68k" | "loongarch64" => Some(0x0800),
        _ => None,
    }
}

/// Platform `O_NONBLOCK` flag for `OpenOptionsExt::custom_flags` on Unix (`RC-CORE-1-05`) so
/// opening a path that was raced with a FIFO never hangs `open(O_RDONLY)` / `open(O_WRONLY)`
/// indefinitely.
#[cfg(unix)]
pub const fn unix_o_nonblock() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0004)
    }
    #[cfg(any(
        target_os = "illumos",
        target_os = "solaris",
        all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "mips", target_arch = "mips64")
        )
    ))]
    {
        Some(0x0080)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        Some(0x4000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "m68k",
            target_arch = "loongarch64"
        )
    ))]
    {
        Some(0x0800)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "illumos",
        target_os = "solaris",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64",
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "m68k",
                target_arch = "loongarch64"
            )
        )
    )))]
    {
        None
    }
}

#[cfg(unix)]
const fn unix_nofollow_nonblock_flags() -> Option<i32> {
    match (unix_o_nofollow(), unix_o_nonblock()) {
        (Some(nf), Some(nb)) => Some(nf | nb),
        (Some(nf), None) => Some(nf),
        (None, Some(nb)) => Some(nb),
        (None, None) => None,
    }
}

#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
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

fn metadata_is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Returns `Ok(true)` if `path` itself (inspected via `symlink_metadata`, without following links)
/// is a symbolic link or a Windows NTFS reparse point (junction, mount point, or symlink), and
/// `Ok(false)` for regular files and normal directories (`DA-C1-5`).
///
/// Returns `Err(io::ErrorKind::NotFound)` if `path` does not exist.
pub fn is_symlink_or_reparse(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    Ok(metadata_is_symlink_or_reparse(&meta))
}

/// Configures `opts` with platform no-follow open flags (`O_NOFOLLOW | O_NONBLOCK` on Unix via
/// [`unix_o_nofollow`] and [`unix_o_nonblock`]; `FILE_FLAG_OPEN_REPARSE_POINT` on Windows,
/// `DA-C1-5`, `RC-CORE-1-05`).
///
/// Because `OpenOptionsExt::custom_flags` replaces any previously configured custom flags on
/// `opts`, invoke this helper instead of setting separate `custom_flags`, and verify the opened
/// handle is a regular non-reparse file.
pub fn open_options_nofollow(opts: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(flags) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts
}

fn ensure_opened_regular_file(file: &fs::File, context: &str) -> io::Result<()> {
    let meta = file.metadata()?;
    if metadata_is_symlink_or_reparse(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{context} opened handle is a symbolic link or reparse point"),
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{context} opened handle is not a regular file"),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_unix_same_inode(path: &Path, file: &fs::File, context: &str) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let opened = file.metadata()?;
    let seen = fs::symlink_metadata(path)?;
    if metadata_is_symlink_or_reparse(&seen)
        || !seen.is_file()
        || (opened.dev(), opened.ino()) != (seen.dev(), seen.ino())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{context} path changed or became a symbolic link while opening"),
        ));
    }
    Ok(())
}

fn reject_existing_symlink_or_non_regular(
    path: &Path,
    allow_missing: bool,
    context: &str,
) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if metadata_is_symlink_or_reparse(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{context}: refusing to follow symbolic link or reparse point"),
                ));
            }
            if meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{context}: path is a directory, not a regular file"),
                ));
            }
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{context}: path is not a regular file"),
                ));
            }
            Ok(())
        }
        Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Opens an existing regular file at `path` read-only without following symbolic links or
/// Windows NTFS reparse points (`DA-C1-5`), ORing `O_NONBLOCK` on Unix (`RC-CORE-1-05`) so a
/// raced FIFO can never hang `open(O_RDONLY)` indefinitely.
///
/// Verifies `!is_symlink_or_reparse && is_file()` both before opening (`symlink_metadata`) and
/// directly on the opened OS file handle (plus `(dev, ino)` parity on Unix).
pub fn open_regular_nofollow(path: &Path) -> io::Result<fs::File> {
    reject_existing_symlink_or_non_regular(path, false, "open_regular_nofollow")?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(flags) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        open_options_nofollow(&mut opts);
    }
    let file = opts.open(path)?;
    ensure_opened_regular_file(&file, "open_regular_nofollow")?;
    #[cfg(unix)]
    verify_unix_same_inode(path, &file, "open_regular_nofollow")?;
    Ok(file)
}

/// Opens an existing regular file at `path` for reading and writing without truncating and
/// without following symbolic links or Windows NTFS reparse points (`DA-C1-5`).
pub fn open_rw_nofollow(path: &Path) -> io::Result<fs::File> {
    reject_existing_symlink_or_non_regular(path, false, "open_rw_nofollow")?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).truncate(false);
    open_options_nofollow(&mut opts);
    let file = opts.open(path)?;
    ensure_opened_regular_file(&file, "open_rw_nofollow")?;
    #[cfg(unix)]
    verify_unix_same_inode(path, &file, "open_rw_nofollow")?;
    Ok(file)
}

/// Opens or creates a regular file at `path` for reading and writing (`create(true)`,
/// `truncate(false)`, Unix mode `0o600`) without following symbolic links or Windows NTFS
/// reparse points (`DA-C1-5`).
pub fn open_or_create_rw_nofollow(path: &Path) -> io::Result<fs::File> {
    reject_existing_symlink_or_non_regular(path, true, "open_or_create_rw_nofollow")?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    open_options_nofollow(&mut opts);
    let file = opts.open(path)?;
    ensure_opened_regular_file(&file, "open_or_create_rw_nofollow")?;
    #[cfg(unix)]
    verify_unix_same_inode(path, &file, "open_or_create_rw_nofollow")?;
    Ok(file)
}

/// Reads an entire existing regular file at `path` without following symbolic links or Windows
/// NTFS reparse points, failing closed with [`io::ErrorKind::InvalidData`] if the file exceeds
/// `max_bytes` (`DA-C1-5`).
pub fn read_regular_nofollow(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let file = open_regular_nofollow(path)?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds maximum size ({len} > {max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    let cap = usize::try_from(len).unwrap_or(0).min(1024 * 1024);
    let mut out = Vec::with_capacity(cap);
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut out)?;
    if (out.len() as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} grew past maximum size ({max_bytes} bytes) while reading",
                path.display()
            ),
        ));
    }
    Ok(out)
}

/// Restores `backup` -> `target` if a Windows mid-swap crash left `target` missing or
/// zero-length while `backup` holds at least `min_valid_len` bytes, or removes a stale `backup`
/// once `target` already holds at least `min_valid_len` bytes (`13 H-06`, `DA-C1-5`, `DA-C1 TG-4`).
///
/// Refuses symbolic links and Windows NTFS reparse points at either `backup` or `target`.
/// Returns `Ok(true)` if `backup` was restored into `target`, and `Ok(false)` otherwise.
pub fn recover_backup_if_missing(
    target: &Path,
    backup: &Path,
    min_valid_len: u64,
) -> io::Result<bool> {
    let bak_len = match fs::symlink_metadata(backup) {
        Ok(meta) => {
            if metadata_is_symlink_or_reparse(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to recover backup through symbolic link or reparse point",
                ));
            }
            if !meta.is_file() {
                return Ok(false);
            }
            meta.len()
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let target_len = match fs::symlink_metadata(target) {
        Ok(meta) => {
            if metadata_is_symlink_or_reparse(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to recover backup onto symbolic link or reparse point",
                ));
            }
            if !meta.is_file() {
                return Ok(false);
            }
            Some(meta.len())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if target_len.is_none_or(|len| len == 0) && bak_len >= min_valid_len {
        rename_durably(backup, target)?;
        return Ok(true);
    }
    if target_len.is_some_and(|len| len >= min_valid_len) {
        let _ = fs::remove_file(backup);
        let _ = sync_parent_dir(target);
    }
    Ok(false)
}

/// Strictly `fsync`s (`File::sync_all`) an open file handle to stable media without swallowing any
/// OS error.
pub fn sync_file_strict(file: &fs::File) -> io::Result<()> {
    file.sync_all()
}

/// Strictly `fsync`s the regular file at `path` without following symbolic links, rejecting
/// symlinks and non-regular files and propagating every OS flush error.
pub fn sync_path_strict(path: &Path) -> io::Result<()> {
    let seen = fs::symlink_metadata(path)?;
    if metadata_is_symlink_or_reparse(&seen) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to sync through symbolic link",
        ));
    }
    if !seen.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sync_path_strict path is not a regular file",
        ));
    }
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.read(true);
        if let Some(flags) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // `FlushFileBuffers` on Windows requires write access on regular file handles.
        opts.write(true)
            .share_mode(WIN_FILE_SHARE_ALL)
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT | WIN_FILE_FLAG_WRITE_THROUGH);
    }
    #[cfg(not(any(unix, windows)))]
    {
        opts.read(true);
    }
    let f = opts.open(path)?;
    ensure_opened_regular_file(&f, "sync_path_strict")?;
    sync_file_strict(&f)
}

/// Writes `bytes` to `path` (created, or truncated if it exists) and `fsync`s it before
/// returning, so a rename that follows never publishes a file whose contents are not yet on
/// disk. Refuses to follow an existing symbolic link or reparse point at `path` (verified both
/// before and after opening the handle, before truncating or writing), and creates new files with
/// mode `0600` on Unix so there is no default-umask exposure window.
pub fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if metadata_is_symlink_or_reparse(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to write through symbolic link",
                ));
            }
            if meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    "cannot write to a directory",
                ));
            }
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "write_synced path is not a regular file",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut opts = OpenOptions::new();
    // Open without `truncate(true)` so a TOCTOU-swapped reparse point or non-regular file is
    // rejected post-open before any length change or write occurs.
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        if let Some(flags) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT | WIN_FILE_FLAG_WRITE_THROUGH);
    }
    let mut f = opts.open(path)?;
    ensure_opened_regular_file(&f, "write_synced")?;
    f.set_len(0)?;
    f.write_all(bytes)?;
    sync_file_strict(&f)
}

/// Appends `bytes` to `path` (creating it if absent) with write-through + `sync_all()` durability
/// (and `sync_parent_dir` when newly created), refusing symbolic links, reparse points, and
/// non-regular files both before and after opening (`[HIGH-4]`, `RB1-HIGH-02`).
///
/// Designed for append-only crash-safety journals (such as anti-equivocation vote logs) where
/// directory-rename metadata is avoided per write.
pub fn append_synced_write_through(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let existed = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if metadata_is_symlink_or_reparse(&meta) {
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
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "append_synced_write_through path is not a regular file",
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
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        if let Some(flags) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT | WIN_FILE_FLAG_WRITE_THROUGH);
    }
    let mut f = opts.open(path)?;
    ensure_opened_regular_file(&f, "append_synced_write_through")?;
    f.write_all(bytes)?;
    sync_file_strict(&f)?;
    drop(f);
    if !existed {
        sync_parent_dir(path)?;
    }
    Ok(())
}

#[cfg(windows)]
const WIN_ERROR_ACCESS_DENIED: i32 = 5;
#[cfg(windows)]
const WIN_ERROR_SHARING_VIOLATION: i32 = 32;
#[cfg(windows)]
const WIN_ERROR_ALREADY_EXISTS: i32 = 183;

/// Flushes a regular source file to stable media *before* renaming it over a destination so a
/// power cut immediately after the rename cannot expose unflushed extents (`[HIGH-4]`).
///
/// Directories and symbolic links are left untouched (`rename_durably` is also used to move
/// directories aside). On Windows, opening a read-only or currently-mapped file (such as an
/// already-committed running image) with write access may fail at open time; any actual flush
/// error on an opened handle is strictly propagated.
fn sync_source_before_rename(from: &Path, from_meta: &fs::Metadata) -> io::Result<()> {
    if !from_meta.is_file() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.read(true);
        if let Some(flags) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(flags);
        }
        match opts.open(from) {
            Ok(f) => {
                if f.metadata()?.is_file() {
                    sync_file_strict(&f)?;
                }
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match OpenOptions::new()
            .write(true)
            .share_mode(WIN_FILE_SHARE_ALL)
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT | WIN_FILE_FLAG_WRITE_THROUGH)
            .open(from)
        {
            Ok(f) => {
                if f.metadata()?.is_file() {
                    sync_file_strict(&f)?;
                }
                Ok(())
            }
            Err(e)
                if (e.kind() == io::ErrorKind::PermissionDenied
                    && from_meta.permissions().readonly())
                    || e.raw_os_error() == Some(WIN_ERROR_SHARING_VIOLATION) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = from;
        Ok(())
    }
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
        .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT | WIN_FILE_FLAG_WRITE_THROUGH)
        .open(path)
    {
        Ok(f) => {
            if f.metadata()?.is_file() {
                sync_file_strict(&f)?;
            }
            Ok(())
        }
        Err(e)
            if (e.kind() == io::ErrorKind::PermissionDenied && meta.permissions().readonly())
                || e.raw_os_error() == Some(WIN_ERROR_SHARING_VIOLATION) =>
        {
            // Read-only or externally mapped destination cannot be opened for write; fall back
            // to parent directory sync.
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
const WIN_RENAME_RETRY_BACKOFF_MS: &[u64] = &[5, 10, 20, 40];

#[cfg(windows)]
fn is_windows_transient_rename_lock(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(WIN_ERROR_ACCESS_DENIED | WIN_ERROR_SHARING_VIOLATION)
    ) || err.kind() == io::ErrorKind::PermissionDenied
}

#[cfg(windows)]
fn is_windows_replaceable_rename_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
    ) || matches!(
        err.raw_os_error(),
        Some(WIN_ERROR_ACCESS_DENIED | WIN_ERROR_SHARING_VIOLATION | WIN_ERROR_ALREADY_EXISTS)
    )
}

/// Allocates an unpredictable `.{base}.aside.<32-hex>` sibling path next to `dest`, matching
/// `xcr-self-update`'s stale-aside sweep prefix so a moved-aside running Windows executable is
/// cleaned automatically on next startup if it cannot be unlinked immediately.
#[cfg(windows)]
fn unique_sibling_aside_path(dest: &Path) -> io::Result<PathBuf> {
    let parent = parent_dir_or_dot(dest);
    let mut prefix = std::ffi::OsString::from(".");
    if let Some(base) = dest.file_name() {
        prefix.push(base);
    } else {
        prefix.push("file");
    }
    prefix.push(".aside.");
    for _ in 0..16 {
        let mut name = prefix.clone();
        name.push(random_tmp_suffix());
        let candidate = parent.join(name);
        match fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique aside sibling path after 16 attempts",
    ))
}

/// Windows move-aside helper used exclusively by [`rename_running_executable_durably`] when direct
/// `fs::rename(from, to)` cannot overwrite a currently-running executable holding an active
/// `SEC_IMAGE` mapping (or on a volume returning `ERROR_ALREADY_EXISTS`). Moves `to` to a unique
/// `.{base}.aside.<hex>` sibling, moves `from` into `to`, and restores `aside -> to` if placing
/// `from` fails.
#[cfg(windows)]
fn rename_via_aside_windows(from: &Path, to: &Path) -> io::Result<PathBuf> {
    let aside = unique_sibling_aside_path(to)?;
    fs::rename(to, &aside)?;
    if let Err(place_err) = fs::rename(from, to) {
        if let Err(restore_err) = fs::rename(&aside, to) {
            return Err(io::Error::new(
                place_err.kind(),
                format!(
                    "failed to replace {} ({place_err}) and failed to restore moved-aside destination {}: {restore_err}",
                    to.display(),
                    aside.display()
                ),
            ));
        }
        return Err(place_err);
    }
    Ok(aside)
}

fn parent_dir_or_dot(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Atomically renames `from` over `to`, then makes the rename itself durable by flushing `from`
/// before the swap, flushing the renamed target file's NTFS metadata transaction on Windows, and
/// `fsync`ing the folder that holds `to` ([`sync_parent_dir`], plus `from`'s folder on
/// cross-directory moves).
///
/// `from` should already be `fsync`ed (see [`write_synced`] and [`sync_file_strict`]); if `from`
/// is a regular file, this function additionally flushes `from` before moving it so unflushed
/// extents are never published. On Windows, if `to` exists as a read-only regular file, its
/// `readonly` attribute is cleared before atomic replacement and restored if the rename fails —
/// `to` is never deleted or moved aside before replacement. Transient `ERROR_SHARING_VIOLATION` /
/// `ERROR_ACCESS_DENIED` errors are retried briefly with short backoff before failing closed while
/// leaving `to` intact (`RB1-HIGH-02`).
///
/// For replacing a currently-running Windows executable image (`SEC_IMAGE`), use
/// [`rename_running_executable_durably`] explicitly instead.
pub fn rename_durably(from: &Path, to: &Path) -> io::Result<()> {
    let to_meta = match fs::symlink_metadata(to) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    "cannot replace a directory with a file",
                ));
            }
            Some(meta)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    // Inspect and flush `from` BEFORE mutating `to` (e.g. clearing Windows `readonly`) so a
    // missing or inaccessible source never alters an existing destination.
    let from_meta = fs::symlink_metadata(from)?;
    sync_source_before_rename(from, &from_meta)?;

    let cross_dir = parent_dir_or_dot(from) != parent_dir_or_dot(to);

    #[cfg(windows)]
    {
        let mut cleared_readonly = false;
        if let Some(ref meta) = to_meta
            && meta.is_file()
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                fs::set_permissions(to, perms)?;
                cleared_readonly = true;
            }
        }
        let restore_readonly = |cleared: bool| {
            if cleared && let Ok(meta) = fs::symlink_metadata(to) {
                let mut perms = meta.permissions();
                perms.set_readonly(true);
                let _ = fs::set_permissions(to, perms);
            }
        };

        let mut rename_res = fs::rename(from, to);
        if let Err(ref err) = rename_res
            && is_windows_transient_rename_lock(err)
        {
            for &delay_ms in WIN_RENAME_RETRY_BACKOFF_MS {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                rename_res = fs::rename(from, to);
                match rename_res {
                    Ok(()) => break,
                    Err(ref retry_err) if is_windows_transient_rename_lock(retry_err) => continue,
                    Err(_) => break,
                }
            }
        }
        if let Err(replace_err) = rename_res {
            restore_readonly(cleared_readonly);
            return Err(replace_err);
        }

        sync_renamed_target_windows(to)?;
        sync_parent_dir(to)?;
        if cross_dir {
            sync_parent_dir(from)?;
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = to_meta;
        fs::rename(from, to)?;
        sync_parent_dir(to)?;
        if cross_dir {
            sync_parent_dir(from)?;
        }
        Ok(())
    }
}

/// Replaces a currently-running executable `to` with `from` durably (`RB1-HIGH-02`).
///
/// On Unix, POSIX `rename(2)` atomically replaces a running executable's directory entry while the
/// kernel retains the mapped inode, so this delegates directly to [`rename_durably`].
///
/// On Windows, NTFS refuses to overwrite a mapped running `.exe` (`SEC_IMAGE`) in place. When
/// direct `fs::rename(from, to)` fails with a Windows replaceable rename error
/// (`ERROR_ACCESS_DENIED` / `ERROR_SHARING_VIOLATION` / `ERROR_ALREADY_EXISTS`), this moves `to`
/// to a unique `.{base}.aside.<hex>` sibling, moves `from` into `to` (restoring `aside -> to` on
/// any failure), flushes `to` and its parent directory, and unlinks the moved-aside sibling
/// best-effort. Because a mid-swap power loss between the two Windows renames can leave `to`
/// temporarily absent, callers MUST ONLY use this for executable self-updates protected by a
/// persistent pre-swap recovery journal (`xcr-self-update/src/binary_swap.rs`), NEVER for WAL,
/// state, or secret files.
pub fn rename_running_executable_durably(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(not(windows))]
    {
        rename_durably(from, to)
    }
    #[cfg(windows)]
    {
        let to_meta = match fs::symlink_metadata(to) {
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::IsADirectory,
                        "cannot replace a directory with a file",
                    ));
                }
                Some(meta)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };

        let from_meta = fs::symlink_metadata(from)?;
        sync_source_before_rename(from, &from_meta)?;

        let cross_dir = parent_dir_or_dot(from) != parent_dir_or_dot(to);
        let to_is_regular = to_meta.as_ref().is_some_and(fs::Metadata::is_file);
        let mut cleared_readonly = false;
        if let Some(ref meta) = to_meta
            && meta.is_file()
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                fs::set_permissions(to, perms)?;
                cleared_readonly = true;
            }
        }
        let restore_readonly = |cleared: bool| {
            if cleared && let Ok(meta) = fs::symlink_metadata(to) {
                let mut perms = meta.permissions();
                perms.set_readonly(true);
                let _ = fs::set_permissions(to, perms);
            }
        };

        let moved_aside = match fs::rename(from, to) {
            Ok(()) => None,
            Err(replace_err) => {
                if from_meta.is_file()
                    && to_is_regular
                    && from != to
                    && is_windows_replaceable_rename_error(&replace_err)
                {
                    match rename_via_aside_windows(from, to) {
                        Ok(aside) => Some(aside),
                        Err(aside_err) => {
                            restore_readonly(cleared_readonly);
                            return Err(aside_err);
                        }
                    }
                } else {
                    restore_readonly(cleared_readonly);
                    return Err(replace_err);
                }
            }
        };

        sync_renamed_target_windows(to)?;
        sync_parent_dir(to)?;
        if cross_dir {
            sync_parent_dir(from)?;
        }
        if let Some(aside) = moved_aside {
            let _ = fs::remove_file(&aside);
        }
        Ok(())
    }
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
/// `path`, preserving existing Unix mode bits when `path` already exists and defaulting to `0600`
/// on Unix so newly created files have no default-umask exposure window.
///
/// On Windows, `readonly` is intentionally NOT copied onto the temporary handle before writing
/// and renaming (avoiding self-inflicted `PermissionDenied` during atomic replace).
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
    // Preserve Unix permissions only when `path` is already a regular file (never follow symlinks).
    #[cfg(unix)]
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
            opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT | WIN_FILE_FLAG_WRITE_THROUGH);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                #[cfg(unix)]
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
/// `fsync`s it ([`sync_file_strict`]), atomically renames it over `path` ([`rename_durably`]),
/// and `fsync`s the folder. After a crash, `path` holds either the old contents or the new ones,
/// never a mix and never missing. If writing or renaming fails, the temporary file is removed.
///
/// On Unix, if `path` already exists, the new file gets its mode bits before any byte is written,
/// so a file its owner restricted (say to `0600`) is not widened by being replaced. On Windows,
/// if `path` is marked `readonly`, that flag is cleared before atomic replacement and restored if
/// the rename fails. For secret/WOTS+ files requiring Windows protected owner-only DACL
/// preservation across replacement, use `xcr_secrets::write_owner_only_file`.
pub fn replace_file_durably(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (mut f, tmp) = open_unique_sibling_tmp(path)?;
    let written = f.write_all(bytes).and_then(|()| sync_file_strict(&f));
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

    #[test]
    fn linux_o_nonblock_constants_match_kernel_uapi_headers_rc_core_1_05() {
        for arch in ["mips", "mips64"] {
            assert_eq!(
                linux_o_nonblock_for_arch(arch),
                Some(0x0080),
                "wrong O_NONBLOCK for {arch}"
            );
        }
        for arch in ["sparc", "sparc64"] {
            assert_eq!(
                linux_o_nonblock_for_arch(arch),
                Some(0x4000),
                "wrong O_NONBLOCK for {arch}"
            );
        }
        for arch in [
            "x86",
            "x86_64",
            "arm",
            "aarch64",
            "riscv32",
            "riscv64",
            "powerpc",
            "powerpc64",
            "s390x",
            "m68k",
            "loongarch64",
        ] {
            assert_eq!(
                linux_o_nonblock_for_arch(arch),
                Some(0x0800),
                "wrong O_NONBLOCK for {arch}"
            );
            assert_eq!(Some(0o4000), linux_o_nonblock_for_arch(arch));
        }
        assert_eq!(linux_o_nonblock_for_arch("unknown_arch"), None);
    }

    #[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
    #[test]
    fn current_linux_unix_o_nofollow_matches_table() {
        assert_eq!(
            unix_o_nofollow(),
            linux_o_nofollow_for_arch(std::env::consts::ARCH)
        );
        assert_eq!(
            unix_o_nonblock(),
            linux_o_nonblock_for_arch(std::env::consts::ARCH)
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nofollow_includes_o_nonblock_and_refuses_fifo_without_hanging() {
        if let Some(nb) = unix_o_nonblock() {
            let combined =
                unix_nofollow_nonblock_flags().expect("unix flags must include O_NONBLOCK");
            assert_ne!(combined & nb, 0, "open flags must OR in O_NONBLOCK");
        }
        let dir = scratch("fifo_nonblock_rc_core_1_05");
        let fifo = dir.join("raced.fifo");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status();
        if let Ok(st) = status
            && st.success()
        {
            let err = open_regular_nofollow(&fifo).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

            if unix_o_nonblock().is_some() {
                // `RC-CORE-2A-02`: exercise kernel `open(2)` directly via `open_options_nofollow`
                // (bypassing pre-open `symlink_metadata`, simulating a TOCTOU swap to a FIFO):
                // 1. `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` must return immediately without hanging
                //    for a writer, and post-open `ensure_opened_regular_file` must reject it.
                let mut ro_opts = OpenOptions::new();
                ro_opts.read(true);
                open_options_nofollow(&mut ro_opts);
                let ro_file = ro_opts.open(&fifo).expect(
                    "O_RDONLY | O_NONBLOCK open on FIFO must return immediately without hanging",
                );
                let post_err =
                    ensure_opened_regular_file(&ro_file, "fifo_nonblock_test").unwrap_err();
                assert_eq!(post_err.kind(), io::ErrorKind::InvalidInput);
                drop(ro_file);

                // 2. `O_WRONLY | O_NOFOLLOW | O_NONBLOCK` with no reader must fail immediately
                //    with `ENXIO` (non-hanging error) rather than blocking for a reader.
                let mut wo_opts = OpenOptions::new();
                wo_opts.write(true);
                open_options_nofollow(&mut wo_opts);
                let wo_err = wo_opts.open(&fifo).expect_err(
                    "O_WRONLY | O_NONBLOCK open on readerless FIFO must fail immediately",
                );
                #[cfg(any(
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly",
                    target_os = "illumos",
                    target_os = "solaris",
                ))]
                assert_eq!(
                    wo_err.raw_os_error(),
                    Some(6),
                    "expected ENXIO (6) from O_WRONLY | O_NONBLOCK on readerless FIFO, got {wo_err:?}"
                );
                #[cfg(not(any(
                    target_os = "linux",
                    target_os = "android",
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly",
                    target_os = "illumos",
                    target_os = "solaris",
                )))]
                let _ = wo_err;
            }
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replace_file_durably_handles_readonly_destination_and_preserves_on_failed_rename() {
        let dir = scratch("readonly_replace");
        let dst = dir.join("readonly.dat");
        fs::write(&dst, b"initial").unwrap();
        let mut perms = fs::metadata(&dst).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&dst, perms).unwrap();

        // Failed rename must leave the read-only destination intact (never missing) and still readonly.
        let err = rename_durably(&dir.join("does-not-exist.tmp"), &dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&dst).unwrap(), b"initial");
        assert!(fs::metadata(&dst).unwrap().permissions().readonly());

        // Durable replacement clears Windows readonly cleanly and publishes new bytes atomically.
        replace_file_durably(&dst, b"updated-readonly").unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"updated-readonly");

        // Strict file/path sync succeeds on regular files and rejects directories/missing files.
        let f = fs::File::open(&dst).unwrap();
        #[cfg(unix)]
        sync_file_strict(&f).unwrap();
        drop(f);
        sync_path_strict(&dst).unwrap();
        assert_eq!(
            sync_path_strict(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            sync_path_strict(&dir.join("missing.bin"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );

        #[cfg(windows)]
        {
            if let Ok(meta) = fs::metadata(&dst) {
                let mut p = meta.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                p.set_readonly(false);
                let _ = fs::set_permissions(&dst, p);
            }
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rename_durably_atomically_replaces_existing_file_and_across_dirs() {
        let dir = scratch("rename_replace_existing");
        let src = dir.join("node.exe.new");
        let dst = dir.join("node.exe");

        // Replace an existing regular destination file without failing with AlreadyExists.
        fs::write(&dst, b"old-binary-v1").unwrap();
        fs::write(&src, b"new-binary-v2").unwrap();
        rename_durably(&src, &dst).unwrap();
        assert!(!src.exists(), "source must be moved away");
        assert_eq!(fs::read(&dst).unwrap(), b"new-binary-v2");
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("node.exe")]);

        // Cross-directory durable replacement syncs both parent directories and leaves dst intact.
        let sub = dir.join("staging");
        fs::create_dir(&sub).unwrap();
        let staged = sub.join("node.exe.v3");
        write_synced(&staged, b"new-binary-v3").unwrap();
        rename_durably(&staged, &dst).unwrap();
        assert!(!staged.exists());
        assert_eq!(fs::read(&dst).unwrap(), b"new-binary-v3");

        // Directory destination is rejected while preserving both source and directory contents.
        let keep_src = dir.join("keep-src.bin");
        fs::write(&keep_src, b"keep-src").unwrap();
        let inner = sub.join("stay.bin");
        fs::write(&inner, b"stay").unwrap();
        assert_eq!(
            rename_durably(&keep_src, &sub).unwrap_err().kind(),
            io::ErrorKind::IsADirectory
        );
        assert_eq!(fs::read(&keep_src).unwrap(), b"keep-src");
        assert_eq!(fs::read(&inner).unwrap(), b"stay");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn rename_durably_preserves_locked_target_and_exe_swap_handles_share_delete_rb1_high_02() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = scratch("win_locked_replace_rb1_high_02");
        let dst = dir.join("credit.wal");
        let src = dir.join("credit.wal.new");

        // 1. Generic `rename_durably` MUST fail closed and preserve `dst` (with zero `.aside.*`
        //    sibling created!) when `dst` is locked without delete/write sharing or held with
        //    `FILE_SHARE_READ | FILE_SHARE_DELETE`.
        fs::write(&dst, b"wal-v1").unwrap();
        write_synced(&src, b"wal-v2").unwrap();
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;

        let read_only_lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&dst)
            .unwrap();
        assert!(
            rename_durably(&src, &dst).is_err(),
            "generic rename_durably must fail closed on locked destination without moving it aside"
        );
        drop(read_only_lock);
        assert_eq!(fs::read(&dst).unwrap(), b"wal-v1");
        assert_eq!(fs::read(&src).unwrap(), b"wal-v2");
        for entry in fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name.to_string_lossy().contains(".aside."),
                "generic rename_durably must never create non-atomic .aside sibling: {name:?}"
            );
        }

        // Also verify hard-locked destination (`share_mode(0)`) preserves both `dst` and `src`.
        let hard_lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&dst)
            .unwrap();
        assert!(rename_durably(&src, &dst).is_err());
        drop(hard_lock);
        assert_eq!(fs::read(&dst).unwrap(), b"wal-v1");
        assert_eq!(fs::read(&src).unwrap(), b"wal-v2");

        // 2. Explicit `rename_running_executable_durably` handles a locked running executable
        //    held open with `FILE_SHARE_READ | FILE_SHARE_DELETE` (no write share).
        let exe_dst = dir.join("xcr-node.exe");
        let exe_src = dir.join("xcr-node.exe.new");
        fs::write(&exe_dst, b"running-exe-v1").unwrap();
        write_synced(&exe_src, b"updated-exe-v2").unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(&exe_dst)
            .unwrap();
        rename_running_executable_durably(&exe_src, &exe_dst).unwrap();
        assert!(!exe_src.exists());
        assert_eq!(fs::read(&exe_dst).unwrap(), b"updated-exe-v2");
        drop(held);

        // Hard-locked executable (no FILE_SHARE_DELETE): fails closed and preserves both files.
        let exe_src3 = dir.join("xcr-node.exe.v3");
        write_synced(&exe_src3, b"updated-exe-v3").unwrap();
        let hard_exe_lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&exe_dst)
            .unwrap();
        assert!(rename_running_executable_durably(&exe_src3, &exe_dst).is_err());
        drop(hard_exe_lock);
        assert_eq!(fs::read(&exe_dst).unwrap(), b"updated-exe-v2");
        assert_eq!(fs::read(&exe_src3).unwrap(), b"updated-exe-v3");

        // 3. Move-aside helper directly: verifies `.{base}.aside.<hex>` naming + atomic rollback
        //    when placing the replacement fails after moving `exe_dst` aside.
        let aside = rename_via_aside_windows(&exe_src3, &exe_dst).unwrap();
        assert!(
            aside
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".xcr-node.exe.aside.")
        );
        assert_eq!(fs::read(&exe_dst).unwrap(), b"updated-exe-v3");
        assert_eq!(fs::read(&aside).unwrap(), b"updated-exe-v2");
        fs::remove_file(&aside).unwrap();

        let missing = dir.join("never-created.new");
        let err = rename_via_aside_windows(&missing, &exe_dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            fs::read(&exe_dst).unwrap(),
            b"updated-exe-v3",
            "destination must be restored intact if placement fails after move-aside"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_synced_and_append_reject_directories_and_preserve_regular_writes_rb1_high_02() {
        let dir = scratch("write_append_regular_check");
        assert_eq!(
            write_synced(&dir, b"nope").unwrap_err().kind(),
            io::ErrorKind::IsADirectory
        );
        assert_eq!(
            append_synced_write_through(&dir, b"nope")
                .unwrap_err()
                .kind(),
            io::ErrorKind::IsADirectory
        );
        let file = dir.join("regular.bin");
        write_synced(&file, b"longer-initial-payload").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"longer-initial-payload");
        // Re-writing shorter content must truncate cleanly after post-open regular-file check.
        write_synced(&file, b"short").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"short");
        append_synced_write_through(&file, b"-tail").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"short-tail");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nofollow_helpers_read_write_regular_files_and_reject_dirs_and_oversized_reads_da_c1_5() {
        use std::io::Read;

        let dir = scratch("nofollow_regular_da_c1_5");
        let file = dir.join("state.wal");
        assert_eq!(
            is_symlink_or_reparse(&file).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!is_symlink_or_reparse(&dir).unwrap());

        // `open_or_create_rw_nofollow` creates regular file, writes without truncating on reopen.
        {
            let mut f = open_or_create_rw_nofollow(&file).unwrap();
            f.write_all(b"XCRWAL02-payload").unwrap();
            f.sync_all().unwrap();
        }
        assert!(!is_symlink_or_reparse(&file).unwrap());

        // `open_regular_nofollow` and `read_regular_nofollow` read regular files cleanly.
        {
            let mut f = open_regular_nofollow(&file).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"XCRWAL02-payload");
        }
        assert_eq!(
            read_regular_nofollow(&file, 64).unwrap(),
            b"XCRWAL02-payload"
        );
        assert_eq!(
            read_regular_nofollow(&file, 4).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // `open_rw_nofollow` opens existing regular file read+write without truncating.
        {
            let mut f = open_rw_nofollow(&file).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"XCRWAL02-payload");
            f.write_all(b"-more").unwrap();
            f.sync_all().unwrap();
        }
        assert_eq!(
            read_regular_nofollow(&file, 64).unwrap(),
            b"XCRWAL02-payload-more"
        );

        // Directories are rejected across all three nofollow helpers.
        assert_eq!(
            open_regular_nofollow(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_rw_nofollow(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_or_create_rw_nofollow(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_helpers_refuse_unix_symlinks_da_c1_5() {
        let dir = scratch("nofollow_unix_symlink_da_c1_5");
        let real = dir.join("real.wal");
        let link = dir.join("link.wal");
        let broken = dir.join("broken.wal");
        fs::write(&real, b"real-wal-bytes").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::os::unix::fs::symlink(dir.join("nonexistent"), &broken).unwrap();

        assert!(is_symlink_or_reparse(&link).unwrap());
        assert!(is_symlink_or_reparse(&broken).unwrap());
        assert_eq!(
            open_regular_nofollow(&link).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_rw_nofollow(&link).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_or_create_rw_nofollow(&link).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_or_create_rw_nofollow(&broken).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            read_regular_nofollow(&link, 1024).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(fs::read(&real).unwrap(), b"real-wal-bytes");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn nofollow_helpers_refuse_windows_ntfs_junction_da_c1_5() {
        let dir = scratch("nofollow_win_junction_da_c1_5");
        let real_dir = dir.join("real_target");
        let junction = dir.join("ntfs_junction");
        fs::create_dir(&real_dir).unwrap();
        fs::write(real_dir.join("secret.txt"), b"do-not-follow").unwrap();

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &real_dir.to_string_lossy(),
            ])
            .status()
            .expect("invoke cmd /C mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");

        assert!(
            is_symlink_or_reparse(&junction).unwrap(),
            "NTFS junction must be detected as a reparse point"
        );
        assert!(
            !is_symlink_or_reparse(&real_dir).unwrap(),
            "normal directory must not be flagged as a reparse point"
        );
        assert_eq!(
            open_regular_nofollow(&junction).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_rw_nofollow(&junction).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_or_create_rw_nofollow(&junction).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            read_regular_nofollow(&junction, 1024).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        // `recover_backup_if_missing` also refuses a junction at either `backup` or `target`.
        let regular_target = dir.join("credit.wal");
        assert_eq!(
            recover_backup_if_missing(&regular_target, &junction, 8)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let valid_bak = dir.join("credit.wal.bak");
        fs::write(&valid_bak, b"XCRWAL02-backup").unwrap();
        assert_eq!(
            recover_backup_if_missing(&junction, &valid_bak, 8)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // Remove junction entry cleanly before deleting `dir`.
        let _ = fs::remove_dir(&junction);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn windows_mid_swap_bak_crash_recovery_matrix_da_c1_tg4() {
        let dir = scratch("mid_swap_bak_matrix_tg4");
        let target = dir.join("credit.wal");
        let bak = dir.join("credit.wal.bak");
        let min_magic_len = 8u64;

        // Case 1: Crash BEFORE moving target -> .bak (target intact, no .bak, leftover .tmp).
        fs::write(&target, b"XCRWAL02-old-v1").unwrap();
        let stale_tmp = unique_sibling_tmp_path(&target);
        fs::write(&stale_tmp, b"XCRWAL02-half-new").unwrap();
        assert!(!recover_backup_if_missing(&target, &bak, min_magic_len).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"XCRWAL02-old-v1");
        let _ = fs::remove_file(&stale_tmp);

        // Case 2: Crash AFTER moving target -> .bak and BEFORE moving tmp -> target
        // (`target` absent, `.bak` holds valid old WAL -> MUST restore `.bak -> target`).
        fs::rename(&target, &bak).unwrap();
        assert!(!target.exists() && bak.exists());
        assert!(recover_backup_if_missing(&target, &bak, min_magic_len).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"XCRWAL02-old-v1");
        assert!(!bak.exists());

        // Case 3: Crash leaving a 0-byte `target` while `.bak` holds valid old WAL
        // (-> MUST restore `.bak -> target` instead of booting empty Genesis).
        fs::rename(&target, &bak).unwrap();
        fs::write(&target, b"").unwrap();
        assert_eq!(fs::metadata(&target).unwrap().len(), 0);
        assert!(recover_backup_if_missing(&target, &bak, min_magic_len).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"XCRWAL02-old-v1");
        assert!(!bak.exists());

        // Case 4: Crash AFTER moving tmp -> target and BEFORE unlinking `.bak`
        // (both valid -> MUST keep new `target` and remove stale `.bak`).
        fs::write(&bak, b"XCRWAL02-old-v1").unwrap();
        fs::write(&target, b"XCRWAL02-new-v2-committed").unwrap();
        assert!(!recover_backup_if_missing(&target, &bak, min_magic_len).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"XCRWAL02-new-v2-committed");
        assert!(!bak.exists());

        // Case 5: Read-only 0-byte `target` with valid `.bak` -> restores cleanly on Windows/Unix.
        fs::write(&bak, b"XCRWAL02-readonly-bak").unwrap();
        fs::write(&target, b"").unwrap();
        let mut perms = fs::metadata(&target).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&target, perms).unwrap();
        assert!(recover_backup_if_missing(&target, &bak, min_magic_len).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"XCRWAL02-readonly-bak");
        assert!(!bak.exists());

        // Case 6: Truncated/corrupt `.bak` (< min_valid_len) while `target` is absent
        // (-> MUST NOT restore invalid short `.bak` over `target`).
        fs::remove_file(&target).unwrap();
        fs::write(&bak, b"XCR").unwrap();
        assert!(!recover_backup_if_missing(&target, &bak, min_magic_len).unwrap());
        assert!(!target.exists());
        assert!(bak.exists());

        // Case 7: Non-empty truncated `target` (< min_valid_len) with valid `.bak`
        // (-> MUST NOT silently clobber non-empty target bytes).
        fs::write(&bak, b"XCRWAL02-valid-bak").unwrap();
        fs::write(&target, b"XCR!").unwrap();
        assert!(!recover_backup_if_missing(&target, &bak, min_magic_len).unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"XCR!");
        assert!(bak.exists());

        fs::remove_dir_all(&dir).unwrap();
    }
}

mod release_probe;

pub use release_probe::release_probe;
