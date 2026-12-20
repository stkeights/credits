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

//! Files and folders that only the current OS user can open, for local secrets: the node's
//! admin cookie, and any other secret a Credits program keeps in a file.
//!
//! - [`write_owner_only_file`] writes a secret so that it is private from the moment the file
//!   exists, and replaces whatever was at the path (a link included) instead of writing into it.
//! - [`read_owner_only_file`] reads a secret only if the file is still private: a regular file,
//!   not reached through a link, owned by this user, and open to no one else.
//! - [`create_owner_only_dir`] and [`ensure_owner_only_dir`] make folders the same way.
//! - [`is_owner_only`] answers the question for any file or folder.
//!
//! **Unix:** private means mode `0600` (folders `0700`), set in the system call that creates
//! the file, and owned by this process's effective user.
//!
//! **Windows:** private means a *protected* access-control list (one that inherits nothing from
//! the folder above) that grants access to this user and to `SYSTEM` (the operating system
//! itself, which can read every file anyway) and to no one else, with this user as the owner.
//! Files and folders are created with that list in the call that creates them
//! (`CreateFileW` / `CreateDirectoryW`), so there is no moment when the folder's inherited
//! permissions apply. The standard library cannot do this, so the few Windows calls it takes
//! live in one small module, the only place in this crate allowed to use `unsafe`.
//!
//! On any other platform nothing counts as private: secrets are written, but never read back.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_acl;

/// Default maximum size (16 MiB) read by [`read_owner_only_file`].
pub const DEFAULT_MAX_OWNER_ONLY_FILE_BYTES: usize = 16 * 1024 * 1024;

fn refuse(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} {why}", path.display()),
    )
}

/// The folder that holds `path` (the current folder for a bare file name).
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Platform `O_NOFOLLOW` flag for `OpenOptionsExt::custom_flags` on Unix.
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
            target_arch = "powerpc64"
        )
    ))]
    {
        Some(0x8000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        Some(0x20000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}

/// Platform `O_NONBLOCK` flag for `OpenOptionsExt::custom_flags` on Unix so opening a path that
/// was raced with a FIFO never hangs.
#[cfg(unix)]
const fn unix_o_nonblock() -> Option<i32> {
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
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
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
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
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
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}

#[cfg(unix)]
const fn unix_private_open_flags() -> Option<i32> {
    match (unix_o_nofollow(), unix_o_nonblock()) {
        (Some(nf), Some(nb)) => Some(nf | nb),
        (Some(nf), None) => Some(nf),
        (None, Some(nb)) => Some(nb),
        (None, None) => None,
    }
}

fn is_shared_or_root_dir(dir: &Path) -> bool {
    if dir == Path::new(".") || dir == Path::new("..") || dir.parent().is_none() {
        return true;
    }
    if dir == std::env::temp_dir() {
        return true;
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Some(val) = std::env::var_os(var)
            && Path::new(&val) == dir
        {
            return true;
        }
    }
    false
}

/// Creates a single missing directory with owner-only permissions.
fn create_single_owner_only_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(windows)]
    {
        windows_acl::create_dir(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(dir)
    }
}

/// Creates only missing ancestor directories with owner-only permissions, stopping as soon as an
/// already-existing directory is reached (never mutating shared system ancestors).
fn create_missing_owner_only_ancestors(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_dir() || (meta.file_type().is_symlink() && dir.is_dir()) {
                return Ok(());
            }
            return Err(refuse(dir, "is not a directory"));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        create_missing_owner_only_ancestors(parent)?;
    }
    match create_single_owner_only_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

/// Verifies an already-existing target directory is a real directory (never a symlink), owned by
/// this user, and restricted to owner-only permissions (`0700` on Unix, protected ACL on Windows),
/// hardening it if this user owns it with looser permissions.
fn verify_or_harden_existing_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(refuse(dir, "is a symbolic link"));
    }
    if !meta.file_type().is_dir() {
        return Err(refuse(dir, "is not a directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != current_uid()? {
            return Err(refuse(dir, "belongs to another user"));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            restrict_own_dir(dir)?;
        }
        if !is_owner_only(dir) {
            return Err(refuse(dir, "is open to other users"));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        if !is_owner_only(dir) {
            restrict_own_dir(dir)?;
            if !is_owner_only(dir) {
                return Err(refuse(dir, "is open to other users"));
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(())
    }
}

/// Creates `dir` and any missing parents. Every missing folder this creates is private to this
/// user from the moment it exists; if `dir` already exists, it must be a real directory (not a
/// symbolic link) owned by this user, and loose permissions are restricted to owner-only (`0700`
/// on Unix, protected owner-only ACL on Windows).
pub fn create_owner_only_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
            {
                create_missing_owner_only_ancestors(parent)?;
            }
            match create_single_owner_only_dir(dir) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(e) => return Err(e),
    }
    verify_or_harden_existing_dir(dir)
}

/// Makes sure `dir` is a folder only this user can use, creating it if need be: a real folder
/// (not a link), owned by this user, open to no one else. A folder this user owns that others
/// can use is closed to them first; any other folder is refused.
///
/// Use it for a folder with a predictable name, where someone else could have made it first and
/// waited for a secret to be written into it.
pub fn ensure_owner_only_dir(dir: &Path) -> io::Result<()> {
    create_owner_only_dir(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(refuse(dir, "is a symbolic link"));
    }
    if !meta.file_type().is_dir() {
        return Err(refuse(dir, "is not a directory"));
    }
    if is_owner_only(dir) {
        return Ok(());
    }
    restrict_own_dir(dir)?;
    if !is_owner_only(dir) {
        return Err(refuse(dir, "is open to other users"));
    }
    Ok(())
}

/// Closes the folder `dir` to everyone but this user, if this user owns it. Only the owner can
/// change who may use a folder, so this fails for a folder someone else made open to us.
#[cfg(unix)]
fn restrict_own_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let before = fs::symlink_metadata(dir)?;
    if before.file_type().is_symlink() {
        return Err(refuse(dir, "is a symbolic link"));
    }
    if !before.file_type().is_dir() {
        return Err(refuse(dir, "is not a directory"));
    }
    let uid = current_uid()?;
    if before.uid() != uid {
        return Err(refuse(dir, "belongs to another user"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    if let Some(flags) = unix_private_open_flags() {
        opts.custom_flags(flags);
    }
    let handle = opts.open(dir)?;
    let opened = handle.metadata()?;
    if !opened.file_type().is_dir() {
        return Err(refuse(dir, "is not a directory"));
    }
    if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
        return Err(refuse(dir, "changed while it was being opened"));
    }
    if opened.uid() != uid {
        return Err(refuse(dir, "belongs to another user"));
    }
    handle.set_permissions(fs::Permissions::from_mode(0o700))?;
    let after = fs::symlink_metadata(dir)?;
    if after.file_type().is_symlink()
        || !after.file_type().is_dir()
        || (after.dev(), after.ino()) != (opened.dev(), opened.ino())
    {
        return Err(refuse(dir, "changed while restricting permissions"));
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_own_dir(dir: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let handle = OpenOptions::new()
        .access_mode(
            windows_acl::FILE_READ_ATTRIBUTES
                | windows_acl::READ_CONTROL
                | windows_acl::WRITE_DAC
                | windows_acl::WRITE_OWNER,
        )
        .custom_flags(
            windows_acl::FILE_FLAG_BACKUP_SEMANTICS | windows_acl::FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .open(dir)?;
    if !handle.metadata()?.file_type().is_dir() {
        return Err(refuse(dir, "is not a directory"));
    }
    if !windows_acl::is_ours(&handle)? {
        return Err(refuse(dir, "belongs to another user"));
    }
    windows_acl::protect_dir(&handle)
}

#[cfg(not(any(unix, windows)))]
fn restrict_own_dir(dir: &Path) -> io::Result<()> {
    Err(refuse(dir, "cannot be made private on this platform"))
}

/// Writes `contents` to `path` so that the secret is never readable by another user, not even
/// for a moment, and never lands in a file someone else prepared.
///
/// Missing folders are created private ([`create_owner_only_dir`]). The bytes go into a new
/// file beside `path`, created exclusively and private in the call that creates it (`0600` on
/// Unix, a protected owner-only access-control list on Windows), which is then renamed over
/// `path` and the folder synced ([`xcr_durable_fs::rename_durably`]). Creating exclusively means
/// an existing file is never opened, so nothing written here can end up in a file another user
/// owns or holds open, or behind a link they planted; the rename replaces whatever was at
/// `path` (a link included) instead of writing through it. A reader sees the old file or the
/// complete new one, never a part.
pub fn write_owner_only_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let dir = parent_of(path);
    if let Some(explicit_parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !is_shared_or_root_dir(explicit_parent) {
            create_owner_only_dir(explicit_parent)?;
        } else if !explicit_parent.is_dir() {
            return Err(refuse(explicit_parent, "is not a directory"));
        }
    }

    let mut last_err = None;
    let mut created = None;
    for _ in 0..8 {
        let mut nonce = [0u8; 16];
        xcr_crypto::os_random_fill(&mut nonce);
        let hi = u64::from_le_bytes(nonce[..8].try_into().expect("8 bytes"));
        let lo = u64::from_le_bytes(nonce[8..].try_into().expect("8 bytes"));
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".{hi:016x}{lo:016x}.tmp"));
        let tmp = dir.join(tmp_name);
        match create_new_owner_only_file(&tmp) {
            Ok(f) => {
                created = Some((f, tmp));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    let (mut f, tmp) = created.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary file",
            )
        })
    })?;

    let written = (|| {
        f.write_all(contents)?;
        f.sync_all()?;
        drop(f);
        xcr_durable_fs::rename_durably(&tmp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Opens (or creates owner-only if missing) a persistent regular lock file for kernel OS locking
/// (`File::lock`), refusing symbolic links and non-regular files.
///
/// The returned handle uses standard shared open mode so concurrent threads/processes can open
/// the same persistent lock inode and serialize via OS kernel file locks (`File::lock`).
pub fn open_or_create_lock_file(path: &Path) -> io::Result<File> {
    let _name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    if let Some(explicit_parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !is_shared_or_root_dir(explicit_parent) {
            create_owner_only_dir(explicit_parent)?;
        } else if !explicit_parent.is_dir() {
            return Err(refuse(explicit_parent, "is not a directory"));
        }
    }

    if let Err(e) = fs::symlink_metadata(path) {
        if e.kind() == io::ErrorKind::NotFound {
            match create_new_owner_only_file(path) {
                Ok(created) => drop(created),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        } else {
            return Err(e);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let seen = fs::symlink_metadata(path)?;
        if seen.file_type().is_symlink() || !seen.file_type().is_file() {
            return Err(refuse(path, "is not a regular file"));
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if let Some(flags) = unix_private_open_flags() {
            opts.custom_flags(flags);
        }
        let f = opts.open(path)?;
        let opened = f.metadata()?;
        if !opened.file_type().is_file() {
            return Err(refuse(path, "is not a regular file"));
        }
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(refuse(path, "changed while it was being opened"));
        }
        if opened.uid() != current_uid()? {
            return Err(refuse(path, "belongs to another user"));
        }
        Ok(f)
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Brief retry in case another process is closing its exclusive `create_new` handle.
        const ERROR_SHARING_VIOLATION: i32 = 32;
        for attempt in 0..50 {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(windows_acl::FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
            {
                Ok(f) => {
                    if !f.metadata()?.file_type().is_file() {
                        return Err(refuse(path, "is not a regular file"));
                    }
                    return Ok(f);
                }
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) && attempt < 49 => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("loop returns on final attempt")
    }

    #[cfg(not(any(unix, windows)))]
    {
        let seen = fs::symlink_metadata(path)?;
        if seen.file_type().is_symlink() || !seen.file_type().is_file() {
            return Err(refuse(path, "is not a regular file"));
        }
        let f = OpenOptions::new().read(true).write(true).open(path)?;
        if !f.metadata()?.file_type().is_file() {
            return Err(refuse(path, "is not a regular file"));
        }
        Ok(f)
    }
}

/// Creates the new file `path`, failing if anything is already there, private from the start.
#[cfg(unix)]
pub fn create_new_owner_only_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // The mode given at creation is reduced by the umask, never widened; this makes it exactly
    // 0600 whatever the umask, before any byte is written.
    if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(f)
}

#[cfg(windows)]
pub fn create_new_owner_only_file(path: &Path) -> io::Result<File> {
    windows_acl::create_new_file(path)
}

#[cfg(not(any(unix, windows)))]
pub fn create_new_owner_only_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

/// Reads the file at `path` only if it is private: a regular file reached without following a
/// link, owned by this user and open to no one else (see the module documentation), capped at
/// [`DEFAULT_MAX_OWNER_ONLY_FILE_BYTES`] (16 MiB). Anything else is refused with
/// [`io::ErrorKind::PermissionDenied`] (or [`io::ErrorKind::InvalidData`] if oversized): a secret
/// others could read may already be known to them, and one in a file someone else controls may be
/// theirs.
///
/// The checks are made on the file actually opened, not on the path before opening it, so the
/// file cannot be swapped between the check and the read.
pub fn read_owner_only_file(path: &Path) -> io::Result<Vec<u8>> {
    read_owner_only_file_capped(path, DEFAULT_MAX_OWNER_ONLY_FILE_BYTES)
}

/// Like [`read_owner_only_file`], enforcing an explicit maximum byte cap (`max_bytes`) via a
/// bounded stream read so an unexpectedly huge file cannot exhaust memory.
pub fn read_owner_only_file_capped(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let f = open_private_file(path)?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut out = Vec::new();
    f.take(limit).read_to_end(&mut out)?;
    if out.len() > max_bytes {
        crate::wipe_vec(&mut out);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} exceeds maximum size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(out)
}

#[cfg(unix)]
pub(crate) fn open_private_file_ro(path: &Path) -> io::Result<File> {
    open_private_file(path)
}

#[cfg(unix)]
pub(crate) fn open_private_file_rw(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let seen = fs::symlink_metadata(path)?;
    if seen.file_type().is_symlink() || !seen.file_type().is_file() {
        return Err(refuse(path, "is not a regular file"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    if let Some(flags) = unix_private_open_flags() {
        opts.custom_flags(flags);
    }
    let f = opts.open(path)?;
    let opened = f.metadata()?;
    if !opened.file_type().is_file() {
        return Err(refuse(path, "is not a regular file"));
    }
    if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
        return Err(refuse(path, "changed while it was being opened"));
    }
    if opened.uid() != current_uid()? {
        return Err(refuse(path, "belongs to another user"));
    }
    if opened.permissions().mode() & 0o077 != 0 {
        return Err(refuse(path, "is open to other users"));
    }
    Ok(f)
}

#[cfg(unix)]
fn open_private_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let seen = fs::symlink_metadata(path)?;
    if seen.file_type().is_symlink() || !seen.file_type().is_file() {
        return Err(refuse(path, "is not a regular file"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    if let Some(flags) = unix_private_open_flags() {
        opts.custom_flags(flags);
    }
    let f = opts.open(path)?;
    let opened = f.metadata()?;
    if !opened.file_type().is_file() {
        return Err(refuse(path, "is not a regular file"));
    }
    // The path named a regular file a moment ago; this is that same file, not a link or another
    // file put in its place since.
    if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
        return Err(refuse(path, "changed while it was being opened"));
    }
    if opened.uid() != current_uid()? {
        return Err(refuse(path, "belongs to another user"));
    }
    if opened.permissions().mode() & 0o077 != 0 {
        return Err(refuse(path, "is open to other users"));
    }
    Ok(f)
}

#[cfg(windows)]
pub(crate) fn open_private_file_ro(path: &Path) -> io::Result<File> {
    open_private_file(path)
}

#[cfg(windows)]
pub(crate) fn open_private_file_rw(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(windows_acl::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(refuse(path, "is not a regular file"));
    }
    if !windows_acl::is_owner_only(&f)? {
        return Err(refuse(
            path,
            "is open to other users or belongs to another user",
        ));
    }
    Ok(f)
}

#[cfg(windows)]
fn open_private_file(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // Opens a link itself rather than what it points to, so it is seen and refused below.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(windows_acl::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(refuse(path, "is not a regular file"));
    }
    if !windows_acl::is_owner_only(&f)? {
        return Err(refuse(
            path,
            "is open to other users or belongs to another user",
        ));
    }
    Ok(f)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_private_file_ro(path: &Path) -> io::Result<File> {
    open_private_file(path)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_private_file_rw(path: &Path) -> io::Result<File> {
    open_private_file(path)
}

#[cfg(not(any(unix, windows)))]
fn open_private_file(path: &Path) -> io::Result<File> {
    Err(refuse(
        path,
        "cannot be checked for privacy on this platform",
    ))
}

/// `true` if `path` is a regular file or a folder, not a link, owned by this user and open to
/// no one else (see the module documentation). `false` if it is not, or cannot be checked.
pub fn is_owner_only(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let kind = meta.file_type();
    if !(kind.is_file() || kind.is_dir()) {
        return false;
    }
    meta_is_owner_only(path, &meta).unwrap_or(false)
}

#[cfg(unix)]
fn meta_is_owner_only(_path: &Path, meta: &fs::Metadata) -> io::Result<bool> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    Ok(meta.uid() == current_uid()? && meta.permissions().mode() & 0o077 == 0)
}

#[cfg(windows)]
fn meta_is_owner_only(path: &Path, meta: &fs::Metadata) -> io::Result<bool> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut flags = windows_acl::FILE_FLAG_OPEN_REPARSE_POINT;
    if meta.is_dir() {
        flags |= windows_acl::FILE_FLAG_BACKUP_SEMANTICS;
    }
    let f = OpenOptions::new()
        .access_mode(windows_acl::FILE_READ_ATTRIBUTES | windows_acl::READ_CONTROL)
        .custom_flags(flags)
        .open(path)?;
    let kind = f.metadata()?.file_type();
    if !(kind.is_file() || kind.is_dir()) {
        return Ok(false);
    }
    windows_acl::is_owner_only(&f)
}

#[cfg(not(any(unix, windows)))]
fn meta_is_owner_only(_path: &Path, _meta: &fs::Metadata) -> io::Result<bool> {
    Ok(false)
}

/// Parses the effective UID (second column of the `Uid:` line) from Linux `/proc/self/status`.
#[allow(dead_code)]
fn parse_proc_status_euid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let _real = cols.next()?;
            let effective = cols.next()?;
            return effective.parse::<u32>().ok();
        }
    }
    None
}

/// Resolves this process's effective user id once without `unsafe`: reads Linux
/// `/proc/self/status` when available (zero pipe FDs), falling back to a single `io::pipe()`
/// metadata query on other Unix platforms.
#[cfg(unix)]
fn resolve_current_uid() -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    if let Ok(status) = fs::read_to_string("/proc/self/status")
        && let Some(euid) = parse_proc_status_euid(&status)
    {
        return Ok(euid);
    }
    use std::os::unix::fs::MetadataExt;
    let (reader, _writer) = io::pipe()?;
    Ok(File::from(std::os::fd::OwnedFd::from(reader))
        .metadata()?
        .uid())
}

/// This process's effective user id, cached for the lifetime of the process (`[S5-M3]`) so
/// repeated owner-only file checks never churn OS pipe FDs or hit `EMFILE` under tight
/// `RLIMIT_NOFILE`.
#[cfg(unix)]
fn current_uid() -> io::Result<u32> {
    static CACHED_UID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Ok(uid);
    }
    let uid = resolve_current_uid()?;
    let _ = CACHED_UID.set(uid);
    Ok(uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_owner_only_{name}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A plain file as the standard library writes it: on Unix opened to everyone for reading,
    /// whatever the umask; on Windows with the permissions it inherits from its folder.
    fn plain_file(path: &Path, contents: &[u8]) {
        fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[test]
    fn a_written_secret_is_private_and_reads_back() {
        let dir = scratch("write");
        let path = dir.join("nested").join("deeper").join("secret.token");
        write_owner_only_file(&path, b"s3cret").unwrap();
        assert!(is_owner_only(&path));
        assert!(is_owner_only(path.parent().unwrap()));
        assert!(is_owner_only(&dir.join("nested")));
        assert_eq!(read_owner_only_file(&path).unwrap(), b"s3cret");
        // Replacing it keeps it private and leaves nothing else behind.
        write_owner_only_file(&path, b"next").unwrap();
        assert_eq!(read_owner_only_file(&path).unwrap(), b"next");
        let names: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("secret.token")]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_others_can_open_is_not_read() {
        let dir = scratch("open");
        let path = dir.join("secret.token");
        plain_file(&path, b"known to others");
        assert!(!is_owner_only(&path));
        let err = read_owner_only_file(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        // Writing replaces it with a private file.
        write_owner_only_file(&path, b"fresh").unwrap();
        assert_eq!(read_owner_only_file(&path).unwrap(), b"fresh");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_this_user_owns_is_closed_to_others() {
        let dir = scratch("dir");
        let loose = dir.join("loose");
        fs::create_dir(&loose).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
        }
        assert!(!is_owner_only(&loose));
        ensure_owner_only_dir(&loose).unwrap();
        assert!(is_owner_only(&loose));

        let fresh = dir.join("fresh");
        ensure_owner_only_dir(&fresh).unwrap();
        assert!(is_owner_only(&fresh));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_never_followed() {
        let dir = scratch("link");
        let target = dir.join("target");
        write_owner_only_file(&target, b"private").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!is_owner_only(&link));
        assert!(read_owner_only_file(&link).is_err());

        let real_dir = dir.join("real");
        ensure_owner_only_dir(&real_dir).unwrap();
        let dir_link = dir.join("dir_link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        assert!(ensure_owner_only_dir(&dir_link).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn the_current_user_owns_what_it_creates() {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch("uid");
        let path = dir.join("mine");
        fs::write(&path, b"x").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().uid(), current_uid().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_owner_only_dir_hardens_loose_dir_and_rejects_file_or_link() {
        let dir = scratch("create_harden");
        let loose = dir.join("loose");
        fs::create_dir(&loose).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
        }
        assert!(!is_owner_only(&loose));
        create_owner_only_dir(&loose).unwrap();
        assert!(is_owner_only(&loose));

        // Regular file at directory path must be refused.
        let file = dir.join("not_a_dir");
        fs::write(&file, b"hi").unwrap();
        let err = create_owner_only_dir(&file).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        #[cfg(unix)]
        {
            let real = dir.join("real");
            create_owner_only_dir(&real).unwrap();
            let link = dir.join("link_dir");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = create_owner_only_dir(&link).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_owner_only_file_capped_enforces_exact_byte_limit() {
        let dir = scratch("capped");
        let path = dir.join("payload.bin");
        write_owner_only_file(&path, &[0x42; 64]).unwrap();
        assert_eq!(read_owner_only_file_capped(&path, 64).unwrap().len(), 64);
        let err = read_owner_only_file_capped(&path, 63).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_or_create_lock_file_supports_os_exclusive_lock_and_refuses_dir() {
        let dir = scratch("lockfile");
        let lock = dir.join("test.lock");
        let f1 = open_or_create_lock_file(&lock).unwrap();
        assert!(is_owner_only(&lock));
        f1.lock().unwrap();
        let f2 = open_or_create_lock_file(&lock).unwrap();
        assert!(f2.try_lock().is_err());
        f1.unlock().unwrap();
        f2.try_lock().unwrap();
        f2.unlock().unwrap();

        let err = open_or_create_lock_file(&dir).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_proc_status_euid_extracts_effective_uid() {
        let sample = "Name:\txcr-node\nUmask:\t0077\nState:\tR (running)\nUid:\t1000\t1001\t1001\t1001\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_proc_status_euid(sample), Some(1001));
        assert_eq!(parse_proc_status_euid("Uid:\t0\t0\t0\t0\n"), Some(0));
        assert_eq!(parse_proc_status_euid("Uid:\t1000\n"), None);
        assert_eq!(parse_proc_status_euid("NoUidLineHere\n"), None);
    }

    /// `unsafe` is denied in this crate and allowed only on the Windows module: nothing else may
    /// use it, and only its declaration says so. (The volatile wipe is `xcr-os-rng`'s.)
    #[test]
    fn unsafe_code_stays_in_the_windows_module() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![src.clone()];
        let mut seen = 0;
        while let Some(path) = files.pop() {
            if path.is_dir() {
                files.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            let name = path.file_name().unwrap().to_str().unwrap();
            seen += 1;
            let allows = text.matches("allow(unsafe_code)").count();
            match name {
                "owner_only.rs" => {
                    assert_eq!(allows, 2, "the module declaration (and this test) only")
                }
                _ => assert_eq!(allows, 0, "{name} allows unsafe code"),
            }
            if name != "windows_acl.rs" {
                assert!(!text.contains(concat!("unsafe", " {")), "{name} has unsafe");
                assert!(!text.contains(concat!("unsafe", " extern")), "{name}");
            }
        }
        assert!(seen > 3);
        let manifest =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
        assert!(manifest.contains("unsafe_code = \"deny\""));
    }
}
