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

//! The Windows calls behind [`super`]: creating files and folders with an owner-only
//! access-control list, and checking one. The only `unsafe` code in `xcr-secrets`.
//!
//! The list is written in SDDL and turned into a security descriptor by Windows itself:
//! `O:<user>D:P(A;;FA;;;<user>)(A;;FA;;;SY)`, that is: owned by the current user, a protected
//! list (nothing inherited from the folder above), full access for the current user and for
//! `SYSTEM`, and nothing for anyone else. Folders add `OICI` so files made inside inherit the
//! same two entries. The current user is the user of this process's token.
//!
//! Only the handful of declarations needed are written out here, by hand, from the Windows SDK
//! headers (`winbase.h`, `fileapi.h`, `securitybaseapi.h`, `sddl.h`, `aclapi.h`, `winnt.h`):
//! this workspace takes no outside crates.

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

type Bool = i32;
type Handle = *mut c_void;
type Psid = *mut c_void;
type SecurityDescriptor = *mut c_void;

/// `SECURITY_ATTRIBUTES`.
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct SecurityAttributes {
    length: u32,
    security_descriptor: SecurityDescriptor,
    inherit_handle: Bool,
}

/// `ACL` (the header of an access-control list; the entries follow it).
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct Acl {
    revision: u8,
    sbz1: u8,
    size: u16,
    ace_count: u16,
    sbz2: u16,
}

/// `ACE_HEADER`.
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[derive(Clone, Copy)]
#[repr(C)]
struct AceHeader {
    ace_type: u8,
    flags: u8,
    size: u16,
}

/// `ACCESS_ALLOWED_ACE` / `ACCESS_DENIED_ACE`: the header, the access mask, then the SID, which
/// starts where `sid_start` is.
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct AccessAce {
    header: AceHeader,
    mask: u32,
    sid_start: u32,
}

/// `SID_AND_ATTRIBUTES`, the start of `TOKEN_USER`.
#[allow(dead_code)] // Layout shared with Windows: not every field is read here.
#[repr(C)]
struct SidAndAttributes {
    sid: Psid,
    attributes: u32,
}

const TOKEN_QUERY: u32 = 0x0008;
/// `TOKEN_INFORMATION_CLASS::TokenUser`.
const TOKEN_USER: u32 = 1;
/// `TOKEN_INFORMATION_CLASS::TokenOwner`.
const TOKEN_OWNER: u32 = 4;
const SDDL_REVISION_1: u32 = 1;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
const CREATE_NEW: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
/// `SE_OBJECT_TYPE::SE_FILE_OBJECT`.
const SE_FILE_OBJECT: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const SE_DACL_PROTECTED: u16 = 0x1000;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// `WELL_KNOWN_SID_TYPE::WinLocalSystemSid`.
const WIN_LOCAL_SYSTEM_SID: u32 = 22;

/// Needed to read a handle's metadata (`File::metadata`).
pub(super) const FILE_READ_ATTRIBUTES: u32 = 0x0080;
pub(super) const READ_CONTROL: u32 = 0x0002_0000;
pub(super) const WRITE_DAC: u32 = 0x0004_0000;
pub(super) const WRITE_OWNER: u32 = 0x0008_0000;
pub(super) const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
pub(super) const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share_mode: u32,
        attributes: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn MoveFileExW(existing_name: *const u16, new_name: *const u16, flags: u32) -> Bool;
    fn FlushFileBuffers(file: Handle) -> Bool;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn SetFileAttributesW(name: *const u16, attrs: u32) -> Bool;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> Bool;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        info_len: u32,
        return_len: *mut u32,
    ) -> Bool;
    fn ConvertSidToStringSidW(sid: Psid, text: *mut *mut u16) -> Bool;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut SecurityDescriptor,
        descriptor_len: *mut u32,
    ) -> Bool;
    fn GetSecurityDescriptorControl(
        descriptor: SecurityDescriptor,
        control: *mut u16,
        revision: *mut u32,
    ) -> Bool;
    fn GetSecurityDescriptorDacl(
        descriptor: SecurityDescriptor,
        present: *mut Bool,
        dacl: *mut *mut Acl,
        defaulted: *mut Bool,
    ) -> Bool;
    fn GetSecurityInfo(
        handle: Handle,
        object_type: u32,
        info: u32,
        owner: *mut Psid,
        group: *mut Psid,
        dacl: *mut *mut Acl,
        sacl: *mut *mut Acl,
        descriptor: *mut SecurityDescriptor,
    ) -> u32;
    fn SetSecurityInfo(
        handle: Handle,
        object_type: u32,
        info: u32,
        owner: Psid,
        group: Psid,
        dacl: *const Acl,
        sacl: *const Acl,
    ) -> u32;
    fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut c_void) -> Bool;
    fn EqualSid(a: Psid, b: Psid) -> Bool;
    fn IsValidSid(sid: Psid) -> Bool;
    fn IsWellKnownSid(sid: Psid, kind: u32) -> Bool;
}

/// Memory Windows allocated for us with `LocalAlloc`, freed on drop.
struct LocalMem(*mut c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a Windows call documented to allocate it with
            // `LocalAlloc` and to leave freeing it to the caller, and it is freed only here.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn check(ok: Bool) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `path` as a NUL-terminated UTF-16 string.
fn wide(path: &std::ffi::OsStr) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = path.encode_wide().collect();
    if out.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a NUL character",
        ));
    }
    out.push(0);
    Ok(out)
}

/// The user this process runs as (its token's `TOKEN_USER`), and the owner its token gives
/// to new objects by default (`TOKEN_OWNER`): the user, or for an elevated administrator the
/// `Administrators` group.
struct CurrentUser {
    /// The `TOKEN_USER` structure and the SID it points into, as Windows wrote them. `u64`s so
    /// the buffer is aligned for the pointer at its start.
    buf: Vec<u64>,
    /// The `TOKEN_OWNER` structure (a single SID pointer) and that SID, the same way.
    default_owner: Vec<u64>,
}

/// Returns `true` if `meta` carries Windows `FILE_ATTRIBUTE_REPARSE_POINT` (symlinks,
/// directory junctions, mount points, or other NTFS reparse redirects).
pub(super) fn is_reparse_point(meta: &fs::Metadata) -> bool {
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn verify_regular_non_reparse_file(file: &File, path: &Path) -> io::Result<()> {
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a regular file (or is a reparse point)",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn verify_non_reparse_dir(dir: &File, path: &Path) -> io::Result<()> {
    let meta = dir.metadata()?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a directory (or is a reparse point)",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// One kind of information about `token`, as Windows writes it, in a buffer aligned for the
/// pointer every such structure starts with.
fn token_information(token: &OwnedHandle, class: u32, min_size: usize) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: a null buffer of length 0 only asks for the size needed, written to `len`.
    // The call is expected to fail with `ERROR_INSUFFICIENT_BUFFER`; any other Win32 error fails
    // closed immediately.
    let probe =
        unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut len) };
    if probe == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(err);
        }
    }
    if (len as usize) < min_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("GetTokenInformation returned truncated size {len} (< {min_size})"),
        ));
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let mut returned = 0u32;
    // SAFETY: `buf` is writable for at least `len` bytes and 8-byte aligned, as the structure
    // (which starts with a pointer) needs.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buf.as_mut_ptr().cast(),
            len,
            &mut returned,
        )
    })?;
    if (returned as usize) < min_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("GetTokenInformation returned truncated payload {returned} (< {min_size})"),
        ));
    }
    Ok(buf)
}

/// The SID pointer at the start of a `TOKEN_USER` (`SID_AND_ATTRIBUTES { PSID, DWORD }`) or
/// `TOKEN_OWNER` (`PSID`) buffer from [`token_information`], valid while the buffer is.
fn first_sid(buf: &[u64]) -> Psid {
    // SAFETY: `buf` is 8-byte aligned and holds at least one `PSID` written by
    // `GetTokenInformation` whose first field is the `PSID` pointer into the same buffer; the
    // buffers are never mutated after they are filled.
    unsafe { *buf.as_ptr().cast::<Psid>() }
}

fn verify_valid_sid(sid: Psid, context: &str) -> io::Result<()> {
    // SAFETY: `IsValidSid` checks header revision and subauthority count; null is guarded first.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{context} returned null or invalid Windows SID"),
        ));
    }
    Ok(())
}

impl CurrentUser {
    fn get() -> io::Result<Self> {
        let mut token: Handle = null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle that is always valid and needs no
        // closing; `token` is a valid place for the new handle.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        if token.is_null() || token as isize == -1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "OpenProcessToken returned an invalid handle",
            ));
        }
        // SAFETY: `OpenProcessToken` succeeded and `token` is validated non-null/non-invalid, so
        // `OwnedHandle` owns and closes it once on drop.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let buf = token_information(&token, TOKEN_USER, size_of::<SidAndAttributes>())?;
        let default_owner = token_information(&token, TOKEN_OWNER, size_of::<Psid>())?;
        verify_valid_sid(first_sid(&buf), "TOKEN_USER")?;
        verify_valid_sid(first_sid(&default_owner), "TOKEN_OWNER")?;
        Ok(Self { buf, default_owner })
    }

    /// The user's SID, valid while `self` is.
    fn sid(&self) -> Psid {
        first_sid(&self.buf)
    }

    /// The SID in its text form (`S-1-5-21-...`), for SDDL.
    fn sid_text(&self) -> io::Result<String> {
        let mut text: *mut u16 = null_mut();
        // SAFETY: `self.sid()` is a validated SID while `self` lives; `text` receives a string
        // allocated with `LocalAlloc`, freed by `LocalMem` below.
        check(unsafe { ConvertSidToStringSidW(self.sid(), &mut text) })?;
        if text.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ConvertSidToStringSidW returned a null pointer",
            ));
        }
        let owned = LocalMem(text.cast());
        let mut len = 0;
        // SAFETY: on success `text` is a NUL-terminated UTF-16 string, so every index up to and
        // including the terminator is readable, and it stays allocated while `owned` lives.
        let units = unsafe {
            while *text.add(len) != 0 {
                len += 1;
            }
            std::slice::from_raw_parts(text, len)
        };
        let out = String::from_utf16(units)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID text is not UTF-16"));
        drop(owned);
        out
    }

    fn is(&self, sid: Psid) -> bool {
        // SAFETY: both are validated SIDs: ours lives as long as `self`, and callers pass one
        // verified via `verify_valid_sid` inside a security descriptor they still hold.
        !sid.is_null() && unsafe { EqualSid(sid, self.sid()) } != 0
    }
}

/// The owner-only security descriptor for `user` (see the module documentation).
fn owner_only_descriptor(user: &CurrentUser, for_dir: bool) -> io::Result<LocalMem> {
    let sid = user.sid_text()?;
    let inherit = if for_dir { "OICI" } else { "" };
    let sddl = format!("O:{sid}D:P(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)");
    let sddl = wide(std::ffi::OsStr::new(&sddl))?;
    let mut descriptor: SecurityDescriptor = null_mut();
    // SAFETY: `sddl` is NUL-terminated; `descriptor` receives a self-relative descriptor
    // allocated with `LocalAlloc`, owned by the returned `LocalMem`; the length is optional.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    })?;
    if descriptor.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ConvertStringSecurityDescriptorToSecurityDescriptorW returned a null descriptor",
        ));
    }
    Ok(LocalMem(descriptor))
}

/// Creates the folder `dir` (its parent must exist) with the owner-only list, then immediately
/// verifies that the created folder carries a protected owner-only ACL (failing closed and
/// removing the empty folder on non-ACL volumes such as FAT32/exFAT).
pub(super) fn create_dir(dir: &Path) -> io::Result<()> {
    let user = CurrentUser::get()?;
    let descriptor = owner_only_descriptor(&user, true)?;
    let attributes = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        security_descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let path = wide(dir.as_os_str())?;
    // SAFETY: `path` is NUL-terminated; `attributes` and the descriptor it points to are valid
    // for the call.
    check(unsafe { CreateDirectoryW(path.as_ptr(), &attributes) })?;

    let verify_res = (|| {
        let handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)?;
        verify_non_reparse_dir(&handle, dir)?;
        if !is_owner_only(&handle)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} could not be created with an owner-only ACL (unsupported filesystem)",
                    dir.display()
                ),
            ));
        }
        Ok(())
    })();
    if verify_res.is_err() {
        let _ = fs::remove_dir(dir);
    }
    verify_res
}

/// Creates the new file `path` for writing, failing if anything (including a dangling symbolic
/// link / reparse point) is already there, with the owner-only list and write-through durability.
///
/// Immediately verifies the created handle is a regular non-reparse file with a protected
/// owner-only security descriptor via [`is_owner_only`] before returning, refusing non-ACL
/// volumes (such as FAT32/exFAT) before any secret byte is written.
pub(super) fn create_new_file(path: &Path) -> io::Result<File> {
    let user = CurrentUser::get()?;
    let descriptor = owner_only_descriptor(&user, false)?;
    let attributes = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        security_descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let name = wide(path.as_os_str())?;
    // SAFETY: `name` is NUL-terminated; `attributes` and its descriptor are valid for the call;
    // no template file. `FILE_FLAG_OPEN_REPARSE_POINT` prevents `CREATE_NEW` from following a
    // dangling symlink at `path`; `READ_CONTROL` enables immediate post-create ACL verification.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE | READ_CONTROL,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            null_mut(),
        )
    };
    // INVALID_HANDLE_VALUE is -1.
    if handle.is_null() || handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and `handle` is validated non-null/non-invalid, so `File`
    // owns and closes it once.
    let file = File::from(unsafe { OwnedHandle::from_raw_handle(handle) });
    if let Err(e) = verify_regular_non_reparse_file(&file, path) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    match is_owner_only(&file) {
        Ok(true) => Ok(file),
        Ok(false) => {
            drop(file);
            let _ = fs::remove_file(path);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} could not be created with an owner-only ACL (unsupported filesystem)",
                    path.display()
                ),
            ))
        }
        Err(e) => {
            drop(file);
            let _ = fs::remove_file(path);
            Err(e)
        }
    }
}

/// The owner and access-control list of the open file or folder `file`, and the descriptor
/// they live in.
struct Security {
    owner: Psid,
    dacl: *mut Acl,
    control: u16,
    _descriptor: LocalMem,
}

fn security_of(file: &File) -> io::Result<Security> {
    let mut owner: Psid = null_mut();
    let mut dacl: *mut Acl = null_mut();
    let mut descriptor: SecurityDescriptor = null_mut();
    // SAFETY: `file` is an open handle with `READ_CONTROL` (every handle `super` passes is
    // opened for reading or with that right); the out pointers are valid; the descriptor is
    // allocated with `LocalAlloc`, and `owner` and `dacl` point into it.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GetSecurityInfo succeeded with a null security descriptor",
        ));
    }
    let descriptor = LocalMem(descriptor);
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `descriptor` is the valid non-null descriptor just returned.
    check(unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) })?;
    verify_valid_sid(owner, "GetSecurityInfo owner")?;
    Ok(Security {
        owner,
        dacl,
        control,
        _descriptor: descriptor,
    })
}

/// `true` if the open `file` is owned by the current user, or by the owner this process's token
/// gives new objects (the `Administrators` group, for an elevated administrator): a folder this
/// process could have made itself.
pub(super) fn is_ours(file: &File) -> io::Result<bool> {
    let user = CurrentUser::get()?;
    let security = security_of(file)?;
    let default_owner = first_sid(&user.default_owner);
    // SAFETY: both SIDs are validated: `security.owner` lives in the descriptor `security` holds,
    // `default_owner` in `user`'s buffer.
    let by_default_owner = unsafe { EqualSid(security.owner, default_owner) } != 0;
    Ok(user.is(security.owner) || by_default_owner)
}

/// `true` if the open `file` (or folder) is not a symlink/reparse point, is owned by the current
/// user, and has a protected DACL that allows no one but the current user and `SYSTEM`. Entries
/// that deny access are fine; any kind of allowing entry other than the plain one is refused, as
/// is a missing/null list (which would allow everyone). Any malformed ACE or invalid SID fails
/// closed with an explicit `io::Error`.
pub(super) fn is_owner_only(file: &File) -> io::Result<bool> {
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
        return Ok(false);
    }
    let user = CurrentUser::get()?;
    let security = security_of(file)?;
    if !user.is(security.owner)
        || security.control & SE_DACL_PROTECTED == 0
        || security.dacl.is_null()
    {
        return Ok(false);
    }
    // SAFETY: `dacl` is non-null and points at the list inside the descriptor `security` holds.
    let count = unsafe { (*security.dacl).ace_count };
    for index in 0..u32::from(count) {
        let mut ace: *mut c_void = null_mut();
        // SAFETY: `index` is below the list's entry count; `ace` receives a pointer into the
        // list, valid while `security` lives.
        check(unsafe { GetAce(security.dacl, index, &mut ace) })?;
        if ace.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "GetAce succeeded with a null ACE pointer",
            ));
        }
        // SAFETY: every entry starts with an `ACE_HEADER`.
        let ace_header = unsafe { *ace.cast::<AceHeader>() };
        if usize::from(ace_header.size) < size_of::<AceHeader>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed ACE header size in DACL",
            ));
        }
        match ace_header.ace_type {
            ACCESS_DENIED_ACE_TYPE => continue,
            ACCESS_ALLOWED_ACE_TYPE => {
                if usize::from(ace_header.size) < size_of::<AccessAce>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed ACCESS_ALLOWED_ACE size in DACL",
                    ));
                }
                // SAFETY: an entry of this type and validated size is an `ACCESS_ALLOWED_ACE`,
                // whose SID starts at `sid_start`, inside the entry.
                let sid: Psid = unsafe { (&raw mut (*ace.cast::<AccessAce>()).sid_start).cast() };
                verify_valid_sid(sid, "ACCESS_ALLOWED_ACE")?;
                // SAFETY: `sid` is validated via `IsValidSid` inside the live descriptor.
                let system = unsafe { IsWellKnownSid(sid, WIN_LOCAL_SYSTEM_SID) } != 0;
                if !(user.is(sid) || system) {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// `true` if the open `file` is owned specifically by this process's `TOKEN_USER` SID.
pub(super) fn is_owned_by_current_user(file: &File) -> io::Result<bool> {
    let user = CurrentUser::get()?;
    let security = security_of(file)?;
    Ok(user.is(security.owner))
}

fn apply_owner_only_security(handle: &File, for_dir: bool, set_owner: bool) -> io::Result<()> {
    let user = CurrentUser::get()?;
    let descriptor = owner_only_descriptor(&user, for_dir)?;
    let mut present: Bool = 0;
    let mut defaulted: Bool = 0;
    let mut dacl: *mut Acl = null_mut();
    // SAFETY: `descriptor` is a valid descriptor; `dacl` receives a pointer into it, valid
    // while `descriptor` lives.
    check(unsafe {
        GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
    })?;
    if present == 0 || dacl.is_null() {
        return Err(io::Error::other("owner-only descriptor has no list"));
    }
    let mut info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    let owner = if set_owner {
        info |= OWNER_SECURITY_INFORMATION;
        user.sid()
    } else {
        null_mut()
    };
    // SAFETY: `handle` is open with `WRITE_DAC` (and `WRITE_OWNER` whenever `set_owner` is true);
    // `owner` is either null or this process's own user SID; `dacl` is a valid list inside
    // `descriptor`; group and SACL are unchanged (null).
    let status = unsafe {
        SetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            info,
            owner,
            null_mut(),
            dacl,
            null(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // Fail closed if the underlying filesystem ignored or downgraded the protected DACL.
    if !is_owner_only(handle)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "failed to verify protected owner-only ACL after SetSecurityInfo",
        ));
    }
    Ok(())
}

/// Applies the protected owner-only DACL to an open folder `dir` (opened with `WRITE_DAC`, no
/// `WRITE_OWNER` required when already owned by the current user).
pub(super) fn protect_dir_dacl_only(dir: &File) -> io::Result<()> {
    apply_owner_only_security(dir, true, false)
}

/// Makes the open folder `dir` (opened with `WRITE_DAC` and `WRITE_OWNER`) owned by the current
/// user, with the protected owner-only list.
pub(super) fn protect_dir(dir: &File) -> io::Result<()> {
    apply_owner_only_security(dir, true, true)
}

fn ensure_file_owner_only_acl(file: &File, path: &Path) -> io::Result<()> {
    if !is_owner_only(file)? {
        if is_owned_by_current_user(file)? {
            apply_owner_only_security(file, false, false)?;
        } else if is_ours(file)? {
            let owner_handle = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | WRITE_OWNER)
                .share_mode(FILE_SHARE_ALL)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH)
                .open(path)?;
            verify_regular_non_reparse_file(&owner_handle, path)?;
            if !is_ours(&owner_handle)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} belongs to another user", path.display()),
                ));
            }
            apply_owner_only_security(&owner_handle, false, true)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} belongs to another user and cannot be given a protected owner-only ACL",
                    path.display()
                ),
            ));
        }
        if !is_owner_only(file)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} does not have a protected owner-only ACL",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Atomically replaces `dst` with `tmp` on Windows using
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, tightening and verifying
/// `tmp`'s protected owner-only DACL strictly BEFORE `MoveFileExW` (so `dst` is never exposed
/// with an inherited/loose ACL even for a microsecond, `RB1-LOW-03`), re-verifying `dst` after
/// replacement, and committing both file data and NTFS rename/security metadata with
/// `FlushFileBuffers` followed by parent-directory sync.
///
/// Never deletes `dst` before `MoveFileExW` (so a crash or failed rename never leaves `dst`
/// missing). If `dst` exists as a read-only regular file (not a symlink or reparse point), its
/// `FILE_ATTRIBUTE_READONLY` bit is cleared before replacement and restored if `MoveFileExW`
/// fails.
pub fn replace_file_write_through_preserving_acl(tmp: &Path, dst: &Path) -> io::Result<()> {
    let tmp_meta = fs::symlink_metadata(tmp)?;
    if tmp_meta.file_type().is_symlink() || is_reparse_point(&tmp_meta) || !tmp_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular temporary file", tmp.display()),
        ));
    }
    let dst_meta_opt = match fs::symlink_metadata(dst) {
        Ok(m) => {
            if m.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    format!("{} is a directory", dst.display()),
                ));
            }
            Some(m)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    // Tighten and verify `tmp`'s protected owner-only DACL strictly BEFORE publishing it via
    // `MoveFileExW`, and flush both file data and the tightened security descriptor to NTFS.
    {
        let tmp_file = OpenOptions::new()
            .access_mode(
                FILE_READ_ATTRIBUTES
                    | FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | READ_CONTROL
                    | WRITE_DAC,
            )
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH)
            .open(tmp)?;
        verify_regular_non_reparse_file(&tmp_file, tmp)?;
        ensure_file_owner_only_acl(&tmp_file, tmp)?;
        // SAFETY: `tmp_file` is a valid open file handle with write access.
        check(unsafe { FlushFileBuffers(tmp_file.as_raw_handle()) })?;
    }

    let tmp_wide = wide(tmp.as_os_str())?;
    let dst_wide = wide(dst.as_os_str())?;

    // Clear `FILE_ATTRIBUTE_READONLY` on an existing regular non-reparse destination file so
    // `MoveFileExW` does not fail with `ERROR_ACCESS_DENIED`; restore on move failure. Any Win32
    // attribute query failure fails closed immediately.
    let mut restored_attrs: Option<u32> = None;
    if let Some(ref dst_meta) = dst_meta_opt
        && dst_meta.is_file()
        && !dst_meta.file_type().is_symlink()
        && !is_reparse_point(dst_meta)
    {
        // SAFETY: `dst_wide` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(dst_wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(io::Error::last_os_error());
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            let writable = attrs & !FILE_ATTRIBUTE_READONLY;
            // SAFETY: `dst_wide` is NUL-terminated UTF-16.
            check(unsafe { SetFileAttributesW(dst_wide.as_ptr(), writable) })?;
            restored_attrs = Some(attrs);
        }
    }

    const WIN_ERROR_ACCESS_DENIED: i32 = 5;
    const WIN_ERROR_SHARING_VIOLATION: i32 = 32;
    const WIN_RETRY_BACKOFF_MS: &[u64] = &[5, 10, 20, 40];

    let attempt_move = || -> io::Result<()> {
        // SAFETY: Both paths are NUL-terminated UTF-16. `MOVEFILE_REPLACE_EXISTING` performs an
        // atomic replacement on NTFS without deleting `dst` beforehand; `MOVEFILE_WRITE_THROUGH`
        // flushes the rename before returning.
        let move_ok = unsafe {
            MoveFileExW(
                tmp_wide.as_ptr(),
                dst_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if move_ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };

    let mut move_res = attempt_move();
    if let Err(ref err) = move_res
        && matches!(
            err.raw_os_error(),
            Some(WIN_ERROR_ACCESS_DENIED | WIN_ERROR_SHARING_VIOLATION)
        )
    {
        for &delay_ms in WIN_RETRY_BACKOFF_MS {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            move_res = attempt_move();
            match move_res {
                Ok(()) => break,
                Err(ref retry_err)
                    if matches!(
                        retry_err.raw_os_error(),
                        Some(WIN_ERROR_ACCESS_DENIED | WIN_ERROR_SHARING_VIOLATION)
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    }
    if let Err(err) = move_res {
        if let Some(orig_attrs) = restored_attrs {
            // SAFETY: `dst_wide` is NUL-terminated UTF-16.
            let _ = unsafe { SetFileAttributesW(dst_wide.as_ptr(), orig_attrs) };
        }
        return Err(err);
    }

    let open_dst = || {
        OpenOptions::new()
            .access_mode(
                FILE_READ_ATTRIBUTES
                    | FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | READ_CONTROL
                    | WRITE_DAC,
            )
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH)
            .open(dst)
    };
    let mut file_res = open_dst();
    if let Err(ref err) = file_res
        && matches!(
            err.raw_os_error(),
            Some(WIN_ERROR_ACCESS_DENIED | WIN_ERROR_SHARING_VIOLATION)
        )
    {
        for &delay_ms in WIN_RETRY_BACKOFF_MS {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            file_res = open_dst();
            match file_res {
                Ok(_) => break,
                Err(ref retry_err)
                    if matches!(
                        retry_err.raw_os_error(),
                        Some(WIN_ERROR_ACCESS_DENIED | WIN_ERROR_SHARING_VIOLATION)
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    }
    let file = file_res?;
    verify_regular_non_reparse_file(&file, dst)?;

    // Post-rename verification (defense-in-depth): verify the published destination still carries
    // the protected owner-only DACL and fail closed on any mismatch.
    ensure_file_owner_only_acl(&file, dst)?;

    // SAFETY: `file` is a valid open file handle with write access. `FlushFileBuffers` commits
    // file contents, security descriptor updates, and the NTFS `$LogFile` rename metadata.
    check(unsafe { FlushFileBuffers(file.as_raw_handle()) })?;
    drop(file);

    xcr_durable_fs::sync_parent_dir(dst)
}
