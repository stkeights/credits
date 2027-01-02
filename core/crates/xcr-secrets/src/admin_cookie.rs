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

//! Per-node 256-bit loopback operator authentication cookie (`<data_dir>/admin.cookie`).
//!
//! Protects local daemon lifecycle and genesis/release-seeding RPCs (`ShutdownDaemon`,
//! `UnlockMainnetGenesis`, `UnlockGenesisWithHeaders`, `SeedNodeReleaseChunk`) so that another
//! unprivileged OS user or sandboxed process sharing `127.0.0.1` cannot shut down or mutate a
//! running `xcr-headless-node` without filesystem read access to the node owner's `admin.cookie`.
//!
//! The cookie is created owner-only in the call that creates the file (`0600` on Unix, a
//! protected access-control list for this user and `SYSTEM` on Windows: see
//! [`crate::owner_only`]), and is read back only while it is still private. The per-user runtime
//! copies live in a folder checked to be this user's own and private, never in a shared
//! temporary folder. A cookie is never sent to a node on another port than the one it was made
//! for.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::ZeroizingSeed;
use crate::owner_only::{
    create_owner_only_dir, ensure_owner_only_dir, is_owner_only, read_owner_only_file,
    read_owner_only_file_capped, write_owner_only_file,
};

/// File name written inside a node's `--data-dir`.
pub const ADMIN_COOKIE_FILE: &str = "admin.cookie";

/// Environment variable overriding the admin cookie file path (or raw 64-hex token).
pub const ADMIN_COOKIE_ENV: &str = "XCR_ADMIN_COOKIE";

/// File beside the cookie in which a node records the port it listens on.
pub const BOUND_PORT_FILE: &str = "bound_port.txt";

/// The data folder a node uses when started without `--data-dir`, relative to where it runs.
const DEFAULT_DATA_DIR: &str = ".xcr-data";

static LOCAL_ADMIN_TOKENS: OnceLock<Mutex<BTreeMap<u16, ZeroizingSeed>>> = OnceLock::new();
static EXPLICIT_ADMIN_COOKIE_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

fn local_tokens() -> &'static Mutex<BTreeMap<u16, ZeroizingSeed>> {
    LOCAL_ADMIN_TOKENS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn explicit_cookie_slot() -> &'static Mutex<Option<PathBuf>> {
    EXPLICIT_ADMIN_COOKIE_PATH.get_or_init(|| Mutex::new(None))
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_32(s: &str) -> Option<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let raw = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(raw[2 * i])?;
        let lo = hex_nibble(raw[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(65);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0f) as usize] as char);
    }
    s.push('\n');
    s
}

#[cfg(windows)]
fn is_windows_system_temp_dir(path: &Path) -> bool {
    let norm = path
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if norm == r"c:\windows\temp" || norm.starts_with(r"c:\windows\temp\") {
        return true;
    }
    if let Some(sysroot) = env::var_os("SystemRoot").or_else(|| env::var_os("WINDIR")) {
        let sys_temp = PathBuf::from(sysroot)
            .join("Temp")
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if norm == sys_temp || norm.starts_with(&format!("{sys_temp}\\")) {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn usable_windows_user_temp_dir() -> Option<PathBuf> {
    for var in ["TEMP", "TMP"] {
        if let Some(dir) = usable_base_dir(var)
            && !is_windows_system_temp_dir(&dir)
        {
            return Some(dir);
        }
    }
    None
}

fn user_admin_runtime_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(2);
    #[cfg(windows)]
    {
        if let Some(local) = usable_base_dir("LOCALAPPDATA") {
            dirs.push(local.join("Credits").join("admin"));
        }
        // Only fall back to `%TEMP%` / `%TMP%` when explicitly pointing to a per-user folder,
        // never to shared `C:\Windows\Temp` (`14 L-06`).
        if let Some(temp) = usable_windows_user_temp_dir() {
            dirs.push(temp.join("xcr-admin"));
        }
    }
    #[cfg(not(windows))]
    {
        // Never the shared temporary folder: anyone could make a folder with a predictable
        // name there first. With neither variable set, there is no runtime copy.
        if let Some(xdg) = usable_base_dir("XDG_RUNTIME_DIR") {
            dirs.push(xdg.join("xcr-admin"));
        }
        if let Some(home) = usable_base_dir("HOME") {
            dirs.push(home.join(".xcr").join("admin"));
        }
    }
    dirs
}

/// The folder named by the environment variable `var`, if it is set to an absolute path.
fn usable_base_dir(var: &str) -> Option<PathBuf> {
    let dir = PathBuf::from(env::var_os(var)?);
    dir.is_absolute().then_some(dir)
}

/// Classifies `dir_or_file` via `symlink_metadata` (never following symbolic links).
/// Returns `None` if `dir_or_file` is a symlink or cannot be inspected.
fn classify_cookie_target(dir_or_file: &Path) -> Option<bool> {
    let meta = fs::symlink_metadata(dir_or_file).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    Some(meta.file_type().is_dir())
}

/// Reads a 32-byte admin token from either `<dir>/admin.cookie` or a direct cookie file path.
///
/// The file is read only if it is private ([`read_owner_only_file`]): a regular file, not a
/// link (and not inside a directory symlink), owned by this user and open to no one else. A
/// cookie others can read may already be known to them, and one in a file someone else controls
/// may be theirs, so either is ignored.
pub fn read_admin_token(dir_or_file: &Path) -> Option<[u8; 32]> {
    let is_dir = classify_cookie_target(dir_or_file)?;
    let candidate = if is_dir {
        dir_or_file.join(ADMIN_COOKIE_FILE)
    } else {
        dir_or_file.to_path_buf()
    };
    let mut raw = read_owner_only_file(&candidate).ok()?;
    let parsed = std::str::from_utf8(&raw).ok().and_then(parse_hex_32);
    crate::wipe_vec(&mut raw);
    parsed
}

/// Like [`read_admin_token`], wrapping the 32-byte secret in [`ZeroizingSeed`] so it is wiped
/// from memory on drop.
pub fn read_admin_token_zeroizing(dir_or_file: &Path) -> Option<ZeroizingSeed> {
    let mut raw = read_admin_token(dir_or_file)?;
    let seed = ZeroizingSeed::new(raw);
    crate::wipe_bytes(&mut raw);
    Some(seed)
}

/// The cookie at `dir_or_file`, if it may be sent to the node on `port`.
///
/// A node writes the port it listens on to `bound_port.txt` beside its cookie. If that file is
/// there and names another port, the cookie belongs to another node and is not sent: whatever
/// listens on `port` could be anyone's. `require_port` is for the guessed `.xcr-data` folder,
/// whose cookie is used only when the port file is there and matches.
fn admin_token_for_port(dir_or_file: &Path, port: u16, require_port: bool) -> Option<[u8; 32]> {
    let is_dir = classify_cookie_target(dir_or_file)?;
    let dir = if is_dir {
        dir_or_file
    } else {
        dir_or_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    };
    match read_owner_only_file_capped(&dir.join(BOUND_PORT_FILE), 64) {
        Ok(raw) => {
            let matches = std::str::from_utf8(&raw)
                .ok()
                .and_then(|text| text.trim().parse::<u16>().ok())
                == Some(port);
            if !matches {
                return None;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if require_port {
                return None;
            }
        }
        Err(_) => return None,
    }
    read_admin_token(dir_or_file)
}

/// Generates a fresh 256-bit OS-random admin cookie and writes it owner-only to
/// `<data_dir>/admin.cookie` (`14 H-01`), rotating away any prior cookie from earlier launches.
///
/// Always replaces whatever was at `<data_dir>/admin.cookie` (including symlinks or loose files)
/// via atomic write-through replacement and returns the secret in a [`ZeroizingSeed`].
pub fn create_fresh_admin_token(data_dir: &Path) -> io::Result<ZeroizingSeed> {
    create_owner_only_dir(data_dir)?;
    let cookie_path = data_dir.join(ADMIN_COOKIE_FILE);
    let mut fresh = xcr_crypto::os_random_32();
    let mut hex_bytes = encode_hex_32(&fresh).into_bytes();
    let res = write_owner_only_file(&cookie_path, &hex_bytes);
    crate::wipe_vec(&mut hex_bytes);
    let seed = ZeroizingSeed::new(fresh);
    crate::wipe_bytes(&mut fresh);
    res?;
    Ok(seed)
}

/// Rotates `<data_dir>/admin.cookie` to a fresh 256-bit OS-random token on every node launch
/// (`14 H-01`). See [`create_fresh_admin_token`] for the [`ZeroizingSeed`] variant.
pub fn rotate_admin_token(data_dir: &Path) -> io::Result<[u8; 32]> {
    let seed = create_fresh_admin_token(data_dir)?;
    Ok(*seed.as_bytes())
}

/// Rotates `<data_dir>/admin.cookie` to a fresh 256-bit OS-random cookie that only the owner can
/// read (`0600` on Unix, a protected owner-only access-control list on Windows, set when the file
/// is created).
///
/// Rotating on every node launch (`14 H-01`) ensures an admin cookie intercepted during an
/// earlier restart or stale-port window can never be reused across daemon restarts.
pub fn load_or_create_admin_token(data_dir: &Path) -> io::Result<[u8; 32]> {
    rotate_admin_token(data_dir)
}

/// Records `token` for `port` in this process, and in the current OS user's private runtime
/// folder (`$XDG_RUNTIME_DIR/xcr-admin`, else `~/.xcr/admin`; on Windows
/// `%LOCALAPPDATA%\Credits\admin`, else user `%TEMP%\xcr-admin`) so that commands the same user
/// runs find it.
///
/// The in-process record is always made. The error says that no runtime folder could take the
/// copy: on Unix that includes having neither `XDG_RUNTIME_DIR` nor `HOME` set to an absolute
/// path, since a shared temporary folder is never used. Commands can still name the cookie with
/// `--admin-cookie`.
pub fn register_local_admin_token(port: u16, mut token: [u8; 32]) -> io::Result<()> {
    let mut hex_bytes = encode_hex_32(&token).into_bytes();
    if let Ok(mut guard) = local_tokens().lock() {
        guard.insert(port, ZeroizingSeed::new(token));
    }
    crate::wipe_bytes(&mut token);
    let mut last_error = io::Error::new(
        io::ErrorKind::NotFound,
        "no private runtime folder: set XDG_RUNTIME_DIR or HOME",
    );
    let mut failed_dirs: Vec<PathBuf> = Vec::new();
    let mut wrote = false;
    for dir in user_admin_runtime_dirs() {
        match write_runtime_cookie(&dir, port, &hex_bytes) {
            Ok(()) => {
                wrote = true;
                // Best-effort clear stale higher-priority runtime cookies so they cannot shadow
                // the newly written token (`14 L-06`).
                for stale_dir in &failed_dirs {
                    let _ = fs::remove_file(runtime_cookie_path(stale_dir, port));
                }
                break;
            }
            Err(e) => {
                failed_dirs.push(dir);
                last_error = e;
            }
        }
    }
    crate::wipe_vec(&mut hex_bytes);
    if wrote { Ok(()) } else { Err(last_error) }
}

/// Removes the in-process admin token entry and per-user runtime `port-<port>.cookie` copy for
/// `port`.
///
/// When `expected_token` is `Some`, each entry/file is removed only if it still holds that exact
/// token, preventing a slow shutdown from clobbering a newer node instance on the same port.
pub fn unregister_local_admin_token(port: u16, expected_token: Option<&[u8; 32]>) {
    if let Ok(mut guard) = local_tokens().lock() {
        let should_remove = match (guard.get(&port), expected_token) {
            (Some(existing), Some(exp)) => existing.as_bytes() == exp,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if should_remove {
            guard.remove(&port);
        }
    }
    for dir in user_admin_runtime_dirs() {
        let path = runtime_cookie_path(&dir, port);
        let should_remove = match expected_token {
            Some(exp) => read_admin_token(&path).as_ref() == Some(exp),
            None => fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()),
        };
        if should_remove {
            let _ = fs::remove_file(&path);
            let _ = xcr_durable_fs::sync_dir(&dir);
        }
    }
}

/// RAII lifecycle guard for a running node's per-launch admin cookie, `<data_dir>/bound_port.txt`,
/// and per-user runtime `port-<port>.cookie` (`14 H-01`).
///
/// On [`Drop`] (clean shutdown), removes `bound_port.txt` (if `<data_dir>/admin.cookie` still
/// belongs to this launch), removes matching `port-<port>.cookie` runtime copies, clears the
/// in-process token table entry, and wipes the in-memory token.
pub struct AdminCookieGuard {
    data_dir: PathBuf,
    port: u16,
    token: ZeroizingSeed,
    cleaned: bool,
}

impl AdminCookieGuard {
    /// Rotates `<data_dir>/admin.cookie` to a fresh 256-bit OS-random token, writes
    /// `<data_dir>/bound_port.txt` owner-only, and registers the runtime `port-<port>.cookie`.
    ///
    /// Returns `(guard, runtime_copy_result)` so callers can log a non-fatal warning when no
    /// per-user runtime directory is available (e.g. stripped container environment) while still
    /// keeping the rotated `<data_dir>/admin.cookie` and cleanup guard active.
    pub fn launch(data_dir: PathBuf, port: u16) -> io::Result<(Self, io::Result<()>)> {
        let token = create_fresh_admin_token(&data_dir)?;
        Self::register_existing(data_dir, port, token)
    }

    /// Writes `<data_dir>/bound_port.txt` owner-only and registers an already-created `token`
    /// under an RAII cleanup guard.
    pub fn register_existing(
        data_dir: PathBuf,
        port: u16,
        token: ZeroizingSeed,
    ) -> io::Result<(Self, io::Result<()>)> {
        write_owner_only_file(
            &data_dir.join(BOUND_PORT_FILE),
            format!("{port}\n").as_bytes(),
        )?;
        let reg = register_local_admin_token(port, *token.as_bytes());
        Ok((
            Self {
                data_dir,
                port,
                token,
                cleaned: false,
            },
            reg,
        ))
    }

    /// The launch's active 32-byte admin token wrapped in [`ZeroizingSeed`].
    #[inline]
    pub fn token(&self) -> &ZeroizingSeed {
        &self.token
    }

    /// Returns a copy of the 32-byte admin token bytes.
    #[inline]
    pub fn token_bytes(&self) -> [u8; 32] {
        *self.token.as_bytes()
    }

    /// The port associated with this admin cookie guard.
    #[inline]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The node data directory holding `admin.cookie` and `bound_port.txt`.
    #[inline]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Idempotently removes `bound_port.txt`, runtime `port-<port>.cookie`, and the in-process
    /// registry entry for this launch (called automatically on [`Drop`]).
    pub fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        unregister_local_admin_token(self.port, Some(self.token.as_bytes()));
        let cookie_path = self.data_dir.join(ADMIN_COOKIE_FILE);
        if read_admin_token(&cookie_path).as_ref() == Some(self.token.as_bytes()) {
            let bound_port = self.data_dir.join(BOUND_PORT_FILE);
            let _ = fs::remove_file(&bound_port);
            let _ = xcr_durable_fs::sync_dir(&self.data_dir);
        }
    }
}

impl Drop for AdminCookieGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Writes one port's cookie into the runtime folder `dir`, which must be private to this user
/// ([`ensure_owner_only_dir`]).
fn write_runtime_cookie(dir: &Path, port: u16, hex_line: &[u8]) -> io::Result<()> {
    ensure_owner_only_dir(dir)?;
    write_owner_only_file(&runtime_cookie_path(dir, port), hex_line)
}

fn runtime_cookie_path(dir: &Path, port: u16) -> PathBuf {
    dir.join(format!("port-{port}.cookie"))
}

/// The runtime copy of the cookie for `port`, if the runtime folder it is in is private too.
fn read_runtime_cookie(dir: &Path, port: u16) -> Option<[u8; 32]> {
    if !is_owner_only(dir) {
        return None;
    }
    read_admin_token(&runtime_cookie_path(dir, port))
}

/// Configures an explicit cookie file or `--data-dir` path for subsequent admin RPC calls in this
/// CLI process.
pub fn set_explicit_admin_cookie_path(path: Option<PathBuf>) {
    if let Ok(mut guard) = explicit_cookie_slot().lock() {
        *guard = path;
    }
}

/// Resolves the 32-byte admin token for `node_addr` from, in order: the explicit
/// `--admin-cookie` path, `XCR_ADMIN_COOKIE` (a token, or a path), the in-process daemon
/// registry, this user's private runtime copy for that port, and `./.xcr-data/admin.cookie` when
/// `./.xcr-data/bound_port.txt` names that port.
///
/// **Fail-closed explicit selection (`14 H-02`):** whenever `--admin-cookie` is configured (or
/// `XCR_ADMIN_COOKIE` is set to a non-empty value), resolution NEVER falls through to ambient
/// environment variables, in-process tokens, per-user runtime cookies, or `./.xcr-data` if the
/// explicit path is missing, unprotected, or bound to a different port.
///
/// Admin tokens are strictly loopback-only (`127.0.0.1`, `[::1]`, `[::ffff:127.0.0.1]`): any
/// non-loopback `node_addr` immediately returns `None` so an operator cookie is never exfiltrated
/// over a LAN or WAN UDP packet.
///
/// Every cookie file is read only if it is private ([`read_admin_token`]), and a cookie whose
/// node listens on another port (its `bound_port.txt` says so) is never returned: the token is
/// sent to whatever listens on `node_addr`, which could be another user's program.
pub fn resolve_admin_token_for_node(node_addr: SocketAddr) -> Option<[u8; 32]> {
    if !node_addr.ip().to_canonical().is_loopback() {
        return None;
    }
    let env_val = env::var(ADMIN_COOKIE_ENV).ok();
    let result = resolve_admin_token_inner(node_addr, env_val.as_deref());
    if let Some(s) = env_val {
        let mut bytes = s.into_bytes();
        crate::wipe_vec(&mut bytes);
    }
    result
}

/// Like [`resolve_admin_token_for_node`], returning the token inside a [`ZeroizingSeed`] so it is
/// wiped from memory when dropped (`14 M-09`).
pub fn resolve_admin_token_zeroizing(node_addr: SocketAddr) -> Option<ZeroizingSeed> {
    let mut raw = resolve_admin_token_for_node(node_addr)?;
    let seed = ZeroizingSeed::new(raw);
    crate::wipe_bytes(&mut raw);
    Some(seed)
}

fn resolve_admin_token_inner(node_addr: SocketAddr, env_cookie: Option<&str>) -> Option<[u8; 32]> {
    if !node_addr.ip().to_canonical().is_loopback() {
        return None;
    }
    let port = node_addr.port();
    if let Ok(guard) = explicit_cookie_slot().lock()
        && let Some(ref p) = *guard
    {
        return admin_token_for_port(p, port, false);
    }
    if let Some(trimmed) = env_cookie.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_hex_32(trimmed)
            .or_else(|| admin_token_for_port(Path::new(trimmed), port, false));
    }
    if let Ok(guard) = local_tokens().lock()
        && let Some(seed) = guard.get(&port)
    {
        return Some(*seed.as_bytes());
    }
    for dir in user_admin_runtime_dirs() {
        if let Some(tok) = read_runtime_cookie(&dir, port) {
            return Some(tok);
        }
    }
    admin_token_for_port(Path::new(DEFAULT_DATA_DIR), port, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Serializes tests in this module that mutate the process-global `EXPLICIT_ADMIN_COOKIE_PATH`
    /// or call `resolve_admin_token_for_node` (which reads it).
    static TEST_GLOBAL_COOKIE_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn create_reload_and_resolve_admin_token_roundtrip() {
        let _guard = TEST_GLOBAL_COOKIE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_explicit_admin_cookie_path(None);
        let dir = env::temp_dir().join(format!("xcr_admin_cookie_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let t1 = load_or_create_admin_token(&dir).unwrap();
        assert_eq!(read_admin_token(&dir), Some(t1));
        // Per-launch rotation (`14 H-01`): calling again produces a fresh 256-bit token.
        let t2 = load_or_create_admin_token(&dir).unwrap();
        assert_ne!(t1, t2);
        assert_eq!(read_admin_token(&dir), Some(t2));
        let _ = register_local_admin_token(65431, t2);
        let addr: SocketAddr = "127.0.0.1:65431".parse().unwrap();
        assert_eq!(resolve_admin_token_for_node(addr), Some(t2));
        unregister_local_admin_token(65431, Some(&t2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn scratch(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("xcr_admin_cookie_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Proves CLAIM-NET-06: the cookie is 0600 from the moment it exists, and writing it leaves no other file behind.
    #[cfg(unix)]
    #[test]
    fn a_new_cookie_is_owner_only_and_leaves_no_temporary_file() {
        let dir = scratch("mode");
        let token = load_or_create_admin_token(&dir).unwrap();
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        assert_eq!(mode_of(&cookie), 0o600);
        assert_eq!(read_admin_token(&cookie), Some(token));
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(ADMIN_COOKIE_FILE)]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file someone prepared at the cookie's path, readable by others, never receives the
    /// secret: it is replaced by a new owner-only file. The prepared file's own contents (here
    /// seen through a second name for it) stay as they were.
    #[cfg(unix)]
    #[test]
    fn the_secret_never_goes_into_a_file_that_was_already_there() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("planted");
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        let planted = dir.join("planted");
        fs::write(&planted, "not a token\n").unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o666)).unwrap();
        fs::hard_link(&planted, &cookie).unwrap();

        let token = load_or_create_admin_token(&dir).unwrap();
        assert_eq!(fs::read_to_string(&planted).unwrap(), "not a token\n");
        assert_eq!(mode_of(&cookie), 0o600);
        assert_eq!(read_admin_token(&cookie), Some(token));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A symbolic link at the cookie's path is replaced, not followed: the file it points to
    /// is left alone.
    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_at_the_cookie_path_is_replaced_not_followed() {
        let dir = scratch("symlink");
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        let victim = dir.join("victim");
        fs::write(&victim, "keep me\n").unwrap();
        std::os::unix::fs::symlink(&victim, &cookie).unwrap();

        let token = load_or_create_admin_token(&dir).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me\n");
        assert!(fs::symlink_metadata(&cookie).unwrap().file_type().is_file());
        assert_eq!(read_admin_token(&cookie), Some(token));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every launch rotates the cookie to a fresh private 256-bit token, including replacing a
    /// cookie whose permissions were widened to other users.
    #[cfg(unix)]
    #[test]
    fn a_cookie_others_could_read_is_replaced_and_every_launch_rotates() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("rotate");
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        let first = load_or_create_admin_token(&dir).unwrap();
        assert_eq!(read_admin_token(&cookie), Some(first));

        fs::set_permissions(&cookie, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_admin_token(&cookie), None);
        let second = load_or_create_admin_token(&dir).unwrap();
        assert_ne!(second, first);
        assert_eq!(mode_of(&cookie), 0o600);
        assert_eq!(read_admin_token(&cookie), Some(second));

        // Subsequent launch rotates again even when the existing file is already 0600.
        let third = load_or_create_admin_token(&dir).unwrap();
        assert_ne!(third, second);
        assert_eq!(mode_of(&cookie), 0o600);
        assert_eq!(read_admin_token(&cookie), Some(third));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The per-user runtime directory must be this user's own, private directory: one that is
    /// open to others is closed first, and a symbolic link in its place is refused.
    #[cfg(unix)]
    #[test]
    fn a_runtime_directory_must_be_private_and_not_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("runtime");
        let line = encode_hex_32(&[7u8; 32]);

        let fresh = base.join("fresh");
        write_runtime_cookie(&fresh, 9501, line.as_bytes()).unwrap();
        assert_eq!(mode_of(&fresh), 0o700);
        assert_eq!(mode_of(&fresh.join("port-9501.cookie")), 0o600);
        assert_eq!(
            read_admin_token(&fresh.join("port-9501.cookie")),
            Some([7u8; 32])
        );

        let loose = base.join("loose");
        fs::create_dir(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
        write_runtime_cookie(&loose, 9501, line.as_bytes()).unwrap();
        assert_eq!(mode_of(&loose), 0o700);

        let elsewhere = base.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        assert!(write_runtime_cookie(&link, 9501, line.as_bytes()).is_err());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    /// A cookie is only ever sent to the node it was made for: one whose `bound_port.txt`
    /// names another port is not returned, from the guessed `.xcr-data` folder or from a path
    /// the operator gave. The guessed folder also needs the port file to be there.
    #[cfg(unix)]
    #[test]
    fn a_cookie_for_another_port_is_never_returned() {
        let _guard = TEST_GLOBAL_COOKIE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_explicit_admin_cookie_path(None);
        let dir = scratch("port");
        let token = load_or_create_admin_token(&dir).unwrap();
        let cookie = dir.join(ADMIN_COOKIE_FILE);

        assert_eq!(admin_token_for_port(&dir, 9601, true), None);
        assert_eq!(admin_token_for_port(&dir, 9601, false), Some(token));

        write_owner_only_file(&dir.join(BOUND_PORT_FILE), b"9601\n").unwrap();
        assert_eq!(admin_token_for_port(&dir, 9601, true), Some(token));
        assert_eq!(admin_token_for_port(&cookie, 9601, false), Some(token));
        assert_eq!(admin_token_for_port(&dir, 9602, true), None);
        assert_eq!(admin_token_for_port(&dir, 9602, false), None);
        assert_eq!(admin_token_for_port(&cookie, 9602, false), None);

        // Through the explicit `--admin-cookie` path as the CLI sets it: MUST fail closed (`None`),
        // never falling through to ambient cookies (`14 H-02`).
        set_explicit_admin_cookie_path(Some(cookie.clone()));
        let other_node: SocketAddr = "127.0.0.1:9602".parse().unwrap();
        let this_node: SocketAddr = "127.0.0.1:9601".parse().unwrap();
        assert_eq!(resolve_admin_token_for_node(this_node), Some(token));
        assert_eq!(resolve_admin_token_for_node(other_node), None);
        set_explicit_admin_cookie_path(None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Proves CLAIM-NET-06: reading checks what writing ensures: a cookie others can read, or one reached through a
    /// symbolic link, is not used, even though it holds a well-formed token.
    #[cfg(unix)]
    #[test]
    fn a_cookie_others_can_read_or_behind_a_link_is_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("read");
        let line = encode_hex_32(&[9u8; 32]);

        let open = dir.join("open.cookie");
        fs::write(&open, &line).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_admin_token(&open), None);
        fs::set_permissions(&open, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_admin_token(&open), Some([9u8; 32]));

        let private = dir.join("private");
        fs::create_dir(&private).unwrap();
        let token = load_or_create_admin_token(&private).unwrap();
        let link = dir.join("link.cookie");
        std::os::unix::fs::symlink(private.join(ADMIN_COOKIE_FILE), &link).unwrap();
        assert_eq!(read_admin_token(&private), Some(token));
        assert_eq!(read_admin_token(&link), None);
        assert_eq!(admin_token_for_port(&link, 9603, false), None);

        // Directory symlinks are never followed (`14 M-07`).
        let dir_link = dir.join("dir_link");
        std::os::unix::fs::symlink(&private, &dir_link).unwrap();
        assert_eq!(read_admin_token(&dir_link), None);
        assert_eq!(admin_token_for_port(&dir_link, 9603, false), None);

        // A runtime copy is read only from a private runtime folder.
        let runtime = dir.join("runtime");
        write_runtime_cookie(&runtime, 9603, line.as_bytes()).unwrap();
        assert_eq!(read_runtime_cookie(&runtime, 9603), Some([9u8; 32]));
        assert_eq!(read_runtime_cookie(&runtime, 9604), None);
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(read_runtime_cookie(&runtime, 9603), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The runtime copies never go to the shared temporary folder.
    #[test]
    fn runtime_folders_are_never_in_the_shared_temporary_folder() {
        for dir in user_admin_runtime_dirs() {
            assert!(dir.is_absolute(), "{}", dir.display());
            #[cfg(not(windows))]
            assert!(!dir.starts_with(env::temp_dir()), "{}", dir.display());
        }
    }

    #[test]
    fn remote_socket_addresses_never_receive_admin_tokens() {
        let _guard = TEST_GLOBAL_COOKIE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = env::temp_dir().join(format!("xcr_admin_remote_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let tok = load_or_create_admin_token(&dir).unwrap();
        let port = 65432u16;
        let _ = register_local_admin_token(port, tok);
        let cookie_file = dir.join(ADMIN_COOKIE_FILE);
        set_explicit_admin_cookie_path(Some(cookie_file));
        let env_hex = encode_hex_32(&tok);

        for loopback in [
            format!("127.0.0.1:{port}"),
            format!("127.0.0.99:{port}"),
            format!("[::1]:{port}"),
            format!("[::ffff:127.0.0.1]:{port}"),
        ] {
            let addr: SocketAddr = loopback.parse().unwrap();
            assert_eq!(resolve_admin_token_for_node(addr), Some(tok), "{loopback}");
            assert_eq!(
                resolve_admin_token_inner(addr, Some(env_hex.trim())),
                Some(tok),
                "{loopback}"
            );
        }

        for remote in [
            format!("198.51.100.7:{port}"),
            format!("192.168.1.10:{port}"),
            format!("10.0.0.5:{port}"),
            format!("0.0.0.0:{port}"),
            format!("[::]:{port}"),
            format!("[2001:db8::1]:{port}"),
            format!("[::ffff:198.51.100.7]:{port}"),
        ] {
            let addr: SocketAddr = remote.parse().unwrap();
            assert_eq!(resolve_admin_token_for_node(addr), None, "{remote}");
            assert_eq!(
                resolve_admin_token_inner(addr, Some(env_hex.trim())),
                None,
                "{remote}"
            );
        }

        set_explicit_admin_cookie_path(None);
        if env::var_os("XCR_TEST_SUBPROC_REMOTE_COOKIE").is_none()
            && let Ok(exe) = env::current_exe()
        {
            let status = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "admin_cookie::tests::remote_socket_addresses_never_receive_admin_tokens",
                ])
                .env("XCR_TEST_SUBPROC_REMOTE_COOKIE", "1")
                .env(ADMIN_COOKIE_ENV, env_hex.trim())
                .status()
                .unwrap();
            assert!(status.success());
        } else if env::var_os("XCR_TEST_SUBPROC_REMOTE_COOKIE").is_some() {
            let remote_addr: SocketAddr = format!("203.0.113.9:{port}").parse().unwrap();
            assert_eq!(resolve_admin_token_for_node(remote_addr), None);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Proves CLAIM-NET-06: on Windows the cookie is created with an owner-only access-control list, and a cookie
    /// file that merely inherits its folder's permissions is not read and is replaced.
    #[cfg(windows)]
    #[test]
    fn on_windows_the_cookie_has_an_owner_only_list() {
        let dir = env::temp_dir().join(format!("xcr_admin_cookie_win_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        let token = load_or_create_admin_token(&dir).unwrap();
        assert!(is_owner_only(&cookie));
        assert_eq!(read_admin_token(&dir), Some(token));

        fs::remove_file(&cookie).unwrap();
        fs::write(&cookie, encode_hex_32(&token)).unwrap();
        assert!(!is_owner_only(&cookie));
        assert_eq!(read_admin_token(&dir), None);
        let fresh = load_or_create_admin_token(&dir).unwrap();
        assert_ne!(fresh, token);
        assert!(is_owner_only(&cookie));

        let runtime = dir.join("runtime");
        write_runtime_cookie(&runtime, 9605, encode_hex_32(&fresh).as_bytes()).unwrap();
        assert!(is_owner_only(&runtime));
        assert_eq!(read_runtime_cookie(&runtime, 9605), Some(fresh));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_or_create_admin_token_secures_data_dir_and_rejects_unprotected_bound_port() {
        let dir = env::temp_dir().join(format!(
            "xcr_admin_cookie_h7_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let token = load_or_create_admin_token(&dir).unwrap();
        assert!(is_owner_only(&dir));
        assert!(is_owner_only(&dir.join(ADMIN_COOKIE_FILE)));

        // A plain (non-owner-only) bound_port.txt is rejected even when require_port is false.
        let bp = dir.join(BOUND_PORT_FILE);
        fs::write(&bp, "9701\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bp, fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert!(!is_owner_only(&bp));
        assert_eq!(admin_token_for_port(&dir, 9701, false), None);
        assert_eq!(admin_token_for_port(&dir, 9701, true), None);

        // An owner-only bound_port.txt with matching port succeeds; mismatched port fails.
        write_owner_only_file(&bp, b"9701\n").unwrap();
        assert_eq!(admin_token_for_port(&dir, 9701, true), Some(token));
        assert_eq!(admin_token_for_port(&dir, 9702, true), None);
        assert_eq!(admin_token_for_port(&dir, 9702, false), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_admin_cookie_and_env_fail_closed_without_ambient_fallback_h02() {
        let _guard = TEST_GLOBAL_COOKIE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_explicit_admin_cookie_path(None);

        let base = env::temp_dir().join(format!(
            "xcr_admin_h02_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        create_owner_only_dir(&base).unwrap();

        let mainnet_dir = base.join("mainnet");
        let testnet_dir = base.join("testnet");
        let mainnet_port = 64901u16;
        let testnet_port = 64902u16;

        let (mainnet_guard, _reg1) =
            AdminCookieGuard::launch(mainnet_dir.clone(), mainnet_port).unwrap();
        let (testnet_guard, _reg2) =
            AdminCookieGuard::launch(testnet_dir.clone(), testnet_port).unwrap();
        let mainnet_addr: SocketAddr = format!("127.0.0.1:{mainnet_port}").parse().unwrap();
        let testnet_addr: SocketAddr = format!("127.0.0.1:{testnet_port}").parse().unwrap();

        // Sanity: without explicit override, each port resolves its own token from in-process/runtime.
        assert_eq!(
            resolve_admin_token_inner(mainnet_addr, None),
            Some(mainnet_guard.token_bytes())
        );
        assert_eq!(
            resolve_admin_token_inner(testnet_addr, None),
            Some(testnet_guard.token_bytes())
        );

        // Regression (`14 H-02`): explicit `--admin-cookie` pointing at Testnet dir/file MUST
        // return `None` when targeting Mainnet port — NEVER falling back to Mainnet's runtime
        // cookie, in-process token, or ambient `XCR_ADMIN_COOKIE` hex token!
        let ambient_hex = encode_hex_32(&mainnet_guard.token_bytes());
        set_explicit_admin_cookie_path(Some(testnet_dir.join(ADMIN_COOKIE_FILE)));
        assert_eq!(
            resolve_admin_token_inner(mainnet_addr, Some(ambient_hex.trim())),
            None,
            "mismatched --admin-cookie must fail closed and never fall back to XCR_ADMIN_COOKIE or runtime cookies"
        );
        assert_eq!(
            resolve_admin_token_inner(testnet_addr, Some(ambient_hex.trim())),
            Some(testnet_guard.token_bytes())
        );

        // Missing explicit `--admin-cookie` path MUST also fail closed (`None`).
        set_explicit_admin_cookie_path(Some(base.join("nonexistent.cookie")));
        assert_eq!(
            resolve_admin_token_inner(mainnet_addr, Some(ambient_hex.trim())),
            None
        );
        set_explicit_admin_cookie_path(None);

        // Regression (`14 H-02`): explicit `XCR_ADMIN_COOKIE=<testnet_path>` MUST fail closed on
        // Mainnet port and NEVER fall back to Mainnet's in-process/runtime cookie.
        let testnet_cookie_str = testnet_dir.join(ADMIN_COOKIE_FILE);
        assert_eq!(
            resolve_admin_token_inner(mainnet_addr, testnet_cookie_str.to_str()),
            None,
            "mismatched XCR_ADMIN_COOKIE path must fail closed without falling back"
        );
        assert_eq!(
            resolve_admin_token_inner(testnet_addr, testnet_cookie_str.to_str()),
            Some(testnet_guard.token_bytes())
        );

        drop(testnet_guard);
        drop(mainnet_guard);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn admin_cookie_guard_rotates_on_launch_and_cleans_up_on_drop_h01() {
        let _guard = TEST_GLOBAL_COOKIE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set_explicit_admin_cookie_path(None);

        let dir = env::temp_dir().join(format!(
            "xcr_admin_h01_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let port = 64903u16;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        let first_token = {
            let (guard, _reg) = AdminCookieGuard::launch(dir.clone(), port).unwrap();
            let tok = guard.token_bytes();
            assert!(dir.join(ADMIN_COOKIE_FILE).is_file());
            assert!(dir.join(BOUND_PORT_FILE).is_file());
            assert_eq!(resolve_admin_token_inner(addr, None), Some(tok));
            assert_eq!(
                resolve_admin_token_zeroizing(addr).map(|z| *z.as_bytes()),
                Some(tok)
            );
            tok
        };

        // After Drop (shutdown), `bound_port.txt` and runtime/in-process port registration are gone.
        assert!(
            !dir.join(BOUND_PORT_FILE).exists(),
            "AdminCookieGuard::drop must remove bound_port.txt"
        );
        assert_eq!(
            resolve_admin_token_inner(addr, None),
            None,
            "AdminCookieGuard::drop must clear in-process and runtime port-<port>.cookie"
        );

        // Relaunching rotates `admin.cookie` to a brand-new secret.
        let (guard2, _reg2) = AdminCookieGuard::launch(dir.clone(), port).unwrap();
        assert_ne!(
            guard2.token_bytes(),
            first_token,
            "relaunch must rotate admin.cookie to a fresh 256-bit secret"
        );
        drop(guard2);
        assert!(!dir.join(BOUND_PORT_FILE).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
