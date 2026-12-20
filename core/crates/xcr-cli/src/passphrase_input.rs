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

//! Where `xcr-cli` gets wallet passphrases and CLI secrets: a no-echo prompt on the terminal,
//! standard input (`--password-stdin` or `-`), or an owner-only file (`@<path>`).
//!
//! A passphrase is never taken from the command line (where every user of the machine can read it
//! in the process list) or from the environment. All secret buffers are read unbuffered
//! byte-by-byte into preallocated zeroizing memory (`H5`) and wiped with volatile writes on drop
//! or error.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_cli::{PassphrasePrompt, WalletFile};
use xcr_sdk::ZeroizingPassphrase;
use xcr_secrets::{read_owner_only_file, zeroize_bytes, zeroize_vec};

/// Preallocated secret line buffer capacity (avoids heap reallocations for normal passphrases).
const SECRET_LINE_INITIAL_CAP: usize = 4_096;
/// Hard cap on a single secret input line (1 MiB) so malformed streams cannot exhaust memory.
const MAX_SECRET_LINE_BYTES: usize = 1024 * 1024;

/// A UTF-8 secret string whose backing heap bytes are scrubbed with volatile writes on `Drop`.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct ZeroizingString(String);

impl ZeroizingString {
    pub(crate) fn new(s: String) -> Self {
        Self(s)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns a new [`ZeroizingString`] with leading and trailing whitespace trimmed, without
    /// leaving an unzeroed intermediate `String`.
    pub(crate) fn trimmed_owned(&self) -> Self {
        Self(self.0.trim().to_owned())
    }
}

impl Deref for ZeroizingString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ZeroizingString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        zeroize_vec(&mut bytes);
    }
}

/// A byte buffer holding secret input that scrubs its contents on `Drop`, on growth reallocation,
/// and on UTF-8 decoding failure (`H5`).
pub(crate) struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    pub(crate) fn from_vec(v: Vec<u8>) -> Self {
        Self(v)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Appends one byte; if capacity growth is needed, explicitly zeroizes the previous allocation
    /// before releasing it.
    pub(crate) fn push_zeroizing(&mut self, b: u8) -> io::Result<()> {
        if self.0.len() >= MAX_SECRET_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "secret input exceeds maximum allowed length",
            ));
        }
        if self.0.len() == self.0.capacity() {
            let new_cap = (self.0.capacity().max(256).saturating_mul(2)).min(MAX_SECRET_LINE_BYTES);
            let mut next = Vec::with_capacity(new_cap);
            next.extend_from_slice(&self.0);
            let mut old = std::mem::replace(&mut self.0, next);
            zeroize_vec(&mut old);
        }
        self.0.push(b);
        Ok(())
    }

    pub(crate) fn strip_trailing_cr(&mut self) {
        if self.0.last() == Some(&b'\r') {
            self.0.pop();
        }
    }

    pub(crate) fn into_zeroizing_string(mut self) -> io::Result<ZeroizingString> {
        let bytes = std::mem::take(&mut self.0);
        match String::from_utf8(bytes) {
            Ok(s) => Ok(ZeroizingString::new(s)),
            Err(e) => {
                let mut bad = e.into_bytes();
                zeroize_vec(&mut bad);
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "secret input is not UTF-8",
                ))
            }
        }
    }

    pub(crate) fn into_passphrase(mut self) -> io::Result<ZeroizingPassphrase> {
        let bytes = std::mem::take(&mut self.0);
        match String::from_utf8(bytes) {
            Ok(s) => Ok(ZeroizingPassphrase::new(s)),
            Err(e) => {
                let mut bad = e.into_bytes();
                zeroize_vec(&mut bad);
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "passphrase is not UTF-8",
                ))
            }
        }
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

/// Reads a single line unbuffered, one byte at a time, into a preallocated [`ZeroizingBytes`]
/// buffer without `BufReader` or `StdinLock::read_line` (`H5`).
///
/// Returns `Ok(None)` immediately on EOF with zero bytes read; strips a single trailing `\n`
/// (and optional preceding `\r`).
pub(crate) fn read_line_unbuffered<R: Read>(reader: &mut R) -> io::Result<Option<ZeroizingBytes>> {
    let mut buf = ZeroizingBytes::with_capacity(SECRET_LINE_INITIAL_CAP);
    let mut byte = [0u8; 1];
    let mut saw_any = false;
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                zeroize_bytes(&mut byte);
                return Ok(saw_any.then_some(buf));
            }
            Ok(_) => {
                saw_any = true;
                let b = byte[0];
                zeroize_bytes(&mut byte);
                if b == b'\n' {
                    buf.strip_trailing_cr();
                    return Ok(Some(buf));
                }
                buf.push_zeroizing(b)?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                zeroize_bytes(&mut byte);
                return Err(e);
            }
        }
    }
}

/// Reads all lines unbuffered byte-by-byte from `reader` into [`ZeroizingPassphrase`] entries.
pub(crate) fn read_all_lines_unbuffered<R: Read>(
    reader: &mut R,
) -> io::Result<VecDeque<ZeroizingPassphrase>> {
    let mut lines = VecDeque::new();
    while let Some(buf) = read_line_unbuffered(reader)? {
        lines.push_back(buf.into_passphrase()?);
    }
    Ok(lines)
}

/// Reads a single owner-only secret file (`@<path>`) into a trimmed [`ZeroizingString`], wiping
/// the raw bytes on UTF-8 error or drop (`H5`, `H7`).
fn read_owner_only_secret_file(flag: &str, path: &Path) -> io::Result<ZeroizingString> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{flag}: expected file path after `@`"),
        ));
    }
    let raw = read_owner_only_file(path)
        .map_err(|e| io::Error::new(e.kind(), format!("{flag} @{}: {e}", path.display())))?;
    let secret = ZeroizingBytes::from_vec(raw).into_zeroizing_string()?;
    let trimmed = secret.trimmed_owned();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{flag} @{}: secret file is empty", path.display()),
        ));
    }
    Ok(trimmed)
}

/// How this run gets passphrases.
#[derive(Clone)]
pub(crate) enum PassphraseInput {
    /// Ask on the terminal, without echo, when a passphrase is needed.
    Terminal,
    /// Lines read once from standard input (`--password-stdin`), handed out in order.
    Stdin(Arc<Mutex<VecDeque<ZeroizingPassphrase>>>),
}

impl PassphraseInput {
    /// `--password-stdin`: reads all of standard input unbuffered byte-by-byte into zeroizing
    /// buffers, one passphrase per line.
    pub(crate) fn from_stdin() -> io::Result<Self> {
        let mut stdin = io::stdin();
        let lines = read_all_lines_unbuffered(&mut stdin)?;
        if lines.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--password-stdin: standard input is empty",
            ));
        }
        Ok(Self::Stdin(Arc::new(Mutex::new(lines))))
    }

    /// The next passphrase line, or a terminal prompt showing `label`.
    pub(crate) fn next(&self, label: &str) -> io::Result<ZeroizingPassphrase> {
        match self {
            Self::Terminal => read_hidden(label),
            Self::Stdin(lines) => lines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("--password-stdin: no line left for {label}"),
                    )
                }),
        }
    }

    /// Recovery words (`recover`, `century-recover`): the next line with `--password-stdin`
    /// (after the wallet's passphrase), or typed at a hidden prompt. Never the command line.
    pub(crate) fn recovery_words(&self, label: &str) -> io::Result<ZeroizingPassphrase> {
        let words = self.next(label).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => io::Error::new(
                io::ErrorKind::NotFound,
                "there is no terminal to type the recovery words at; pipe them in with --password-stdin (the wallet's passphrase on the first line, the words on the second)",
            ),
            _ => e,
        })?;
        if words.as_str().trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no recovery words were given",
            ));
        }
        Ok(words)
    }

    /// A new passphrase: the next line, or typed twice on the terminal.
    pub(crate) fn new_passphrase(&self, what: &str) -> io::Result<ZeroizingPassphrase> {
        let first = self.next(&format!("New passphrase for {what}: "))?;
        if matches!(self, Self::Terminal) {
            let again = read_hidden("Type it again: ")?;
            if again != first {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the two passphrases differ",
                ));
            }
        }
        if first.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the new passphrase is empty",
            ));
        }
        Ok(first)
    }

    /// The `--wallet` file. With `--password-stdin` its passphrase is the first line, taken now;
    /// on a terminal it is asked for the first time an encrypted file is opened.
    pub(crate) fn wallet(&self, path: PathBuf) -> io::Result<WalletFile> {
        match self {
            Self::Stdin(_) => {
                let pass = self.next("the wallet's passphrase")?;
                Ok(WalletFile::with_passphrase(path, pass))
            }
            Self::Terminal => Ok(WalletFile::asking(path, terminal_prompt())),
        }
    }

    /// Another wallet named on the command line (a sponsor's, an existing `--new-wallet`): its
    /// passphrase is the next line, or asked for on the terminal, when it is encrypted.
    pub(crate) fn other_wallet(&self, path: PathBuf) -> WalletFile {
        let input = self.clone();
        let prompt: PassphrasePrompt =
            Arc::new(move |p: &Path| input.next(&format!("Passphrase for {}: ", p.display())));
        WalletFile::asking(path, prompt)
    }

    /// Resolves a secret CLI flag value (`--preimage`, `--shares-list`, `--cards`, `--duress-pin`,
    /// `--viewing-key`, `--executor-key`, `--session-key`, `--voucher`, `--check`, `--code`, etc.):
    /// - `"-"` reads one line unbuffered from standard input into a [`ZeroizingString`];
    /// - `"@<path>"` reads an owner-only file via [`xcr_secrets::read_owner_only_file`] (and for
    ///   comma-separated `@<path1>,@<path2>` on `--shares-list`, reads each owner-only file);
    /// - any other literal is wrapped in [`ZeroizingString`].
    pub(crate) fn resolve_secret_arg(
        &self,
        flag: &str,
        value: &str,
    ) -> io::Result<ZeroizingString> {
        if value == "-" {
            return match self {
                Self::Stdin(lines) => {
                    let next = lines
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front()
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("{flag} -: no line left on standard input"),
                            )
                        })?;
                    let trimmed = ZeroizingString::new(next.as_str().trim().to_owned());
                    if trimmed.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("{flag} -: standard input line is empty"),
                        ));
                    }
                    Ok(trimmed)
                }
                Self::Terminal => {
                    let mut stdin = io::stdin();
                    let Some(buf) = read_line_unbuffered(&mut stdin)? else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("{flag} -: standard input is empty"),
                        ));
                    };
                    let secret = buf.into_zeroizing_string()?;
                    let trimmed = secret.trimmed_owned();
                    if trimmed.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("{flag} -: standard input is empty"),
                        ));
                    }
                    Ok(trimmed)
                }
            };
        }
        if let Some(stripped) = value.strip_prefix('@') {
            if flag == "--shares-list" && value.contains(',') {
                let mut combined = ZeroizingBytes::with_capacity(SECRET_LINE_INITIAL_CAP);
                let mut first = true;
                for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let part = if let Some(path) = item.strip_prefix('@') {
                        read_owner_only_secret_file(flag, Path::new(path))?
                    } else {
                        ZeroizingString::new(item.to_owned())
                    };
                    if !first {
                        combined.push_zeroizing(b',')?;
                    }
                    first = false;
                    for &b in part.as_bytes() {
                        combined.push_zeroizing(b)?;
                    }
                }
                return combined.into_zeroizing_string();
            }
            return read_owner_only_secret_file(flag, Path::new(stripped));
        }
        Ok(ZeroizingString::new(value.to_owned()))
    }

    #[cfg(test)]
    pub(crate) fn from_lines_for_test(lines: &[&str]) -> Self {
        let q = lines
            .iter()
            .map(|s| ZeroizingPassphrase::new((*s).to_owned()))
            .collect();
        Self::Stdin(Arc::new(Mutex::new(q)))
    }
}

fn terminal_prompt() -> PassphrasePrompt {
    Arc::new(|path: &Path| read_hidden(&format!("Passphrase for {}: ", path.display())))
}

/// Fixed absolute Unix `stty` system locations (never bare `$PATH` lookup, `H5`).
#[cfg_attr(not(unix), allow(dead_code))]
const UNIX_STTY_CANDIDATES: &[&str] = &["/bin/stty", "/usr/bin/stty"];

/// Resolves the first existing regular binary from a fixed list of absolute system paths.
#[cfg_attr(not(unix), allow(dead_code))]
fn resolve_fixed_unix_binary(candidates: &[&str], name: &str) -> io::Result<PathBuf> {
    for &raw in candidates {
        let p = Path::new(raw);
        if p.is_absolute() && std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file()) {
            return Ok(p.to_path_buf());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("cannot locate system `{name}` in fixed system paths"),
    ))
}

/// Resolves Windows PowerShell via `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`
/// (never bare `$PATH` lookup, `H5`).
#[cfg_attr(unix, allow(dead_code))]
fn windows_powershell_path_from_root(system_root: Option<&OsStr>) -> PathBuf {
    let base = system_root
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    base.join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(not(unix))]
fn resolve_windows_powershell_path() -> io::Result<PathBuf> {
    let path = windows_powershell_path_from_root(std::env::var_os("SystemRoot").as_deref());
    if !path.is_absolute()
        || !std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the wallet is encrypted and fixed system powershell.exe is unavailable; pipe the passphrase in with --password-stdin",
        ));
    }
    Ok(path)
}

/// RAII guard that restores `stty echo` on drop even on early return, error, or panic (`H5`).
#[cfg(unix)]
struct SttyEchoGuard {
    stty_path: PathBuf,
    tty: std::fs::File,
    restored: bool,
}

#[cfg(unix)]
impl SttyEchoGuard {
    fn run_stty(stty_path: &Path, tty: &std::fs::File, arg: &str) -> io::Result<()> {
        use std::process::{Command, Stdio};
        Command::new(stty_path)
            .arg(arg)
            .stdin(Stdio::from(tty.try_clone()?))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .and_then(|s| {
                s.success()
                    .then_some(())
                    .ok_or_else(|| io::Error::other("stty failed"))
            })
    }

    fn disable_echo(stty_path: PathBuf, tty: std::fs::File) -> io::Result<Self> {
        Self::run_stty(&stty_path, &tty, "-echo")?;
        Ok(Self {
            stty_path,
            tty,
            restored: false,
        })
    }

    fn restore(mut self) -> io::Result<()> {
        self.restored = true;
        Self::run_stty(&self.stty_path, &self.tty, "echo")
    }
}

#[cfg(unix)]
impl Drop for SttyEchoGuard {
    fn drop(&mut self) {
        if !self.restored {
            self.restored = true;
            let _ = Self::run_stty(&self.stty_path, &self.tty, "echo");
        }
    }
}

/// Shows `label` on the terminal and reads one line unbuffered with echo off (`H5`).
#[cfg(unix)]
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::fs::OpenOptions;
    use std::io::Write;
    let no_tty = |_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "the wallet is encrypted and there is no terminal to ask for its passphrase; pipe it in with --password-stdin",
        )
    };
    let stty_path = resolve_fixed_unix_binary(UNIX_STTY_CANDIDATES, "stty")?;
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(no_tty)?;
    let mut out = tty.try_clone()?;
    out.write_all(label.as_bytes())?;
    out.flush()?;
    // Refuse to read with echo on: a passphrase must never show on the screen.
    let echo_guard = SttyEchoGuard::disable_echo(stty_path, tty.try_clone()?)?;
    let mut reader = tty.try_clone()?;
    let read_res = read_line_unbuffered(&mut reader);
    let restored = echo_guard.restore();
    let _ = out.write_all(b"\n");
    let line_bytes = read_res?.unwrap_or_else(|| ZeroizingBytes::with_capacity(0));
    restored?;
    line_bytes.into_passphrase()
}

/// Shows `label` and reads one line with PowerShell's hidden `Read-Host -AsSecureString` using
/// a fixed absolute `%SystemRoot%` path and zeroized output handling (`H5`).
#[cfg(not(unix))]
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::process::{Command, Stdio};
    let ps_exe = resolve_windows_powershell_path()?;
    eprint!("{label}");
    let mut out = Command::new(&ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$s = Read-Host -AsSecureString; $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }",
        ])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the wallet is encrypted and no hidden prompt is available; pipe the passphrase in with --password-stdin",
            )
        })?;
    eprintln!();
    // Immediately wrap stdout/stderr so bytes are scrubbed even on failure or invalid UTF-8.
    let stdout_bytes = ZeroizingBytes::from_vec(std::mem::take(&mut out.stdout));
    zeroize_vec(&mut out.stderr);
    if !out.status.success() {
        return Err(io::Error::other("the passphrase prompt failed"));
    }
    stdout_bytes.into_passphrase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn resolve_secret_arg_reads_dash_from_stdin_queue_and_passes_literals() {
        let input =
            PassphraseInput::from_lines_for_test(&["wallet-pass", "  deadbeef01  ", "98765432"]);
        let _wallet = input.wallet(PathBuf::from("test.wallet")).unwrap();
        assert_eq!(
            input
                .resolve_secret_arg("--preimage", "literal")
                .unwrap()
                .as_str(),
            "literal"
        );
        assert_eq!(
            input
                .resolve_secret_arg("--preimage", "-")
                .unwrap()
                .as_str(),
            "deadbeef01"
        );
        assert_eq!(
            input
                .resolve_secret_arg("--duress-pin", "-")
                .unwrap()
                .as_str(),
            "98765432"
        );
        assert!(input.resolve_secret_arg("--shares-list", "-").is_err());
    }

    #[test]
    fn unbuffered_reader_handles_crlf_lf_eof_and_wipes_invalid_utf8() {
        let mut r = Cursor::new(b"first pass\r\nsecond pass\nthird pass".to_vec());
        let lines = read_all_lines_unbuffered(&mut r).unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].as_str(), "first pass");
        assert_eq!(lines[1].as_str(), "second pass");
        assert_eq!(lines[2].as_str(), "third pass");

        let mut empty = Cursor::new(Vec::<u8>::new());
        assert!(read_all_lines_unbuffered(&mut empty).unwrap().is_empty());

        let mut bad_utf8 = Cursor::new(vec![0x61, 0xFF, 0xFE, b'\n']);
        let err = read_all_lines_unbuffered(&mut bad_utf8).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn zeroizing_bytes_grows_beyond_initial_capacity_cleanly() {
        let payload = "A".repeat(SECRET_LINE_INITIAL_CAP + 512);
        let mut r = Cursor::new(format!("{payload}\n").into_bytes());
        let line = read_line_unbuffered(&mut r).unwrap().unwrap();
        let s = line.into_zeroizing_string().unwrap();
        assert_eq!(s.as_str(), payload);
        assert_eq!(format!("{s:?}"), "<redacted>");
    }

    #[test]
    fn resolve_secret_arg_reads_at_owner_only_file_and_rejects_missing_or_open() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_secret_at_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let secret_file = dir.join("duress.pin");
        xcr_secrets::write_owner_only_file(&secret_file, b"  91827364\n").unwrap();

        let input = PassphraseInput::Terminal;
        let arg = format!("@{}", secret_file.display());
        let resolved = input.resolve_secret_arg("--duress-pin", &arg).unwrap();
        assert_eq!(resolved.as_str(), "91827364");

        // World-readable / inherited-ACL plain file must be rejected by read_owner_only_file.
        let open_file = dir.join("open.pin");
        std::fs::write(&open_file, b"91827364\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&open_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let open_arg = format!("@{}", open_file.display());
        assert!(input.resolve_secret_arg("--duress-pin", &open_arg).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fixed_system_paths_are_absolute_and_never_bare_path_names() {
        for &p in UNIX_STTY_CANDIDATES {
            assert!(p.starts_with('/'), "stty path must be absolute: {p}");
        }
        let ps = windows_powershell_path_from_root(Some(OsStr::new(r"C:\Windows")));
        assert_eq!(
            ps,
            PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        );
        // Relative SystemRoot is ignored in favor of fixed C:\Windows fallback.
        let fallback = windows_powershell_path_from_root(Some(OsStr::new("relative")));
        assert_eq!(
            fallback,
            PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        );
    }
}
