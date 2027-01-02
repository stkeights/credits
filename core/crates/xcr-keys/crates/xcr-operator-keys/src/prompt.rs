// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Sam Keightley and Credits (XCR) Contributors

//! The phrase is typed at the terminal, or read from one line of standard input.
//! It is never taken from the command line.

use std::io::{self, Read, Write};

use xcr_secrets::{ZeroizingPassphrase, wipe_bytes, wipe_vec};

/// Hard ceiling for a single passphrase line (4 KiB), pre-allocated so reading never reallocates
/// and leaves orphaned heap fragments behind.
const MAX_PHRASE_LINE_BYTES: usize = 4096;

/// Reads a single line byte-by-byte directly into a fixed-capacity zeroizing buffer, avoiding
/// `BufReader`'s unzeroized 8 KiB internal buffer.
fn read_line_unbuffered<R: Read>(reader: &mut R) -> io::Result<ZeroizingPassphrase> {
    let mut buf = Vec::with_capacity(MAX_PHRASE_LINE_BYTES);
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                let b = byte[0];
                if b == b'\n' {
                    break;
                }
                if buf.len() >= MAX_PHRASE_LINE_BYTES {
                    wipe_bytes(&mut byte);
                    wipe_vec(&mut buf);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the phrase exceeds the 4096-byte limit",
                    ));
                }
                buf.push(b);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                wipe_bytes(&mut byte);
                wipe_vec(&mut buf);
                return Err(e);
            }
        }
    }
    wipe_bytes(&mut byte);
    let text = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            let mut bad = e.into_bytes();
            wipe_vec(&mut bad);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the phrase is not UTF-8",
            ));
        }
    };
    Ok(ZeroizingPassphrase::new(text))
}

/// Reads one line from standard input without pulling into `BufReader` where the OS allows opening
/// raw fd 0 under `#![forbid(unsafe_code)]`.
///
/// On Unix, opening `/dev/fd/0` (falling back to `/dev/stdin`) reads directly from file descriptor
/// 0 via `File::read` without touching `std::io::Stdin`'s static 8 KiB `BufReader`. On Windows,
/// `#![forbid(unsafe_code)]` precludes raw `ReadFile` FFI, so `--password-stdin` falls back to
/// `std::io::stdin().lock()` (which internally buffers in std); interactive runs use `read_hidden`
/// via `Read-Host -AsSecureString` + `ZeroFreeBSTR` instead.
fn read_stdin_line() -> io::Result<ZeroizingPassphrase> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        if let Ok(mut raw_stdin) = OpenOptions::new()
            .read(true)
            .open("/dev/fd/0")
            .or_else(|_| OpenOptions::new().read(true).open("/dev/stdin"))
        {
            return read_line_unbuffered(&mut raw_stdin);
        }
    }
    let mut stdin = io::stdin().lock();
    read_line_unbuffered(&mut stdin)
}

/// The phrase for this run.
pub fn read_phrase(from_stdin: bool) -> io::Result<ZeroizingPassphrase> {
    if from_stdin {
        let phrase = read_stdin_line()?;
        if phrase.as_str().trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--password-stdin: standard input is empty",
            ));
        }
        return Ok(phrase);
    }
    let first = read_hidden("Phrase you will remember: ")?;
    let again = read_hidden("Type it again: ")?;
    if first != again {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the two phrases differ",
        ));
    }
    Ok(first)
}

/// RAII guard restoring terminal echo on every exit or error path so `/dev/tty` is never left
/// stuck in `-echo`.
#[cfg(any(unix, test))]
struct EchoRestoreGuard<F: FnMut() -> io::Result<()>> {
    restore: F,
    active: bool,
}

#[cfg(any(unix, test))]
impl<F: FnMut() -> io::Result<()>> EchoRestoreGuard<F> {
    fn armed(restore: F) -> Self {
        Self {
            restore,
            active: true,
        }
    }

    fn disarm_and_restore(&mut self) -> io::Result<()> {
        if self.active {
            self.active = false;
            (self.restore)()
        } else {
            Ok(())
        }
    }
}

#[cfg(any(unix, test))]
impl<F: FnMut() -> io::Result<()>> Drop for EchoRestoreGuard<F> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let _ = (self.restore)();
        }
    }
}

/// Validates and copies a single UTF-8 passphrase line from a subprocess stdout buffer into a
/// [`ZeroizingPassphrase`], then immediately zeroizes `buf` on every success and error path so no
/// plaintext copy remains on the heap.
#[cfg(any(not(unix), test))]
fn passphrase_from_output_bytes(buf: &mut Vec<u8>) -> io::Result<ZeroizingPassphrase> {
    let result = (|| -> io::Result<ZeroizingPassphrase> {
        if buf.len() > MAX_PHRASE_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the phrase exceeds the 4096-byte limit",
            ));
        }
        let text = std::str::from_utf8(buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the phrase is not UTF-8"))?;
        let trimmed = text.strip_suffix('\n').unwrap_or(text);
        let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
        let mut owned = String::with_capacity(trimmed.len());
        owned.push_str(trimmed);
        Ok(ZeroizingPassphrase::new(owned))
    })();
    wipe_vec(buf);
    result
}

#[cfg(unix)]
fn stty_run(stty_bin: &str, tty: &std::fs::File, arg: &str) -> io::Result<()> {
    use std::process::{Command, Stdio};
    Command::new(stty_bin)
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

#[cfg(unix)]
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::fs::OpenOptions;
    use std::path::Path;
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "there is no terminal to type the phrase at; pipe it in with --password-stdin",
            )
        })?;
    let stty_bin = ["/bin/stty", "/usr/bin/stty"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/bin/stty");
    let guard_tty = tty.try_clone()?;
    let mut out = tty.try_clone()?;
    let mut tty_in = tty.try_clone()?;
    out.write_all(label.as_bytes())?;
    out.flush()?;
    stty_run(stty_bin, &tty, "-echo")?;
    let mut echo_guard = EchoRestoreGuard::armed(|| stty_run(stty_bin, &guard_tty, "echo"));
    let read = read_line_unbuffered(&mut tty_in);
    let restored = echo_guard.disarm_and_restore();
    let _ = out.write_all(b"\n");
    let phrase = read?;
    restored?;
    Ok(phrase)
}

/// One hidden line, written to stdout as UTF-8 with no byte-order mark.
///
/// `-NonInteractive` is left out on purpose: it makes `Read-Host` fail at once.
#[cfg(not(unix))]
const HIDDEN_PROMPT: &str = "\
$OutputEncoding = [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$s = Read-Host -AsSecureString
$ptr = [IntPtr]::Zero
$plain = $null
try {
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    [Console]::Out.Write($plain)
} finally {
    if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    $ptr = [IntPtr]::Zero
    $plain = $null
    if ($null -ne $s) { $s.Dispose() }
    $s = $null
    Remove-Variable -Name s, ptr, plain -ErrorAction SilentlyContinue
}
";

#[cfg(not(unix))]
fn system32_powershell() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    root.join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(not(unix))]
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::process::{Command, Stdio};
    eprint!("{label}");
    let _ = io::stderr().flush();
    let child = Command::new(system32_powershell())
        .args(["-NoProfile", "-Command", HIDDEN_PROMPT])
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no hidden prompt is available; pipe the phrase in with --password-stdin",
            )
        })?;
    let mut out = child.wait_with_output()?;
    wipe_vec(&mut out.stderr);
    eprintln!();
    if !out.status.success() {
        wipe_vec(&mut out.stdout);
        return Err(io::Error::other("the phrase prompt failed"));
    }
    passphrase_from_output_bytes(&mut out.stdout)
}

#[cfg(test)]
mod tests {
    use super::{
        EchoRestoreGuard, MAX_PHRASE_LINE_BYTES, passphrase_from_output_bytes, read_line_unbuffered,
    };

    #[test]
    fn unbuffered_reader_reads_one_line_and_enforces_limit() {
        let mut input =
            std::io::Cursor::new(b"correct horse battery staple\nignored second line\n");
        let got = read_line_unbuffered(&mut input).unwrap();
        assert_eq!(got.as_str(), "correct horse battery staple");

        let mut crlf = std::io::Cursor::new(b"correct horse battery staple\r\n");
        let got_crlf = read_line_unbuffered(&mut crlf).unwrap();
        assert_eq!(got_crlf.as_str().trim(), "correct horse battery staple");

        let too_long = vec![b'a'; MAX_PHRASE_LINE_BYTES + 1];
        let mut over = std::io::Cursor::new(too_long);
        assert!(read_line_unbuffered(&mut over).is_err());
    }

    #[test]
    fn echo_restore_guard_restores_on_drop_and_does_not_double_restore() {
        let mut calls = 0usize;
        {
            let _guard = EchoRestoreGuard::armed(|| {
                calls += 1;
                Ok(())
            });
        }
        assert_eq!(calls, 1);

        let mut explicit_calls = 0usize;
        {
            let mut guard = EchoRestoreGuard::armed(|| {
                explicit_calls += 1;
                Ok(())
            });
            guard.disarm_and_restore().unwrap();
        }
        assert_eq!(explicit_calls, 1);
    }

    #[test]
    fn output_buffer_is_zeroized_after_copying_and_on_errors() {
        let mut raw = b"correct horse battery staple\r\n".to_vec();
        let phrase = passphrase_from_output_bytes(&mut raw).unwrap();
        assert_eq!(phrase.as_str(), "correct horse battery staple");
        assert!(raw.is_empty());

        let mut bad_utf8 = vec![0xff, 0xfe, b'x'];
        assert!(passphrase_from_output_bytes(&mut bad_utf8).is_err());
        assert!(bad_utf8.is_empty());

        let mut too_long = vec![b'z'; MAX_PHRASE_LINE_BYTES + 1];
        assert!(passphrase_from_output_bytes(&mut too_long).is_err());
        assert!(too_long.is_empty());
    }
}

#[cfg(all(test, not(unix)))]
mod windows_prompt {
    use super::{HIDDEN_PROMPT, system32_powershell};

    #[test]
    fn the_console_prompt_is_allowed_to_read_via_system32_powershell() {
        let args = ["-NoProfile", "-Command", HIDDEN_PROMPT];
        assert!(!args.contains(&"-NonInteractive"));
        assert!(HIDDEN_PROMPT.contains("Read-Host -AsSecureString"));
        assert!(HIDDEN_PROMPT.contains("UTF8Encoding $false"));
        assert!(HIDDEN_PROMPT.contains("ZeroFreeBSTR"));
        assert!(HIDDEN_PROMPT.contains("Remove-Variable"));
        assert!(HIDDEN_PROMPT.contains("Dispose()"));
        let ps = system32_powershell();
        assert!(ps.is_absolute(), "{ps:?}");
        let lower = ps.to_string_lossy().to_ascii_lowercase();
        assert!(
            lower.ends_with(r"\system32\windowspowershell\v1.0\powershell.exe"),
            "{ps:?}"
        );
    }
}
