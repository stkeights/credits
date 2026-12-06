//! The phrase is typed at the terminal, or read from one line of standard input.
//! It is never taken from the command line.

use std::io::{self, BufRead, Write};

use xcr_secrets::{ZeroizingPassphrase, wipe_vec};

/// The phrase for this run.
pub fn read_phrase(from_stdin: bool) -> io::Result<ZeroizingPassphrase> {
    if from_stdin {
        let mut line = String::new();
        let read_res = io::stdin().lock().read_line(&mut line);
        let phrase = ZeroizingPassphrase::new(line);
        read_res?;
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

#[cfg(unix)]
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::fs::OpenOptions;
    use std::path::Path;
    use std::process::{Command, Stdio};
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
    let stty = |arg: &str| {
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
    };
    let mut out = tty.try_clone()?;
    out.write_all(label.as_bytes())?;
    out.flush()?;
    stty("-echo")?;
    let mut line = String::new();
    let read = io::BufReader::new(tty.try_clone()?).read_line(&mut line);
    let phrase = ZeroizingPassphrase::new(line);
    let restored = stty("echo");
    let _ = out.write_all(b"\n");
    read?;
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
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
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
    eprintln!();
    if !out.status.success() {
        wipe_vec(&mut out.stdout);
        return Err(io::Error::other("the phrase prompt failed"));
    }
    let text = match String::from_utf8(out.stdout) {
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
        let ps = system32_powershell();
        assert!(ps.is_absolute(), "{ps:?}");
        let lower = ps.to_string_lossy().to_ascii_lowercase();
        assert!(
            lower.ends_with(r"\system32\windowspowershell\v1.0\powershell.exe"),
            "{ps:?}"
        );
    }
}
