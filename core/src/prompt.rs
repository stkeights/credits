//! The phrase is typed at the terminal, or read from one line of standard input.
//! It is never taken from the command line.

use std::io::{self, BufRead, Write};

use xcr_secrets::ZeroizingPassphrase;

/// The phrase for this run.
pub fn read_phrase(from_stdin: bool) -> io::Result<ZeroizingPassphrase> {
    if from_stdin {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        if line.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--password-stdin: standard input is empty",
            ));
        }
        return Ok(ZeroizingPassphrase::new(line));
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
    let stty = |arg: &str| {
        Command::new("stty")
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
    let restored = stty("echo");
    let _ = out.write_all(b"\n");
    read?;
    restored?;
    Ok(ZeroizingPassphrase::new(line))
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
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::process::{Command, Stdio};
    eprint!("{label}");
    let _ = io::stderr().flush();
    let child = Command::new("powershell.exe")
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
    let out = child.wait_with_output()?;
    eprintln!();
    if !out.status.success() {
        return Err(io::Error::other("the phrase prompt failed"));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the phrase is not UTF-8"))?;
    Ok(ZeroizingPassphrase::new(text))
}

#[cfg(all(test, not(unix)))]
mod windows_prompt {
    use super::HIDDEN_PROMPT;

    #[test]
    fn the_console_prompt_is_allowed_to_read() {
        let args = ["-NoProfile", "-Command", HIDDEN_PROMPT];
        assert!(!args.contains(&"-NonInteractive"));
        assert!(HIDDEN_PROMPT.contains("Read-Host -AsSecureString"));
        assert!(HIDDEN_PROMPT.contains("UTF8Encoding $false"));
        assert!(HIDDEN_PROMPT.contains("ZeroFreeBSTR"));
    }
}
