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

#[cfg(not(unix))]
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::process::{Command, Stdio};
    eprint!("{label}");
    let _ = io::stderr().flush();
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$s = Read-Host -AsSecureString; [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))",
        ])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no hidden prompt is available; pipe the phrase in with --password-stdin",
            )
        })?;
    eprintln!();
    if !out.status.success() {
        return Err(io::Error::other("the phrase prompt failed"));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the phrase is not UTF-8"))?;
    Ok(ZeroizingPassphrase::new(text))
}
