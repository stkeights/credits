//! `xcr-operator-keys`: Credits operator keys from one remembered phrase.
//!
//! `launch-key` prints the launch key. `enroll-key` prints the public key Sam gives
//! someone while they make their own key. `authentication-key` makes that key.

mod derive;
mod files;
mod phrase;
mod prompt;
mod sha512;
mod ssh_ed25519;

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process;

use xcr_release::ReleaseAuthority;

use crate::derive::{derive_authentication, derive_classical, derive_enroll};
use crate::files::write_wallet;

/// The launch key already pinned. A keyholder's command refuses this value.
const LAUNCH_KEY: &str = "595bf972fe2a4284ec08efe0715245a8d94ad00857c6e0cb352937ba4508cff9";

#[allow(clippy::enum_variant_names)]
enum Command {
    LaunchKey,
    EnrollKey,
    AuthenticationKey { public_key: String },
}

struct Opts {
    command: Command,
    password_stdin: bool,
    wallet: Option<PathBuf>,
}

pub fn cli_main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return;
    }
    if let Err(e) = run(args) {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

fn run(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let opts = parse(args)?;
    let phrase = prompt::read_phrase(opts.password_stdin)?;
    eprintln!("Stretching the phrase. This takes a few seconds.");
    let _ = io::stderr().flush();
    match opts.command {
        Command::LaunchKey => {
            let seed = derive_classical(phrase.as_str())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let classical = ReleaseAuthority::single_signer(seed.as_bytes());
            print!("{}", launch_key_text(&classical.classical_pubkey_hex()));
            write_optional_wallet(opts.wallet.as_ref(), seed.as_bytes())?;
        }
        Command::EnrollKey => {
            let seed = derive_enroll(phrase.as_str())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let public_key = ReleaseAuthority::single_signer(seed.as_bytes()).authority_key_hex();
            print!("{}", public_key_text(&public_key));
        }
        Command::AuthenticationKey { public_key } => {
            let raw = decode_public_key(&public_key)?;
            let seed = derive_authentication(phrase.as_str(), &raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let authentication =
                ReleaseAuthority::single_signer(seed.as_bytes()).authority_key_hex();
            if authentication == public_key {
                return Err("the authentication key matches the public key. Stop.".into());
            }
            print!("{}", launch_key_text(&authentication));
            write_optional_wallet(opts.wallet.as_ref(), seed.as_bytes())?;
        }
    }
    Ok(())
}

fn write_optional_wallet(path: Option<&PathBuf>, seed: &[u8; 32]) -> io::Result<()> {
    if let Some(path) = path {
        write_wallet(path, seed)?;
        println!("Wrote {}", path.display());
    }
    Ok(())
}

/// The only text `launch-key` and `authentication-key` print: one authentication key.
fn launch_key_text(pubkey_hex: &str) -> String {
    format!("Authentication key : {pubkey_hex}\n")
}

/// The only text `enroll-key` prints: the public key a keyholder types while making theirs.
fn public_key_text(pubkey_hex: &str) -> String {
    format!("Public key : {pubkey_hex}\n")
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Opts, String> {
    let mut args = args.into_iter();
    let name = match args.next() {
        Some(name) => name,
        None => return Err(usage()),
    };
    if !matches!(
        name.as_str(),
        "launch-key" | "enroll-key" | "authentication-key"
    ) {
        return Err(format!("unknown command {name}\n{}", usage()));
    }
    let mut password_stdin = false;
    let mut wallet = None;
    let mut public_key = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--password-stdin" => password_stdin = true,
            "--wallet" => wallet = Some(need(&mut args, "--wallet")?),
            "--public-key" => {
                let value = args
                    .next()
                    .filter(|s| !s.starts_with("--"))
                    .ok_or_else(|| format!("--public-key needs the public key\n{}", usage()))?;
                public_key = Some(canonical_public_key(&value)?);
            }
            other => return Err(format!("unknown argument {other}\n{}", usage())),
        }
    }
    let command = match name.as_str() {
        "launch-key" => {
            if public_key.is_some() {
                return Err(format!("launch-key prints the launch key\n{}", usage()));
            }
            Command::LaunchKey
        }
        "enroll-key" => {
            if public_key.is_some() || wallet.is_some() {
                return Err(format!("enroll-key prints a public key\n{}", usage()));
            }
            Command::EnrollKey
        }
        "authentication-key" => {
            let public_key = public_key.ok_or_else(|| {
                format!(
                    "authentication-key needs --public-key, the public key from enroll-key\n{}",
                    usage()
                )
            })?;
            Command::AuthenticationKey { public_key }
        }
        _ => unreachable!(),
    };
    Ok(Opts {
        command,
        password_stdin,
        wallet,
    })
}

/// The public key from `enroll-key`: 66 hex characters, starting with `04`.
fn canonical_public_key(raw: &str) -> Result<String, String> {
    let hex = raw.trim().to_ascii_lowercase();
    if hex == LAUNCH_KEY {
        return Err("that is the launch key. Use the public key from enroll-key.".to_owned());
    }
    if hex.len() != 66 || !hex.starts_with("04") || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "the public key from enroll-key is 66 hex characters and starts with 04.".to_owned(),
        );
    }
    Ok(hex)
}

fn decode_public_key(hex: &str) -> io::Result<[u8; 33]> {
    let mut out = [0u8; 33];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the public key from enroll-key is 66 hex characters and starts with 04.",
            )
        })?;
    }
    Ok(out)
}

fn need(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<PathBuf, String> {
    args.next()
        .filter(|s| !s.starts_with("--"))
        .map(PathBuf::from)
        .ok_or_else(|| format!("{flag} needs a path\n{}", usage()))
}

fn usage() -> String {
    "\
Usage:
  xcr-operator-keys launch-key [--password-stdin] [--wallet FILE]
  xcr-operator-keys enroll-key [--password-stdin]
  xcr-operator-keys authentication-key --public-key HEX [--password-stdin] [--wallet FILE]

launch-key prints the launch key: Authentication key, 64 hex characters.
enroll-key prints the public key you give someone while they make their key.
That public key is 66 hex characters and starts with 04.
authentication-key makes their authentication key from their phrase and that public key.
It prints Authentication key, 66 hex characters, starting with 04.
The phrase is typed at the terminal (twice), or read from one line with --password-stdin.
It is never a command-line argument.
--wallet writes that key's seed file. A path that already exists is left as it is."
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_key_accepts_its_flags_and_refuses_other_keys() {
        let opts = parse([
            "launch-key".to_owned(),
            "--wallet".to_owned(),
            "E:/classical.wallet".to_owned(),
            "--password-stdin".to_owned(),
        ])
        .unwrap();
        assert!(matches!(opts.command, Command::LaunchKey));
        assert!(opts.password_stdin);
        assert_eq!(opts.wallet.unwrap(), PathBuf::from("E:/classical.wallet"));
        assert!(parse(["launch-key".to_owned(), "--wallet".to_owned()]).is_err());
        assert!(
            parse([
                "launch-key".to_owned(),
                "--phrase".to_owned(),
                "secret".to_owned()
            ])
            .is_err()
        );
        assert!(
            parse([
                "launch-key".to_owned(),
                "--data-dir".to_owned(),
                "D:/node".to_owned()
            ])
            .is_err()
        );
        assert!(
            parse([
                "launch-key".to_owned(),
                "--release-wallet".to_owned(),
                "E:/release.wallet".to_owned(),
            ])
            .is_err()
        );
        assert!(parse(Vec::<String>::new()).is_err());
        assert!(parse(["node".to_owned()]).is_err());
    }

    #[test]
    fn the_launch_text_is_one_classical_pubkey() {
        let hex = "ab".repeat(32);
        let text = launch_key_text(&hex);
        assert_eq!(text, format!("Authentication key : {hex}\n"));
        assert_eq!(text.matches(&hex).count(), 1);
        assert!(!text.contains("release"));
        assert!(!text.contains("Quantum"));
        assert!(!text.contains("member"));
        assert!(!text.contains("node"));
    }

    #[test]
    fn enroll_key_prints_a_public_key_and_writes_no_wallet() {
        let opts = parse(["enroll-key".to_owned(), "--password-stdin".to_owned()]).unwrap();
        assert!(matches!(opts.command, Command::EnrollKey));
        assert!(opts.wallet.is_none());
        assert!(
            parse([
                "enroll-key".to_owned(),
                "--wallet".to_owned(),
                "E:/enroll.wallet".to_owned(),
            ])
            .is_err()
        );
        let text = public_key_text(&"04".repeat(33));
        assert!(text.starts_with("Public key : 04"));
        assert!(!text.contains("Authentication key"));
    }

    #[test]
    fn authentication_key_requires_a_public_key_other_than_the_launch_key() {
        let public_key = "04".repeat(33);
        let opts = parse([
            "authentication-key".to_owned(),
            "--public-key".to_owned(),
            public_key.clone(),
            "--wallet".to_owned(),
            "E:/holder.wallet".to_owned(),
        ])
        .unwrap();
        match opts.command {
            Command::AuthenticationKey { public_key: got } => assert_eq!(got, public_key),
            _ => panic!("authentication-key"),
        }
        assert!(parse(["authentication-key".to_owned()]).is_err());
        match parse([
            "authentication-key".to_owned(),
            "--public-key".to_owned(),
            LAUNCH_KEY.to_owned(),
        ]) {
            Err(e) => assert!(e.contains("launch key")),
            Ok(_) => panic!("accepted the launch key"),
        }
        assert!(
            parse([
                "authentication-key".to_owned(),
                "--public-key".to_owned(),
                "ab".repeat(32),
            ])
            .is_err()
        );
        assert!(
            parse([
                "authentication-key".to_owned(),
                "--public-key".to_owned(),
                "05".repeat(33),
            ])
            .is_err()
        );
    }
}
