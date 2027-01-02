// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Sam Keightley and Credits (XCR) Contributors

//! `xcr-operator-keys`: Credits operator keys from one remembered phrase.
//!
//! `launch-key` prints the launch key. `enroll-key` prints the public key Sam gives
//! someone while they make their own key. `authentication-key` makes that key.
//!
//! # Examples
//!
//! Validate a remembered phrase before key stretching:
//!
//! ```
//! let normalized = xcr_operator_keys::accepted_phrase("  correct   horse battery staple ")
//!     .expect("valid four-word phrase");
//! assert_eq!(normalized.as_str(), "correct horse battery staple");
//! assert!(xcr_operator_keys::accepted_phrase("password").is_err());
//! ```
//!
//! Compute the FIPS 180-4 SHA-512 pre-hash fed into Argon2id:
//!
//! ```
//! let digest = xcr_operator_keys::phrase_digest("correct horse battery staple");
//! assert_eq!(digest.len(), 64);
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod derive;
mod files;
mod phrase;
mod prompt;
mod sha512;
mod ssh_ed25519;

pub use crate::derive::{
    PHRASE_KDF, derive_authentication, derive_authentication_with, derive_classical,
    derive_classical_with, derive_enroll, derive_enroll_with, phrase_digest,
};
pub use crate::phrase::accepted_phrase;

use std::env;
use std::io::{self, Write};
use std::process;

use xcr_release::{
    OFFICIAL_RELEASE_AUTHORITY_KEY_HEX, OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX, ReleaseAuthority,
};

/// The classical (64-hex) launch key already pinned. A keyholder's command refuses this value.
const LAUNCH_CLASSICAL_KEY: &str = OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX;

/// The quantum-safe (66-hex) launch key, when pinned. A keyholder's command refuses this value too.
const LAUNCH_AUTHORITY_KEY: &str = OFFICIAL_RELEASE_AUTHORITY_KEY_HEX;

/// The all-zero placeholder commitment (never a valid enroll-key output).
const ZERO_AUTHORITY_PLACEHOLDER: &str =
    "040000000000000000000000000000000000000000000000000000000000000000";

#[allow(clippy::enum_variant_names)]
enum Command {
    LaunchKey,
    EnrollKey,
    AuthenticationKey { public_key: String },
}

struct Opts {
    command: Command,
    password_stdin: bool,
}

/// CLI entrypoint for both `xcr-operator-keys` and the `xcr-keys` compatibility binary.
///
/// # Examples
///
/// ```no_run
/// xcr_operator_keys::cli_main();
/// ```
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
            let launch = ReleaseAuthority::single_signer(seed.as_bytes());
            print!(
                "{}",
                launch_key_record(&launch.classical_pubkey_hex(), &launch.authority_key_hex())
            );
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
            print!("{}", authentication_key_text(&authentication));
        }
    }
    Ok(())
}

/// The launch key from one phrase: the Curve25519 public half and the quantum-safe public half.
fn launch_key_record(classical_hex: &str, quantum_hex: &str) -> String {
    format!("Classical public key: {classical_hex}\nPost-quantum public key: {quantum_hex}\n")
}

/// A keyholder's authentication key. This is not the launch key.
fn authentication_key_text(pubkey_hex: &str) -> String {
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
    let mut public_key = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--password-stdin" => password_stdin = true,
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
            if public_key.is_some() {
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
        _ => return Err(format!("unknown command {name}\n{}", usage())),
    };
    Ok(Opts {
        command,
        password_stdin,
    })
}

/// The public key from `enroll-key`: 66 hex characters, starting with `04`.
fn canonical_public_key(raw: &str) -> Result<String, String> {
    canonical_public_key_against(raw, LAUNCH_CLASSICAL_KEY, LAUNCH_AUTHORITY_KEY)
}

fn canonical_public_key_against(
    raw: &str,
    launch_classical_hex: &str,
    launch_authority_hex: &str,
) -> Result<String, String> {
    let hex = raw.trim().to_ascii_lowercase();
    let blocked_classical = launch_classical_hex.trim().to_ascii_lowercase();
    let blocked_quantum = launch_authority_hex.trim().to_ascii_lowercase();
    if (!blocked_classical.is_empty() && hex == blocked_classical)
        || (!blocked_quantum.is_empty() && hex == blocked_quantum)
    {
        return Err("that is the launch key. Use the public key from enroll-key.".to_owned());
    }
    if hex == ZERO_AUTHORITY_PLACEHOLDER {
        return Err(
            "that is the all-zero placeholder key. Use the public key from enroll-key.".to_owned(),
        );
    }
    if hex.len() != 66 || !hex.starts_with("04") || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "the public key from enroll-key is 66 hex characters and starts with 04.".to_owned(),
        );
    }
    Ok(hex)
}

fn decode_public_key(hex: &str) -> io::Result<[u8; 33]> {
    const BAD_KEY: &str = "the public key from enroll-key is 66 hex characters and starts with 04.";
    if !hex.is_ascii() || hex.len() != 66 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, BAD_KEY));
    }
    let mut out = [0u8; 33];
    for (i, byte) in out.iter_mut().enumerate() {
        let pair = hex
            .get(i * 2..i * 2 + 2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, BAD_KEY))?;
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, BAD_KEY))?;
    }
    Ok(out)
}

fn usage() -> String {
    "\
Usage:
  xcr-operator-keys launch-key [--password-stdin]
  xcr-operator-keys enroll-key [--password-stdin]
  xcr-operator-keys authentication-key --public-key HEX [--password-stdin]

launch-key prints both public halves of the launch key from the phrase on separate lines:
  Classical public key: <64-hex>
  Post-quantum public key: <66-hex starting with 04>
Nothing is written to a file.
enroll-key prints the public key you give someone while they make their key.
That public key is 66 hex characters and starts with 04.
authentication-key makes their authentication key from their phrase and that public key.
It prints Authentication key, 66 hex characters, starting with 04.
The phrase is typed at the terminal (twice), or read from one line with --password-stdin.
It is never a command-line argument."
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_key_accepts_its_flags_and_refuses_other_keys() {
        let opts = parse(["launch-key".to_owned(), "--password-stdin".to_owned()]).unwrap();
        assert!(matches!(opts.command, Command::LaunchKey));
        assert!(opts.password_stdin);
        assert!(
            parse([
                "launch-key".to_owned(),
                "--wallet".to_owned(),
                "E:/classical.wallet".to_owned(),
            ])
            .is_err()
        );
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
    fn the_launch_text_labels_both_public_keys_on_separate_lines() {
        let classical = "ab".repeat(32);
        let quantum = format!("04{}", "cd".repeat(32));
        let text = launch_key_record(&classical, &quantum);
        assert_eq!(
            text,
            format!("Classical public key: {classical}\nPost-quantum public key: {quantum}\n")
        );
        assert_eq!(text.lines().count(), 2);
        assert!(!text.contains("wallet"));
    }

    #[test]
    fn enroll_key_prints_a_public_key_and_writes_no_wallet() {
        let opts = parse(["enroll-key".to_owned(), "--password-stdin".to_owned()]).unwrap();
        assert!(matches!(opts.command, Command::EnrollKey));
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
            "--password-stdin".to_owned(),
        ])
        .unwrap();
        assert!(
            parse([
                "authentication-key".to_owned(),
                "--public-key".to_owned(),
                public_key.clone(),
                "--wallet".to_owned(),
                "E:/holder.wallet".to_owned(),
            ])
            .is_err()
        );
        match opts.command {
            Command::AuthenticationKey { public_key: got } => assert_eq!(got, public_key),
            _ => panic!("authentication-key"),
        }
        assert!(parse(["authentication-key".to_owned()]).is_err());
        match parse([
            "authentication-key".to_owned(),
            "--public-key".to_owned(),
            LAUNCH_CLASSICAL_KEY.to_owned(),
        ]) {
            Err(e) => assert!(e.contains("launch key")),
            Ok(_) => panic!("accepted the classical launch key"),
        }
        // Rejects the 66-hex quantum-safe launch key whenever one is pinned, as well as the
        // all-zero placeholder.
        let sample_quantum_launch = format!("04{}", "de".repeat(32));
        match canonical_public_key_against(
            &sample_quantum_launch,
            LAUNCH_CLASSICAL_KEY,
            &sample_quantum_launch,
        ) {
            Err(e) => assert!(e.contains("launch key"), "{e}"),
            Ok(_) => panic!("accepted the quantum-safe launch key"),
        }
        match canonical_public_key_against(
            &sample_quantum_launch.to_ascii_uppercase(),
            LAUNCH_CLASSICAL_KEY,
            &sample_quantum_launch,
        ) {
            Err(e) => assert!(e.contains("launch key"), "{e}"),
            Ok(_) => panic!("accepted uppercase quantum-safe launch key"),
        }
        assert!(canonical_public_key(ZERO_AUTHORITY_PLACEHOLDER).is_err());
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

    #[test]
    fn decode_public_key_rejects_short_long_and_multibyte_utf8_without_panicking() {
        let valid = format!("04{}", "ab".repeat(32));
        let bytes = decode_public_key(&valid).unwrap();
        assert_eq!(bytes[0], 0x04);
        assert_eq!(bytes[32], 0xab);

        assert!(decode_public_key("").is_err());
        assert!(decode_public_key("04ab").is_err());
        assert!(decode_public_key(&"04".repeat(34)).is_err());
        // 22 three-byte UTF-8 characters = 66 bytes total, non-ASCII: must return Err, never panic.
        let multibyte_66 = "€".repeat(22);
        assert_eq!(multibyte_66.len(), 66);
        assert!(decode_public_key(&multibyte_66).is_err());
        assert!(decode_public_key(&format!("04{}", "zz".repeat(32))).is_err());
    }
}
