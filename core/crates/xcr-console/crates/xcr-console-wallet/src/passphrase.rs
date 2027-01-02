// SPDX-License-Identifier: AGPL-3.0-only
//! Wallet passphrase & legacy 6-digit PIN validation and constant-time comparison helpers.

/// Minimum passphrase length required when sealing a new or restored wallet.
pub const MIN_PASSPHRASE_CHARS: usize = 8;

/// Error returned when a passphrase or PIN fails Argon2id/AEAD decryption.
pub const PIN_REFUSED: &str = "That passphrase or PIN did not open the wallet.";

/// Domain tag for length-hiding constant-time secret comparison within `xcr-console`.
const SECRET_COMPARE_DOMAIN: &str = "xcr-console.secret-compare.v1";

/// Compares two secret strings (wallet passphrases or duress PINs) in constant time without
/// leaking length differences.
///
/// Both inputs are mapped to fixed 32-byte domain-separated digests via
/// `xcr_crypto::domain_hash`, compared with `xcr_crypto::ct_eq_slice`, and zeroized via
/// `xcr_crypto::zeroize_bytes` before returning.
///
/// # Examples
///
/// ```
/// use xcr_console_wallet::ct_eq_secret_str;
///
/// assert!(ct_eq_secret_str("correct-horse-battery", "correct-horse-battery"));
/// assert!(!ct_eq_secret_str("correct-horse-battery", "correct-horse-batteries"));
/// assert!(!ct_eq_secret_str("short", "much-longer-secret"));
/// ```
#[must_use]
pub fn ct_eq_secret_str(a: &str, b: &str) -> bool {
    let mut digest_a = xcr_crypto::domain_hash(SECRET_COMPARE_DOMAIN, &[a.as_bytes()]).0;
    let mut digest_b = xcr_crypto::domain_hash(SECRET_COMPARE_DOMAIN, &[b.as_bytes()]).0;
    let eq = xcr_crypto::ct_eq_slice(&digest_a, &digest_b);
    xcr_crypto::zeroize_bytes(&mut digest_a);
    xcr_crypto::zeroize_bytes(&mut digest_b);
    eq
}

/// Validates a passphrase for sealing a new or restored wallet (`>= 8` characters, no control chars).
///
/// # Examples
///
/// ```
/// use xcr_console_wallet::parse_pin;
///
/// assert!(parse_pin("correct-horse").is_ok());
/// assert!(parse_pin("short").is_err());
/// assert!(parse_pin("bad\npassphrase").is_err());
/// ```
pub fn parse_pin(text: &str) -> Result<(), String> {
    if text.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(format!(
            "The passphrase must be at least {MIN_PASSPHRASE_CHARS} characters."
        ));
    }
    if text.chars().any(char::is_control) {
        return Err("The passphrase cannot contain control characters.".to_owned());
    }
    Ok(())
}

/// Accepts either a `>= 8`-character passphrase or a legacy 6-digit PIN so existing wallets
/// created with an earlier build can still be unlocked.
///
/// # Examples
///
/// ```
/// use xcr_console_wallet::parse_unlock_secret;
///
/// assert!(parse_unlock_secret("123456").is_ok());
/// assert!(parse_unlock_secret("long-passphrase").is_ok());
/// assert!(parse_unlock_secret("12345").is_err());
/// ```
pub fn parse_unlock_secret(text: &str) -> Result<(), String> {
    if parse_pin(text).is_ok() || (text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit())) {
        Ok(())
    } else {
        Err(format!(
            "Enter your passphrase (at least {MIN_PASSPHRASE_CHARS} characters) or legacy 6-digit PIN."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_secret_str_matches_equal_and_rejects_same_and_different_lengths() {
        assert!(ct_eq_secret_str("", ""));
        assert!(ct_eq_secret_str("alpha-beta-123", "alpha-beta-123"));
        assert!(ct_eq_secret_str("pásswörd-🚀", "pásswörd-🚀"));
        assert!(!ct_eq_secret_str("alpha-beta-123", "alpha-beta-124"));
        assert!(!ct_eq_secret_str("alpha-beta-123", "alpha-beta-12"));
        assert!(!ct_eq_secret_str(
            "short",
            "significantly-longer-passphrase"
        ));
        assert!(!ct_eq_secret_str("", "nonempty"));
    }
}
