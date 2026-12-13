// SPDX-License-Identifier: Apache-2.0
//! Wallet passphrase & legacy 6-digit PIN validation rules.

/// Minimum passphrase length required when sealing a new or restored wallet.
pub const MIN_PASSPHRASE_CHARS: usize = 8;

/// Error returned when a passphrase or PIN fails Argon2id/AEAD decryption.
pub const PIN_REFUSED: &str = "That passphrase or PIN did not open the wallet.";

/// Validates a passphrase for sealing a new or restored wallet (`>= 8` characters, no control chars).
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
pub fn parse_unlock_secret(text: &str) -> Result<(), String> {
    if parse_pin(text).is_ok() || (text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit())) {
        Ok(())
    } else {
        Err(format!(
            "Enter your passphrase (at least {MIN_PASSPHRASE_CHARS} characters) or legacy 6-digit PIN."
        ))
    }
}
