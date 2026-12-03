// SPDX-License-Identifier: Apache-2.0

//! Solana addresses: a 32-byte Ed25519 public key (or program-derived address) in Base58.

use crate::base58;

pub type Pubkey = [u8; 32];

pub fn to_string(key: &Pubkey) -> String {
    base58::encode(base58::BITCOIN, key)
}

pub fn parse(text: &str) -> Option<Pubkey> {
    // A 32-byte value is 32 to 44 Base58 characters.
    if !(32..=44).contains(&text.len()) {
        return None;
    }
    base58::decode(base58::BITCOIN, text)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_programs_round_trip() {
        assert_eq!(to_string(&[0u8; 32]), "11111111111111111111111111111111");
        for id in [
            "11111111111111111111111111111111",
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        ] {
            assert_eq!(to_string(&parse(id).unwrap()), id);
        }
        assert_eq!(parse("not an address"), None);
        assert_eq!(parse("1111111111111111111111111111111"), None);
    }
}
