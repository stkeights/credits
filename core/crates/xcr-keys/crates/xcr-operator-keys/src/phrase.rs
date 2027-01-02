// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Sam Keightley and Credits (XCR) Contributors

//! The phrase an operator remembers. It is the only secret.
//!
//! # Post-Launch Change Impact: `[UPGRADE-ABI-FROZEN]` `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing phrase normalization or acceptance rules alters the bytes fed to key derivation and
//! prevents custodians from regenerating pinned release, rotation, and operator keys.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

#[cfg_attr(not(test), allow(unused_imports))]
pub use xcr_crypto::operator_keys::accepted_phrase;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_word_is_refused_and_a_phrase_is_accepted() {
        assert!(accepted_phrase("password").is_err());
        assert!(accepted_phrase("correct horse battery").is_err());
        assert_eq!(
            accepted_phrase("  correct horse battery staple  ")
                .unwrap()
                .as_str(),
            "correct horse battery staple"
        );
        assert_eq!(
            accepted_phrase("correct   horse\u{00a0}battery    staple")
                .unwrap()
                .as_str(),
            "correct horse battery staple"
        );
        assert!(accepted_phrase("correct\thorse battery staple").is_err());
        assert!(accepted_phrase("pseudowordofjust20ch").is_ok());
        assert!(accepted_phrase("shortmadeup").is_err());
    }

    #[test]
    fn degenerate_and_non_canonical_phrases_are_refused() {
        assert!(accepted_phrase("aaaaaaaaaaaaaaaaaaaa").is_err());
        assert!(accepted_phrase("abababababababababab").is_err());
        assert!(accepted_phrase("a a a aaaaaaaaaaaaa").is_err());
        assert!(accepted_phrase("same same same same").is_err());
        assert!(accepted_phrase("correct horse battery\u{202e} staple").is_err());
        assert!(accepted_phrase("cafe\u{0301} horse battery staple").is_err());
    }
}
