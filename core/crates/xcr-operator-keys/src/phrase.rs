// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Sam Keightley and Credits (XCR) Contributors

//! The phrase an operator remembers. It is the only secret.

use xcr_secrets::{ZeroizingPassphrase, wipe_vec};

/// A byte buffer wiped with volatile writes on drop, used to track distinct characters without
/// leaving phrase fragments in freed heap memory.
struct ZeroizingByteVec(Vec<u8>);

impl Drop for ZeroizingByteVec {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

fn is_combining_or_hidden(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
            | 0xFEFF
    )
}

/// A canonicalized phrase this tool will turn into keys, or why it was refused.
///
/// Surrounding whitespace is trimmed, internal whitespace runs are collapsed to single ASCII
/// spaces, control / BiDi / combining marks are refused (avoiding NFD vs NFC platform drift),
/// and low-entropy degenerate inputs (repeated characters or words) are rejected.
pub fn accepted_phrase(raw: &str) -> Result<ZeroizingPassphrase, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("type the phrase you will remember");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_combining_or_hidden(c))
    {
        return Err(
            "the phrase cannot contain control, hidden, or decomposed combining characters",
        );
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    let normalized = ZeroizingPassphrase::new(words.join(" "));
    let char_count = normalized.as_str().chars().count();
    let made_up_word = words.len() == 1 && char_count >= 20;
    let several_words = words.len() >= 4 && char_count >= 16;
    if !made_up_word && !several_words {
        return Err(
            "one short word can be guessed. Remember a phrase of at least four words, or one made-up word of 20 characters or more",
        );
    }

    let mut distinct_chars = ZeroizingByteVec(Vec::new());
    for ch in normalized
        .as_str()
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
    {
        let encoded = (ch as u32).to_le_bytes();
        if !distinct_chars
            .0
            .as_chunks::<4>()
            .0
            .iter()
            .any(|c| c == &encoded)
        {
            distinct_chars.0.extend_from_slice(&encoded);
        }
    }
    let distinct_char_count = distinct_chars.0.len() / 4;
    drop(distinct_chars);
    if distinct_char_count < 6 {
        return Err("that phrase repeats the same few characters and is too easy to guess");
    }

    if words.len() > 1 {
        if words.len() < 4 || words.iter().filter(|w| w.chars().count() >= 3).count() < 4 {
            return Err(
                "one short word can be guessed. Remember a phrase of at least four words, or one made-up word of 20 characters or more",
            );
        }
        let mut distinct_words: Vec<ZeroizingPassphrase> = Vec::new();
        for w in &words {
            let lower = ZeroizingPassphrase::new(w.to_lowercase());
            if !distinct_words.iter().any(|seen| seen == &lower) {
                distinct_words.push(lower);
            }
        }
        let distinct_word_count = distinct_words.len();
        drop(distinct_words);
        if distinct_word_count < 4 {
            return Err("choose at least four distinct words rather than repeating words");
        }
    }

    Ok(normalized)
}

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
