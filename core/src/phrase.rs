//! The phrase an operator remembers. It is the only secret.

/// A phrase this tool will turn into keys, or why it was refused.
///
/// One short word can be guessed, so it is refused. A phrase of at least four words, or one
/// made-up word of 20 characters or more, is accepted. The check looks at the phrase with
/// surrounding space removed.
pub fn accepted_phrase(raw: &str) -> Result<&str, &'static str> {
    let phrase = raw.trim();
    if phrase.is_empty() {
        return Err("type the phrase you will remember");
    }
    if phrase.chars().any(char::is_control) {
        return Err("the phrase cannot contain a line break or another control character");
    }
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let made_up_word = words.len() == 1 && phrase.chars().count() >= 20;
    let several_words = words.len() >= 4 && phrase.chars().count() >= 16;
    if !made_up_word && !several_words {
        return Err(
            "one short word can be guessed. Remember a phrase of at least four words, or one made-up word of 20 characters or more",
        );
    }
    Ok(phrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_word_is_refused_and_a_phrase_is_accepted() {
        assert!(accepted_phrase("password").is_err());
        assert!(accepted_phrase("correct horse battery").is_err());
        assert_eq!(
            accepted_phrase("  correct horse battery staple  ").unwrap(),
            "correct horse battery staple"
        );
        assert!(accepted_phrase("pseudowordofjust20ch").is_ok());
        assert!(accepted_phrase("shortmadeup").is_err());
    }
}
