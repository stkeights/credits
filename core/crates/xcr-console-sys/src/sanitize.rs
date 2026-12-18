// SPDX-License-Identifier: Apache-2.0
//! Terminal-escape, C0/C1 control-character, and Unicode BiDi / tag sanitization (pure safe Rust).

/// Returns `true` if `c` is unsafe to emit directly to a terminal or store in interactive fields:
/// - C0 (`U+0000..=U+001F`), DEL (`U+007F`), and C1 (`U+0080..=U+009F`) control characters
///   (including ESC `\x1b` and C1 ST `\u{009c}`)
/// - Soft hyphen (`U+00AD`) and Arabic Letter Mark (`U+061C`)
/// - Zero-width and directional marks (`U+200B..=U+200F`, `U+FEFF`)
/// - Unicode BiDi embeddings, overrides, and isolates (`U+202A..=U+202E`, `U+2060..=U+206F`)
/// - Unicode Tag characters (`U+E0000..=U+E007F`)
#[inline]
pub fn is_unsafe_terminal_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            0x00AD
                | 0x061C
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xE0000..=0xE007F
        )
}

fn consume_csi(chars: &mut core::iter::Peekable<core::str::Chars<'_>>) {
    for ch in chars.by_ref() {
        if ('\x40'..='\x7e').contains(&ch) {
            break;
        }
    }
}

fn consume_string_sequence(chars: &mut core::iter::Peekable<core::str::Chars<'_>>) {
    while let Some(ch) = chars.next() {
        if ch == '\x07' || ch == '\u{009c}' {
            break;
        }
        if ch == '\x1b' && chars.peek() == Some(&'\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn strip_terminal_sequences(raw: &str, collapse_ws: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    consume_csi(&mut chars);
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    consume_string_sequence(&mut chars);
                }
                Some('(' | ')' | '*' | '+' | '-' | '.' | '/') => {
                    let _ = chars.next();
                    let _ = chars.next();
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\u{009b}' {
            consume_csi(&mut chars);
            continue;
        }
        if matches!(
            c,
            '\u{0090}' | '\u{0098}' | '\u{009d}' | '\u{009e}' | '\u{009f}'
        ) {
            consume_string_sequence(&mut chars);
            continue;
        }
        if is_unsafe_terminal_char(c) {
            if collapse_ws
                && matches!(c, '\n' | '\r' | '\t')
                && !out.ends_with(' ')
                && !out.is_empty()
            {
                out.push(' ');
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Strips ANSI / C1 escape sequences (`\x1b`, CSI, OSC, DCS, SOS, PM, APC), C0/C1 control
/// characters, BiDi overrides/isolates, zero-width marks, and Unicode Tag characters from
/// untrusted network, log, or RPC strings before terminal display.
pub fn sanitize_terminal_text(raw: &str) -> String {
    strip_terminal_sequences(raw, true).trim().to_owned()
}

/// Same sequence and unsafe-character stripping as [`sanitize_terminal_text`], while preserving
/// leading and trailing ASCII spaces for fixed-width cell rendering (`Canvas`).
pub fn sanitize_terminal_preserve_spaces(raw: &str) -> String {
    strip_terminal_sequences(raw, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_osc_csi_and_bidi_override_sequences() {
        let hostile = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\x1b[H\u{202e}spoofed\nline";
        let cleaned = sanitize_terminal_text(hostile);
        assert_eq!(cleaned, "spoofed line");
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\u{202e}'));
    }

    #[test]
    fn strips_dcs_sos_pm_apc_c1_st_bidi_and_unicode_tags() {
        let hostile = concat!(
            "\x1bP+q544e\x1b\\",
            "\x1bP1;2|payload\u{009c}",
            "\x1bXsos-body\x1b\\",
            "\x1b^pm-body\u{009c}",
            "\x1b_apc-body\x1b\\",
            "\x1b]52;c;cHdu\u{009c}",
            "\u{009b}31m",
            "\u{009d}0;evil-title\u{009c}",
            "\u{061c}\u{2066}\u{2067}\u{2068}\u{2069}",
            "\u{200b}\u{feff}",
            "\u{e0001}\u{e0041}\u{e007f}",
            "clean-payload"
        );
        let cleaned = sanitize_terminal_text(hostile);
        assert_eq!(cleaned, "clean-payload");
        assert!(!cleaned.chars().any(is_unsafe_terminal_char));

        let padded = sanitize_terminal_preserve_spaces("  \x1bPbad\u{009c}\u{202e}ok  ");
        assert_eq!(padded, "  ok  ");
    }
}
