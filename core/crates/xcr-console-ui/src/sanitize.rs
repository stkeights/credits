// SPDX-License-Identifier: Apache-2.0
//! Defense-in-depth terminal-escape, C0/C1 control-character, and Unicode BiDi / tag
//! sanitization for untrusted UI display strings (memos, handles, peer info, logs, titles).

/// Returns `true` if `c` is unsafe to emit to a terminal or use in display layout calculations:
/// - C0 (`U+0000..=U+001F`), DEL (`U+007F`), and C1 (`U+0080..=U+009F`) control characters
/// - Soft hyphen (`U+00AD`) and Arabic Letter Mark (`U+061C`)
/// - Zero-width and directional marks (`U+200B..=U+200F`, `U+FEFF`)
/// - Unicode BiDi embeddings, overrides, and isolates (`U+202A..=U+202E`, `U+2060..=U+206F`)
/// - Unicode Tag characters (`U+E0000..=U+E007F`)
#[inline]
pub(crate) fn is_unsafe_display_char(c: char) -> bool {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum WhitespaceMode {
    /// Collapse `\r`, `\n`, `\t` to a single ASCII space and trim leading/trailing whitespace.
    SingleLineCollapse,
    /// Preserve ASCII spaces as-is and drop all unsafe control characters (single-line inputs).
    SingleLinePreserveSpaces,
    /// Preserve `\n` (normalizing `\r\n` -> `\n`) and ASCII spaces, map `\t` -> `' '`, drop bare `\r`.
    MultilinePreserveSpaces,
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

fn strip_sequences(raw: &str, mode: WhitespaceMode) -> String {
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
        if is_unsafe_display_char(c) {
            match mode {
                WhitespaceMode::SingleLineCollapse => {
                    if matches!(c, '\n' | '\r' | '\t') && !out.ends_with(' ') && !out.is_empty() {
                        out.push(' ');
                    }
                }
                WhitespaceMode::SingleLinePreserveSpaces => {}
                WhitespaceMode::MultilinePreserveSpaces => match c {
                    '\n' => out.push('\n'),
                    '\r' => {
                        if chars.peek() == Some(&'\n') {
                            let _ = chars.next();
                            out.push('\n');
                        }
                    }
                    '\t' => out.push(' '),
                    _ => {}
                },
            }
            continue;
        }
        out.push(c);
    }
    if mode == WhitespaceMode::SingleLineCollapse {
        out.trim().to_owned()
    } else {
        out
    }
}

/// Sanitizes an untrusted single-line display string (handles, memos, network names, logs,
/// peer/reward descriptions, addresses) before width measurement, wrapping, or ellipsizing.
pub(crate) fn sanitize_display_text(raw: &str) -> String {
    strip_sequences(raw, WhitespaceMode::SingleLineCollapse)
}

/// Sanitizes a single-line interactive input value while preserving typed ASCII spaces.
pub(crate) fn sanitize_display_preserve_spaces(raw: &str) -> String {
    strip_sequences(raw, WhitespaceMode::SingleLinePreserveSpaces)
}

/// Sanitizes a potentially multi-line display block (`DialogLine::Text`, `Muted`, `Code`,
/// `Identity::Open`) while preserving explicit `\n` line breaks and columnar spacing, even when
/// hostile OSC/DCS/SOS/PM/APC escape payloads span across embedded newlines.
pub(crate) fn sanitize_display_multiline(raw: &str) -> String {
    strip_sequences(raw, WhitespaceMode::MultilinePreserveSpaces)
}
