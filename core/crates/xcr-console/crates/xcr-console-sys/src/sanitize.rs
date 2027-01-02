// SPDX-License-Identifier: AGPL-3.0-only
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

/// Consumes an ECMA-48 CSI sequence body starting immediately after `ESC [` or 8-bit `U+009B`:
/// zero or more parameter bytes (`0x30..=0x3F`), zero or more intermediate bytes (`0x20..=0x2F`),
/// and a single final byte (`0x40..=0x7E`).
///
/// Stops early on any unexpected character (such as a nested `\x1b` or non-ASCII UTF-8 scalar) so
/// a truncated/malformed CSI sequence cannot consume a subsequent escape introducer and leak its
/// payload.
fn consume_csi(chars: &mut core::iter::Peekable<core::str::Chars<'_>>) {
    while chars
        .peek()
        .is_some_and(|ch| ('\x30'..='\x3f').contains(ch))
    {
        let _ = chars.next();
    }
    while chars
        .peek()
        .is_some_and(|ch| ('\x20'..='\x2f').contains(ch))
    {
        let _ = chars.next();
    }
    if chars
        .peek()
        .is_some_and(|ch| ('\x40'..='\x7e').contains(ch))
    {
        let _ = chars.next();
    }
}

/// Consumes a string-terminated ECMA-48 control sequence (OSC, DCS, SOS, PM, APC) starting
/// immediately after its introducer until BEL (`\x07`), 7-bit ST (`ESC \`), 8-bit ST (`U+009C`),
/// or end-of-input.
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

/// Consumes an nF escape sequence (`ESC <0x20..=0x2F>+ <0x30..=0x7E>`, e.g. `ESC ( B`, `ESC # 8`,
/// `ESC % G`, `ESC SP F`) starting at the first intermediate byte.
fn consume_nf_sequence(chars: &mut core::iter::Peekable<core::str::Chars<'_>>) {
    while chars
        .peek()
        .is_some_and(|ch| ('\x20'..='\x2f').contains(ch))
    {
        let _ = chars.next();
    }
    if chars
        .peek()
        .is_some_and(|ch| ('\x30'..='\x7e').contains(ch))
    {
        let _ = chars.next();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WhitespaceMode {
    SingleLineCollapse,
    SingleLinePreserveSpaces,
    MultilinePreserveSpaces,
}

fn strip_terminal_sequences(raw: &str, mode: WhitespaceMode) -> String {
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
                Some('\x20'..='\x2f') => {
                    consume_nf_sequence(&mut chars);
                }
                Some('\x30'..='\x7e') => {
                    // 2-byte Fe / Fp / Fs sequence (e.g. `ESC c`, `ESC 7`, `ESC 8`).
                    let _ = chars.next();
                }
                // Stray ESC before another ESC, C0/C1 control, non-ASCII char, or EOF:
                // drop ONLY the ESC so the next character is sanitized normally (prevents
                // `\x1b\x1b[31m` or `\x1b\x1b]52;...` smuggling).
                _ => {}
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
            match mode {
                WhitespaceMode::SingleLineCollapse => {
                    if matches!(c, '\n' | '\r' | '\t') && !out.ends_with(' ') && !out.is_empty() {
                        out.push(' ');
                    }
                }
                WhitespaceMode::SingleLinePreserveSpaces => {}
                WhitespaceMode::MultilinePreserveSpaces => match c {
                    '\n' => out.push('\n'),
                    '\t' => out.push(' '),
                    '\r' if chars.peek() != Some(&'\n') => out.push('\n'),
                    _ => {}
                },
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Strips ANSI / C1 escape sequences (`\x1b`, CSI, OSC, DCS, SOS, PM, APC, nF, Fe/Fp/Fs), C0/C1
/// control characters, BiDi overrides/isolates/marks, zero-width marks, and Unicode Tag characters
/// from untrusted network, log, or RPC strings before terminal display.
///
/// # Examples
///
/// ```
/// use xcr_console_sys::sanitize_terminal_text;
///
/// let untrusted = "\x1b]52;c;cHdu\x07\u{202e}\x1b[31m@alice.xcr\x1b[0m\n";
/// assert_eq!(sanitize_terminal_text(untrusted), "@alice.xcr");
/// ```
pub fn sanitize_terminal_text(raw: &str) -> String {
    strip_terminal_sequences(raw, WhitespaceMode::SingleLineCollapse)
        .trim()
        .to_owned()
}

/// Same sequence and unsafe-character stripping as [`sanitize_terminal_text`], while preserving
/// leading and trailing ASCII spaces for fixed-width cell rendering (`Canvas`).
pub fn sanitize_terminal_preserve_spaces(raw: &str) -> String {
    strip_terminal_sequences(raw, WhitespaceMode::SingleLinePreserveSpaces)
}

/// Strips unsafe ANSI/C1 escapes, controls, BiDi overrides, and Unicode Tags across multi-line
/// strings BEFORE splitting on `\n`, preventing multi-line OSC/DCS sequences from splitting
/// across line boundaries (`\n` preserved, `\r\n` and bare `\r` normalized to `\n`, `\t` mapped
/// to `' '`).
pub fn sanitize_terminal_multiline(raw: &str) -> String {
    strip_terminal_sequences(raw, WhitespaceMode::MultilinePreserveSpaces)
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

        let multiline = sanitize_terminal_multiline(
            "\x1b]52;c;osc-line1\nosc-line2-must-not-leak\x07line1\r\n\tline2\rline3\u{202e}",
        );
        assert_eq!(multiline, "line1\n line2\nline3");
    }

    #[test]
    fn strips_osc_52_clipboard_and_osc_8_hyperlinks_with_bel_st_and_unterminated() {
        // OSC 52 clipboard write with BEL, 7-bit ST (`ESC \`), and 8-bit ST (`U+009C`):
        assert_eq!(
            sanitize_terminal_text("pre\x1b]52;c;cHduZWQ=\x07mid\x1b]52;c;YWJj\x1b\\end"),
            "premidend"
        );
        assert_eq!(sanitize_terminal_text("a\x1b]52;p;c2VjcmV0\u{009c}b"), "ab");
        // OSC 8 hyperlink with both BEL and ST terminators:
        assert_eq!(
            sanitize_terminal_text("\x1b]8;;https://evil.example/phish\x07Click Here\x1b]8;;\x07"),
            "Click Here"
        );
        assert_eq!(
            sanitize_terminal_text("\x1b]8;id=1;https://evil.example\x1b\\Verify\x1b]8;;\x1b\\"),
            "Verify"
        );
        // Unterminated OSC / APC / DCS safely drops the trailing payload rather than leaking:
        assert_eq!(
            sanitize_terminal_text("safe-prefix\x1b]52;c;unterminated-secret"),
            "safe-prefix"
        );
        assert_eq!(
            sanitize_terminal_text("safe-prefix\x1b_Gi=1;unterminated-apc"),
            "safe-prefix"
        );
        assert_eq!(
            sanitize_terminal_text("safe-prefix\x1bP1;2|unterminated-dcs"),
            "safe-prefix"
        );
    }

    #[test]
    fn defeats_truncated_csi_and_double_esc_parser_confusion_and_nf_escapes() {
        // Malformed CSI immediately followed by OSC 52 must NOT swallow ESC and leak ";c;pwn":
        assert_eq!(sanitize_terminal_text("\x1b[31\x1b]52;c;pwn\x07ok"), "ok");
        // Double / stray ESC before CSI, OSC, or C1 CSI must NOT smuggle the inner sequence:
        assert_eq!(sanitize_terminal_text("\x1b\x1b[31;1mred\x1b[0m"), "red");
        assert_eq!(
            sanitize_terminal_text("\x1b\x1b]52;c;pwn\x07clean"),
            "clean"
        );
        assert_eq!(
            sanitize_terminal_text("\x1b\u{009b}31mred\u{009b}0m"),
            "red"
        );
        // Stray ESC before UTF-8 preserves the UTF-8 character while dropping ESC:
        assert_eq!(sanitize_terminal_text("\x1b∀ok"), "∀ok");
        // nF sequences (`ESC # 8`, `ESC % G`, `ESC ( B`, `ESC SP F`) and 2-byte Fe/Fp/Fs (`ESC c`):
        assert_eq!(
            sanitize_terminal_text("a\x1b#8b\x1b%Gc\x1b(Bd\x1b Fe\x1bcf"),
            "abcdef"
        );
        // CSI with cursor movement, private mode `?25l`, and intermediate bytes:
        assert_eq!(
            sanitize_terminal_text("\x1b[?1049h\x1b[?25l\x1b[12;34H\x1b[2 qstatus\x1b[0m"),
            "status"
        );
        // 8-bit C1 CSI with parameters and private prefix:
        assert_eq!(
            sanitize_terminal_text("\u{009b}38;2;255;0;0mhi\u{009b}?25h\u{009b}0m"),
            "hi"
        );
    }

    #[test]
    fn strips_all_bidi_trojan_source_controls_nuls_del_and_c0_c1() {
        // Every BiDi override/isolate/mark specified in the hardening standard:
        let trojan = concat!(
            "Send ", "\u{202a}", // LRE
            "\u{202b}", // RLE
            "\u{202c}", // PDF
            "\u{202d}", // LRO
            "\u{202e}", // RLO (Trojan Source reversal)
            "100", "\u{2066}", // LRI
            "\u{2067}", // RLI
            "\u{2068}", // FSI
            "\u{2069}", // PDI
            "\u{200e}", // LRM
            "\u{200f}", // RLM
            "\u{061c}", // ALM
            " XCR"
        );
        assert_eq!(sanitize_terminal_text(trojan), "Send 100 XCR");

        // Embedded NULs, C0 controls, DEL (0x7F), and C1 controls (0x80..=0x9F):
        let controls = "a\x00b\x01c\x07d\x08e\x0bf\x0cg\x1fh\x7fi\u{0080}j\u{0085}k\u{009f}l";
        assert_eq!(sanitize_terminal_text(controls), "abcdefghijk");
        // Note: `\u{009f}` is 8-bit C1 APC, so trailing `l` was consumed inside unterminated APC!
        let controls_terminated =
            "a\x00b\x01c\x07d\x08e\x0bf\x0cg\x1fh\x7fi\u{0080}j\u{0085}k\u{009f}apc\u{009c}l";
        assert_eq!(sanitize_terminal_text(controls_terminated), "abcdefghijkl");

        // Verify multiline normalization handles embedded NULs, DEL, CR, CRLF, and tabs safely:
        assert_eq!(
            sanitize_terminal_multiline("a\x00b\x7fc\r\nd\te\rf\u{202e}"),
            "abc\nd e\nf"
        );
    }

    #[test]
    fn preserves_valid_utf8_multilingual_math_and_emoji_text() {
        let valid = "Café ☕ · ∀ x ∈ ℝ · 日本語テスト · Привет · Ελληνικά · 🚀 1,234.56 XCR";
        assert_eq!(sanitize_terminal_text(valid), valid);
        assert_eq!(
            sanitize_terminal_preserve_spaces(&format!("  {valid}  ")),
            format!("  {valid}  ")
        );
        assert_eq!(
            sanitize_terminal_multiline(&format!("{valid}\n第二行 · ∀")),
            format!("{valid}\n第二行 · ∀")
        );
    }
}
