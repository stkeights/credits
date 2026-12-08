//! Terminal-escape, C0/C1 control-character, and Unicode BiDi mark sanitization (pure safe Rust).

/// Strips ANSI escape sequences (`\x1b`), C0/C1 control characters, and Unicode BiDi /
/// zero-width formatting marks from untrusted network, log, or RPC strings before terminal display.
pub fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for ch in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c.is_control()
            || matches!(
                c as u32,
                0x00AD
                    | 0x200B..=0x200F
                    | 0x202A..=0x202E
                    | 0x2060..=0x206F
                    | 0xFEFF
            )
        {
            if matches!(c, '\n' | '\r' | '\t') && !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
            continue;
        }
        out.push(c);
    }
    out.trim().to_owned()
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
}
