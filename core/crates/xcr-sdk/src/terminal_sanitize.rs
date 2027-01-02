// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Terminal output sanitization shared by `xcr-cli` and `xcr-console`.
//!
//! Strips ECMA-48 / ANSI escape sequences (CSI, OSC, DCS, SOS, PM, APC, and short ESC sequences),
//! C0/DEL/C1 control characters, and Unicode bidirectional override/isolate/mark characters so
//! untrusted remote text (memos, handles, RPC error messages, peer strings) cannot spoof terminal
//! prompts, inject hyperlinks/clipboard writes, or reverse displayed payment amounts.

#[inline]
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

#[inline]
fn is_c0_del_or_c1(c: char) -> bool {
    let u = c as u32;
    u <= 0x1F || (0x7F..=0x9F).contains(&u)
}

/// Skips an ANSI CSI sequence starting immediately after `ESC [` or 8-bit `U+009B`.
///
/// Consumes parameter bytes (`0x30..=0x3F`), intermediate bytes (`0x20..=0x2F`), and the single
/// final byte (`0x40..=0x7E`), stopping early on any unexpected byte or end-of-input.
fn skip_csi(s: &str, mut pos: usize) -> usize {
    let bytes = s.as_bytes();
    while pos < bytes.len() && (0x30..=0x3F).contains(&bytes[pos]) {
        pos += 1;
    }
    while pos < bytes.len() && (0x20..=0x2F).contains(&bytes[pos]) {
        pos += 1;
    }
    if pos < bytes.len() && (0x40..=0x7E).contains(&bytes[pos]) {
        pos += 1;
    }
    pos
}

/// Skips a string-terminated ANSI control sequence (OSC, DCS, SOS, PM, APC) starting immediately
/// after its introducer (`ESC ]`, `ESC P`, `ESC X`, `ESC ^`, `ESC _`, or 8-bit C1 equivalent).
///
/// Consumes everything until BEL (`0x07`), 7-bit ST (`ESC \`), 8-bit ST (`U+009C`), or end of
/// input.
fn skip_string_sequence(s: &str, mut pos: usize) -> usize {
    let rest = &s[pos..];
    let mut chars = rest.char_indices();
    while let Some((rel, ch)) = chars.next() {
        match ch {
            '\x07' | '\u{009C}' => return pos + rel + ch.len_utf8(),
            '\x1B' => {
                if let Some((next_rel, '\\')) = chars.next() {
                    return pos + next_rel + 1;
                }
            }
            _ => {}
        }
    }
    pos = s.len();
    pos
}

/// Strips C0/DEL/C1 control characters, ANSI escape sequences (CSI, OSC, DCS, SOS, PM, APC, and
/// nF/Fe/Fp/Fs ESC sequences), and Unicode BiDi override/isolate/mark characters
/// (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`) from `input`.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let len = input.len();

    while pos < len {
        let Some(ch) = input[pos..].chars().next() else {
            break;
        };
        let next_pos = pos + ch.len_utf8();

        match ch {
            '\x1B' => {
                // 7-bit ESC sequence.
                let Some(intro) = input.as_bytes().get(next_pos).copied() else {
                    pos = next_pos;
                    continue;
                };
                match intro {
                    // CSI: ESC [
                    b'[' => pos = skip_csi(input, next_pos + 1),
                    // OSC (]), DCS (P), SOS (X), PM (^), APC (_)
                    b']' | b'P' | b'X' | b'^' | b'_' => {
                        pos = skip_string_sequence(input, next_pos + 1);
                    }
                    // nF escape sequence: ESC <0x20..=0x2F>+ <0x30..=0x7E>
                    0x20..=0x2F => {
                        let mut p = next_pos + 1;
                        let bytes = input.as_bytes();
                        while p < bytes.len() && (0x20..=0x2F).contains(&bytes[p]) {
                            p += 1;
                        }
                        if p < bytes.len() && (0x30..=0x7E).contains(&bytes[p]) {
                            p += 1;
                        }
                        pos = p;
                    }
                    // 2-byte Fe / Fp / Fs sequence: ESC <0x30..=0x7E>
                    0x30..=0x7E => pos = next_pos + 1,
                    // Stray ESC followed by control/non-ASCII: drop only ESC so next char is checked.
                    _ => pos = next_pos,
                }
            }
            // 8-bit C1 CSI
            '\u{009B}' => pos = skip_csi(input, next_pos),
            // 8-bit C1 DCS (0x90), SOS (0x98), OSC (0x9D), PM (0x9E), APC (0x9F)
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                pos = skip_string_sequence(input, next_pos);
            }
            c if is_c0_del_or_c1(c) || is_bidi_control(c) => {
                pos = next_pos;
            }
            c => {
                out.push(c);
                pos = next_pos;
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_plain_ascii_and_unicode_text() {
        assert_eq!(
            sanitize_terminal_text("Flat White 4.95 XCR"),
            "Flat White 4.95 XCR"
        );
        assert_eq!(
            sanitize_terminal_text("Café ☕ 日本語 €12.50"),
            "Café ☕ 日本語 €12.50"
        );
    }

    #[test]
    fn strips_ansi_csi_osc_dcs_apc_and_c1_escape_sequences() {
        // CSI color / cursor movement / screen clear
        assert_eq!(
            sanitize_terminal_text("\x1b[31;1mALERT\x1b[0m \x1b[2Jok\x1b[?25l"),
            "ALERT ok"
        );
        // OSC 8 hyperlink with BEL and OSC 52 clipboard write with ST
        assert_eq!(
            sanitize_terminal_text("\x1b]8;;https://evil.example\x07Click\x1b]8;;\x07"),
            "Click"
        );
        assert_eq!(
            sanitize_terminal_text("pre\x1b]52;c;cHduZWQ=\x1b\\post"),
            "prepost"
        );
        // DCS, SOS, PM, APC sequences
        assert_eq!(
            sanitize_terminal_text(
                "a\x1bP+q544e\x1b\\b\x1bXhidden\x1b\\c\x1b^pm\x1b\\d\x1b_Gi=1;AAAA\x1b\\e"
            ),
            "abcde"
        );
        // 2-byte and nF ESC sequences (e.g. RIS reset ESC c, charset ESC ( B)
        assert_eq!(sanitize_terminal_text("x\x1bc\x1b(By"), "xy");
        // 8-bit C1 CSI / OSC / DCS / APC
        assert_eq!(
            sanitize_terminal_text(
                "\u{009B}31mred\u{009B}0m \u{009D}0;title\u{009C}ok\u{0090}dcs\u{009C}!\u{009F}apc\u{009C}"
            ),
            "red ok!"
        );
        // Unterminated OSC/APC drops the rest safely instead of leaking payload
        assert_eq!(sanitize_terminal_text("safe\x1b]0;unterminated"), "safe");
    }

    #[test]
    fn strips_c0_del_c1_and_unicode_bidi_controls() {
        assert_eq!(
            sanitize_terminal_text("a\x00b\x07c\x08d\te\nf\rg\x7fh\u{0085}i"),
            "abcdefghi"
        );
        let bidi = "pay \u{202A}a\u{202B}b\u{202C}c\u{202D}d\u{202E}001\u{2066}x\u{2067}y\u{2068}z\u{2069}\u{200E}\u{200F}\u{061C} XCR";
        assert_eq!(sanitize_terminal_text(bidi), "pay abcd001xyz XCR");
    }
}
